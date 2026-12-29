# frozen_string_literal: true

require 'rex/post/meterpreter'
require 'shellwords'
require 'timeout'

# Session-side command transport and prerequisites for Zimbra local modules.
module Msf::Post::Linux::Zimbra
  include Msf::Auxiliary::Report
  include Msf::Post::File

  # These Framework interaction payloads do not produce an executable command.
  NON_COMMAND_PAYLOADS = %w[generic/shell_bind_aws_ssm generic/ssh/interact].freeze
  REPORT_TIMEOUT = 30

  private

  # cmd_exec_with_result cannot distinguish a lost reply from a nonzero exit.
  # Recovery decisions need the actual status, including a confirmed exit 1.
  def execute_with_status(executable, arguments, timeout: 15)
    shell_with_status(Shellwords.join([executable, *arguments]), timeout: timeout)
  end

  def shell_with_status(script, timeout: 15)
    marker = Rex::Text.rand_text_hex(24)
    wrapped = "#{script}\ncode=$?\nprintf '\\n#{marker}:%s' \"$code\""
    output = create_process('/bin/sh', args: ['-c', wrapped], time_out: timeout, opts: { 'Subshell' => false }).to_s.b
    match = output.match(/(?:\r?\n)?#{marker}:(\d{1,3})\z/)
    unless match && match[1].to_i <= 255
      return { status: :unknown, reason: 'the command did not return a valid exit status marker' }
    end

    code = match[1].to_i
    result = output.byteslice(0, match.begin(0)).to_s.strip
    { status: code.zero? ? :success : :failed, code: code, output: result, reason: "exit status #{code}" }
  rescue IOError, Rex::SocketError, Rex::TimeoutError, Rex::Post::Meterpreter::RequestError, Errno::EPIPE => e
    { status: :unknown, reason: "the session command failed (#{e.class})" }
  end

  # The caller owns this record before dispatch. An unknown session reply
  # leaves it pending until the command's exact completion marker is readable.
  def zimbra_command_receipt(directory)
    marker = Rex::Text.rand_text_hex(32)
    { path: ::File.join(directory, ".#{marker}"), marker: marker }
  end

  def execute_with_receipt(arguments, directory:, receipt:, timeout:)
    command = Shellwords.join(arguments)
    script = <<~SH
      (
        cd -- #{Shellwords.escape(directory)} || exit 1
        #{command}
        result=$?
        /usr/bin/printf '%s:%s' #{receipt.fetch(:marker)} "$result" > #{Shellwords.escape(receipt.fetch(:path))}
        exit "$result"
      )
    SH
    shell_with_status(script, timeout: timeout)
  end

  def command_receipt_result(receipt)
    result = execute_with_status('/bin/cat', ['--', receipt.fetch(:path)])
    match = result[:output]&.match(/\A#{Regexp.escape(receipt.fetch(:marker))}:(\d{1,3})\z/) if result[:status] == :success
    unless match && match[1].to_i <= 255
      return { status: :unknown, reason: 'the command completion receipt is not available' }
    end

    code = match[1].to_i
    { status: code.zero? ? :success : :failed, code: code, reason: "exit status #{code}" }
  end

  def option_error
    %w[ZIMBRA_BASE SUDO_PATH WRITABLE_DIR].each do |option|
      value = datastore[option].to_s
      unless value.match?(%r{\A/[A-Za-z0-9_./-]*\z})
        return "#{option} must be an absolute path containing only letters, digits, /, ., _, or -"
      end
    end
    nil
  end

  def zimbra_local_identity
    uid = execute_with_status('/usr/bin/id', ['-u'])
    unless uid[:status] == :success && uid[:output].match?(/\A\d+\z/)
      return { status: :unknown, reason: 'The session could not determine its effective UID' }
    end
    return { status: :already_root, reason: 'The supplied session already has root privileges' } if uid[:output] == '0'

    user = execute_with_status('/usr/bin/id', ['-un'])
    unless user[:status] == :success && user[:output].present?
      return { status: :unknown, reason: 'The session could not determine its current account' }
    end
    if user[:output] != 'zimbra'
      return { status: :wrong_user, reason: "The supplied session is #{user[:output].dump[1...-1]}, not the zimbra service account" }
    end

    { status: :success, uid: uid[:output].to_i }
  end

  def zimbra_version(base)
    result = execute_with_status(::File.join(base, 'bin', 'zmcontrol'), ['-v'], timeout: 30)
    version = result[:output][/\b(\d+\.\d+\.\d+)\b/, 1] if result[:status] == :success
    version && Rex::Version.new(version)
  end

  # Inventory is optional once the local privilege transition is proven.
  # A failed database must not prevent the payload or service restoration.
  def zimbra_report_local_vulnerability(options)
    Timeout.timeout(REPORT_TIMEOUT) { report_vuln(options) }
  rescue StandardError => e
    print_warning("Root execution was confirmed, but vulnerability reporting failed (#{e.class})")
    nil
  end
end
