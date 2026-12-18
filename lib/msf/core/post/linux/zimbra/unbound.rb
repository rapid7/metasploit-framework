# frozen_string_literal: true

require 'msf/core/post/linux/zimbra'

# Unbound's include parser exposes rejected tokens, not the original bytes.
module Msf::Post::Linux::Zimbra::Unbound
  MAX_PARSER_BYTES = 1024 * 1024
  MAX_SOURCE_LINE = 100_000
  COLON_FILES = %w[shadow gshadow passwd group].freeze

  class ParseError < StandardError; end

  # Unbound expands glob metacharacters even inside a quoted include path.
  # https://nlnetlabs.nl/documentation/unbound/unbound.conf/
  # @param path [String] one absolute target filename
  # @return [Boolean] whether it denotes one safely quoted include operand
  def self.valid_path?(path)
    path.is_a?(String) && path.start_with?('/') && path.bytesize <= 4096 &&
      path.dup.force_encoding(Encoding::UTF_8).valid_encoding? &&
      !path.b.match?(/[\x00-\x1f\x7f"\\*?\[\]{}]/)
  end

  # @param path [String] validated include filename
  # @param marker [String] unpredictable rejected configuration keyword
  # @return [String] configuration that cannot start a DNS listener
  def self.read_config(path, marker)
    raise ArgumentError, 'Invalid Unbound include path' unless valid_path?(path)
    raise ArgumentError, 'Invalid Unbound error marker' unless marker.match?(/\A[a-z][a-z0-9]{15,63}\z/)

    <<~CONF
      server:
          interface: 127.0.0.1
          port: 1
          username: ""
          chroot: ""
          do-daemonize: no
      include: "#{path}"
      #{marker}: yes
    CONF
  end

  # Keep source line numbers and tokens so the operator can distinguish the
  # reconstruction from a byte-for-byte read. Sparse line numbers are bounded.
  # @param path [String] included filename
  # @param config_path [String] the module's configuration filename
  # @param marker [String] final rejected keyword
  # @param output [String] bounded Unbound diagnostic output
  # @return [Hash] :lines and best-effort :reconstructed text
  # @raise [ParseError] incomplete, oversized, or unrecognized parser output
  def self.parse_errors(path, config_path, marker, output)
    raise ParseError, 'Unbound output exceeded the byte limit' if output.bytesize > MAX_PARSER_BYTES

    bytes = output.b
    ending = /\A#{Regexp.escape(config_path.b)}:8:[ \t]*error:[ \t]*unknown keyword '#{Regexp.escape(marker)}'\r?\z/
    rows = bytes.lines(chomp: true)
    raise ParseError, 'The forced Unbound parse failure was not observed' unless rows.any? { |line| ending.match?(line) }

    pattern = /\A#{Regexp.escape(path.b)}:([1-9][0-9]{0,5}):[ \t]*error:[ \t]*unknown keyword '(.*)'\r?\z/
    values = {}
    rows.each do |line|
      match = pattern.match(line)
      next unless match

      number = match[1].to_i
      raise ParseError, 'Unbound reported an excessive source line number' if number > MAX_SOURCE_LINE

      (values[number] ||= []) << match[2]
    end
    raise ParseError, 'The selected file produced no recoverable parser tokens' if values.empty?

    delimiter = COLON_FILES.include?(::File.basename(path)) ? ':' : ' '
    text = String.new(encoding: Encoding::BINARY)
    1.upto(values.keys.max) { |number| text << (values[number] || []).join(delimiter) << "\n" }
    { lines: values.sort.map { |number, tokens| { line: number, tokens: tokens } }, reconstructed: text }
  end
end
