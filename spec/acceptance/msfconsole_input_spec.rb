# frozen_string_literal: true

require 'spec_helper'
require 'rbconfig'
require 'timeout'
require 'tmpdir'
require 'io/console'

RSpec.describe 'msfconsole terminal input' do
  it 'removes complete UTF-8 characters with Backspace' do
    skip 'requires a Linux pseudo-terminal' unless RUBY_PLATFORM.include?('linux')

    require 'pty'

    Dir.mktmpdir('msfconsole-backspace') do |directory|
      File.write(File.join(directory, 'config'), "[framework/features]\nskip_checksum_validation=true\n")
      env = {
        'LC_ALL' => 'C.UTF-8', 'TERM' => 'xterm', 'INPUTRC' => File::NULL,
        'MSF_CFGROOT_CONFIG' => directory
      }
      executable = File.expand_path('../../msfconsole', __dir__)
      PTY.spawn(env, RbConfig.ruby, executable, '-q', '-n', '--defer-module-loads') do |output, input, pid|
        output.winsize = [24, 80]
        input.binmode
        output.binmode
        buffer = ''.b
        read_until = lambda do |pattern|
          match = pattern.match(buffer)
          until match
            buffer << output.readpartial(4096)
            match = pattern.match(buffer)
          end
          buffer = match.post_match
          match
        end
        waited = false
        Timeout.timeout(45) do
          prompt = /msf[0-9]*[^\r\n]*?> /n
          read_until.call(prompt)
          aggregate_failures 'each edited value' do
            {
              'AuditAscii' => "ac\x7fb",
              'AuditDegree' => "a\u00b0\x7fb",
              'AuditChinese' => "a\u6d4b\u8bd5\x7f\x7fb"
            }.each do |key, value|
              input.write("setg #{key} #{value}\r")
              result = read_until.call(/#{key} => ([^\r\n]*)\r?\n/n)
              expect(result[1]).to eq('ab'), "#{key} produced #{result[1].dump}"
              read_until.call(prompt)
            end
          end
          input.write("exit\r")
          _, status = Process.wait2(pid)
          waited = true
          expect(status).to be_success
        end
      ensure
        unless waited
          begin
            Process.kill('TERM', pid)
            Process.wait(pid)
          rescue Errno::ESRCH, Errno::ECHILD
            nil
          end
        end
      end
    end
  end
end
