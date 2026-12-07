# frozen_string_literal: true

require 'spec_helper'
require 'rbconfig'
require 'timeout'
require 'tmpdir'
require 'io/console'

RSpec.describe 'msfconsole terminal input' do
  # Starts msfconsole in a UTF-8 pseudo-terminal and yields a callable that
  # types `setg KEY VALUE`, presses Enter, and returns the stored value bytes.
  def with_utf8_console
    skip 'requires a Linux pseudo-terminal' unless RUBY_PLATFORM.include?('linux')

    require 'pty'

    Dir.mktmpdir('msfconsole-input') do |directory|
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
        prompt = /msf[0-9]*[^\r\n]*?> /n
        setg = lambda do |key, typed|
          input.write("setg #{key} ".b + typed.b + "\r".b)
          result = read_until.call(/#{key} => ([^\r\n]*)\r?\n/n)
          read_until.call(prompt)
          result[1]
        end
        waited = false
        Timeout.timeout(45) do
          read_until.call(prompt)
          yield setg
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

  it 'removes complete UTF-8 characters with Backspace' do
    with_utf8_console do |setg|
      aggregate_failures 'each edited value' do
        {
          'AuditAscii' => "ac\x7fb",
          'AuditDegree' => "a°\x7fb",
          'AuditChinese' => "a测试\x7f\x7fb"
        }.each do |key, typed|
          value = setg.call(key, typed)
          expect(value).to eq('ab'), "#{key} produced #{value.dump}"
        end
      end
    end
  end

  it 'discards bytes that cannot form a UTF-8 character and keeps the following input' do
    with_utf8_console do |setg|
      aggregate_failures 'each value' do
        {
          # Backspace cancels the incomplete character instead of the previous text
          'AuditIncompleteBackspace' => "\xC3\x7fab",
          # 0xC3 starts a two-byte character, which "a" cannot complete
          'AuditInvalidLead' => "\xC3ab",
          # 0xB0 is a continuation byte, which cannot start a character
          'AuditStrayContinuation' => "\xB0ab"
        }.each do |key, typed|
          value = setg.call(key, typed)
          expect(value).to eq('ab'), "#{key} produced #{value.dump}"
        end
      end
    end
  end

  it 'starts each prompt without the bytes of an unfinished character' do
    with_utf8_console do |setg|
      aggregate_failures 'both prompts' do
        expect(setg.call('AuditTrailing', "a\xC3")).to eq('a')
        # Carried over, 0xC3 and 0xA7 would form "ç". Alone, 0xA7 is discarded.
        expect(setg.call('AuditNextPrompt', "\xA7cd")).to eq('cd')
      end
    end
  end
end
