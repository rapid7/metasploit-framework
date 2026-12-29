# -*- coding: binary -*-

require 'spec_helper'
require 'msf/core' unless defined?(Msf::Post::Process)

RSpec.describe Msf::Post::Process do
  let(:session) { double('session', type: 'shell', platform: platform) }
  let(:subject_class) do
    Class.new(Msf::Post) do
      include Msf::Post::Process
    end
  end
  let(:post_mod) do
    mod = subject_class.new
    allow(mod).to receive(:session).and_return(session)
    mod
  end

  describe '#shell_get_processes' do
    context 'when platform is windows' do
      let(:platform) { 'windows' }

      it 'parses process names containing spaces or numbers, handles blank Session Name, and ignores headers and blank lines' do
        tasklist_output = <<~TASKLIST

          Image Name                     PID Session Name        Session#    Mem Usage
          ========================= ======== ================ =========== ============
          System Idle Process              0 Services                   0          8 K
          Application Frame Host        4312 Console                    1     24,512 K
          Agent 64 Service.exe          1234 Console                    1      5,000 K
          svchost.exe                    800                            0      3,988 K

        TASKLIST

        allow(post_mod).to receive(:cmd_exec).with('tasklist').and_return(tasklist_output)

        expect(post_mod.shell_get_processes).to eq([
          { 'name' => '[System Process]', 'pid' => 0 },
          { 'name' => 'System Idle Process', 'pid' => 0 },
          { 'name' => 'Application Frame Host', 'pid' => 4312 },
          { 'name' => 'Agent 64 Service.exe', 'pid' => 1234 },
          { 'name' => 'svchost.exe', 'pid' => 800 }
        ])
      end
    end

    context 'when platform is linux' do
      let(:platform) { 'linux' }

      it 'skips malformed ps aux lines without raising NoMethodError' do
        ps_output = <<~PS
          USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
          root         1  0.0  0.1  16900  9500 ?        Ss   10:00   0:01 /sbin/init
          truncated_line 2 0.0

          root        42  0.0  0.0      0     0 ?        I<   10:00   0:00 [kworker/0:0H]
        PS

        allow(post_mod).to receive(:command_exists?).with('ps').and_return(true)
        allow(post_mod).to receive(:cmd_exec).with('ps aux').and_return(ps_output)

        expect(post_mod.shell_get_processes).to eq([
          { 'name' => '/sbin/init', 'pid' => 1 },
          { 'name' => 'kworker/0:0H', 'pid' => 42 }
        ])
      end

      it 'falls back to /proc when ps aux returns no entries and ignores non-PID entries ending in digits' do
        allow(post_mod).to receive(:command_exists?).with('ps').and_return(true)
        allow(post_mod).to receive(:cmd_exec).with('ps aux').and_return("ps: unrecognized option: aux\n")
        allow(post_mod).to receive(:directory?).with('/proc').and_return(true)
        allow(post_mod).to receive(:dir).with('/proc/').and_return(['1', "42\n", 'tty0', 'acpi2', 'self'])
        allow(post_mod).to receive(:read_file).with('/proc/1/status').and_return("Name:\tsystemd\nState:\tS\n")
        allow(post_mod).to receive(:read_file).with('/proc/42/status').and_return(nil)

        expect(post_mod.shell_get_processes).to eq([
          { 'pid' => 1, 'name' => 'systemd' }
        ])
      end

      it 'raises an error when neither ps nor /proc exists' do
        allow(post_mod).to receive(:command_exists?).with('ps').and_return(false)
        allow(post_mod).to receive(:directory?).with('/proc').and_return(false)

        expect { post_mod.shell_get_processes }.to raise_error(
          RuntimeError,
          "Can't enumerate processes because `ps' command and `/proc' directory doesn't exist."
        )
      end
    end
  end
end
