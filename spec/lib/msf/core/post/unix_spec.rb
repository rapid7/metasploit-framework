# -*- coding: binary -*-

require 'spec_helper'
require 'msf/core' unless defined?(Msf::Post::Unix)

RSpec.describe Msf::Post::Unix do
  let(:platform) { 'linux' }
  let(:session) { double('session', type: 'shell', platform: platform) }
  let(:subject_class) do
    Class.new(Msf::Post) do
      include Msf::Post::Common
      include Msf::Post::File
      include Msf::Post::Unix
    end
  end
  let(:post_mod) do
    mod = subject_class.new
    allow(mod).to receive(:session).and_return(session)
    mod
  end

  describe '#get_users' do
    it 'returns an empty array when no passwd file exists' do
      allow(post_mod).to receive(:file_exist?).and_return(false)

      expect(post_mod.get_users).to eq([])
    end

    it 'returns an empty array when read_file returns nil' do
      allow(post_mod).to receive(:file_exist?).with('/etc/passwd').and_return(true)
      allow(post_mod).to receive(:read_file).with('/etc/passwd').and_return(nil)

      expect(post_mod.get_users).to eq([])
    end

    it 'parses passwd entries and skips comments and blank lines' do
      allow(post_mod).to receive(:file_exist?).with('/etc/passwd').and_return(true)
      allow(post_mod).to receive(:read_file).with('/etc/passwd').and_return(
        "# comment\n\nroot:x:0:0:root:/root:/bin/bash\n"
      )

      expect(post_mod.get_users).to eq([
        { name: 'root', uid: '0', gid: '0', info: 'root', dir: '/root', shell: '/bin/bash' }
      ])
    end
  end

  describe '#get_groups' do
    it 'returns an empty array when read_file returns nil' do
      allow(post_mod).to receive(:file_exist?).with('/etc/group').and_return(true)
      allow(post_mod).to receive(:read_file).with('/etc/group').and_return(nil)

      expect(post_mod.get_groups).to eq([])
    end
  end

  describe '#enum_user_directories' do
    it 'ignores nil passwd reads and missing home base directories' do
      allow(post_mod).to receive(:file_exist?).with('/etc/passwd').and_return(true)
      allow(post_mod).to receive(:read_file).with('/etc/passwd').and_return(nil)
      allow(post_mod).to receive(:directory?).with('/home').and_return(false)

      expect(post_mod.enum_user_directories).to eq([])
    end

    it 'preserves valid directory names including ones with leading/trailing spaces or ls: prefix' do
      allow(post_mod).to receive(:file_exist?).with('/etc/passwd').and_return(false)
      allow(post_mod).to receive(:directory?).with('/home').and_return(true)
      allow(post_mod).to receive(:cmd_exec).with('ls /home').and_return(" alice\nls:bob\nzoe \n")

      expect(post_mod.enum_user_directories).to eq(['/home/ alice', '/home/ls:bob', '/home/zoe '])
    end
  end

  describe '#whoami' do
    it 'resolves the effective username from /proc/<pid>/status and /etc/passwd when real and effective UIDs differ' do
      allow(post_mod).to receive(:get_session_pid).and_return("1234\n")
      allow(post_mod).to receive(:read_file).with('/proc/1234/status').and_return("Name:\tbash\nUid:\t1000\t0\t0\t0\n")
      allow(post_mod).to receive(:read_file).with('/etc/passwd').and_return("root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/sh\n")

      expect(post_mod.whoami).to eq('root')
    end

    it 'falls back to id -un when /proc/<pid>/status is unavailable (macOS/BSD/Solaris)' do
      allow(post_mod).to receive(:get_session_pid).and_return('1234')
      allow(post_mod).to receive(:read_file).with('/proc/1234/status').and_return(nil)
      allow(post_mod).to receive(:cmd_exec_with_result).with('id -un').and_return(["bob\n", true])

      expect(post_mod.whoami).to eq('bob')
    end

    it 'falls back to whoami when /etc/passwd lacks the UID and id -un fails' do
      allow(post_mod).to receive(:get_session_pid).and_return('1234')
      allow(post_mod).to receive(:read_file).with('/proc/1234/status').and_return("Uid:\t2000\t2000\t2000\t2000\n")
      allow(post_mod).to receive(:read_file).with('/etc/passwd').and_return("root:x:0:0:root:/root:/bin/bash\n")
      allow(post_mod).to receive(:cmd_exec_with_result).with('id -un').and_return(['id: cannot find name for user ID 2000', false])
      allow(post_mod).to receive(:cmd_exec_with_result).with('whoami').and_return(["ldapuser\n", true])

      expect(post_mod.whoami).to eq('ldapuser')
    end
  end
end
