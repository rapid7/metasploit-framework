require 'spec_helper'
require 'digest/md5'
require 'digest/sha1'
require 'msf/base/sessions/command_shell_windows'
require 'rex/text'
require 'tmpdir'

RSpec.describe Msf::Post::File do
  subject do
    described_mixin = described_class
    klass = Class.new do
      include described_mixin
    end
    klass.allocate
  end

  describe '#mkdir' do
    let(:path) { '/tmp/test_dir' }

    subject do
      described_mixin = described_class
      klass = Class.new do
        include described_mixin
        attr_accessor :session
        def cmd_exec(_cmd); ''; end
        def vprint_status(_msg); end
        def register_dir_for_cleanup(_path); end
      end
      obj = klass.allocate
      obj.session = double('session', type: 'shell', platform: 'linux')
      obj
    end

    before(:each) do
      allow(subject).to receive(:register_dir_for_cleanup)
    end

    it 'registers the directory for cleanup by default' do
      subject.mkdir(path)
      expect(subject).to have_received(:register_dir_for_cleanup).with(path)
    end

    it 'does not register the directory for cleanup when cleanup is false' do
      subject.mkdir(path, cleanup: false)
      expect(subject).not_to have_received(:register_dir_for_cleanup)
    end
  end

  describe '#_can_echo?' do
    [
      # printable examples
      { input: '', expected: true },
      { input: 'hello world', expected: true },
      { input: "hello 'world'", expected: true },
      { input: "!@^&*()_+[]{}:|<>?,./;'\\[]1234567890-='", expected: true },

      # non-printable character examples, or breaking characters such as new line or quotes etc
      { input: "a\nb\nc", expected: false },
      { input: "\xff\x00", expected: false },
      { input: "\x00\x01\x02\x03\x04\x1f", expected: false },
      { input: "hello \"world\"", expected: false },
      { input: "🐂", expected: false },
      { input: "%APPDATA%", expected: false },
      { input: "$HOME", expected: false }
    ].each do |test|
      it "should return #{test[:expected]} for #{test[:input].inspect}" do
        expect(subject.send(:_can_echo?, test[:input])).to eql(test[:expected])
      end
    end
  end
end

RSpec.describe Msf::Post::File do
  describe 'Unix shell path handling' do
    subject do
      described_mixin = described_class
      klass = Class.new do
        include described_mixin
        attr_accessor :session

        def register_dir_for_cleanup(_path); end

        def vprint_status(_message); end

        def print_warning(_message); end
      end
      obj = klass.allocate
      obj.session = session
      obj
    end

    let(:session) { double('session', type: 'shell', platform: 'linux') }
    let(:path) { "-path with spaces ' \" \$(touch injected) `touch injected` ; touch injected; wildcard*\nnext-line" }
    let(:escaped_path) { Shellwords.escape(path) }
    let(:escaped_option_path) { Shellwords.escape("./#{path}") }

    it 'expands environment variables while preserving other raw path characters' do
      allow(subject).to receive(:cmd_exec).with("printf '%s' ~").and_return('/home/user')
      allow(subject).to receive(:cmd_exec).with(%q{printf '%s' "${HOME-}"}).and_return('/home/user')

      expect(subject.expand_path("~/$HOME/$(touch injected);'*\nline")).to eq("/home/user//home/user/$(touch injected);'*\nline")
    end

    it 'POSIX-escapes the expanded path passed to cd at the final command boundary' do
      allow(subject).to receive(:expand_path).with(path).and_return(path)
      expect(session).to receive(:shell_command_token).with("cd #{escaped_option_path}")

      subject.cd(path)
    end

    it 'POSIX-escapes the raw path passed to mkdir at the final command boundary' do
      expect(subject).to receive(:cmd_exec).with("mkdir -p #{escaped_option_path}")

      subject.mkdir(path, cleanup: false)
    end

    it 'POSIX-escapes the raw path passed to dir when ls is available' do
      allow(subject).to receive(:command_exists?).with('ls').and_return(true)
      expect(session).to receive(:shell_command_token).with("ls #{escaped_option_path}").and_return('entry')

      expect(subject.dir(path)).to eq(['entry'])
    end

    it 'POSIX-escapes the raw path passed to the dir fallback' do
      allow(subject).to receive(:command_exists?).with('ls').and_return(false)
      directory = "#{path}/"
      expected_command = "for fn in #{Shellwords.escape(directory)}*; do printf '%s\n' \"$fn\"; done"
      expect(session).to receive(:shell_command_token).with(expected_command).and_return('entry')

      expect(subject.dir(path)).to eq(['entry'])
    end

    it 'POSIX-escapes the raw path passed to file? at the final command boundary' do
      expect(session).to receive(:shell_command_token).with("test -f #{escaped_path} && echo true").and_return('true')

      expect(subject.file?(path)).to be(true)
    end

    it 'POSIX-escapes the raw path passed to directory? at the final command boundary' do
      expect(session).to receive(:shell_command_token).with("test -d #{escaped_path} && echo true").and_return('true')

      expect(subject.directory?(path)).to be(true)
    end

    it 'POSIX-escapes the raw path passed to exist? and its exists? alias at each final command boundary' do
      expect(subject).to receive(:cmd_exec).with("test -e #{escaped_path} && echo true").twice.and_return('true')

      expect(subject.exist?(path)).to be(true)
      expect(subject.exists?(path)).to be(true)
    end

    it 'avoids test -e on Solaris sessions in exist? and its exists? alias' do
      allow(session).to receive(:platform).and_return('solaris')
      expected_cmd = "(test -f #{escaped_path} || test -d #{escaped_path} || test -c #{escaped_path} || test -b #{escaped_path} || test -p #{escaped_path} || (test ! -h #{escaped_path} && ls -d -- #{escaped_path} >/dev/null 2>&1)) && echo true"
      expect(subject).to receive(:cmd_exec).with(expected_cmd).twice.and_return('true')

      expect(subject.exist?(path)).to be(true)
      expect(subject.exists?(path)).to be(true)
    end

    it 'POSIX-escapes the raw path passed to readable? at the final command boundary' do
      allow(subject).to receive(:exists?).with(path).and_return(true)
      allow(Rex::Text).to receive(:rand_text_alpha).with(8).and_return('ReadTest')
      expect(subject).to receive(:cmd_exec).with("test -r #{escaped_path} && echo ReadTest").and_return('ReadTest')

      expect(subject.readable?(path)).to be(true)
    end

    it 'POSIX-escapes the raw path passed to read_file when cat is available' do
      allow(subject).to receive(:readable?).with(path).and_return(true)
      allow(subject).to receive(:command_exists?).with('cat').and_return(true)
      expect(session).to receive(:shell_command_token).with("cat < #{escaped_path}").and_return('file contents')

      expect(subject.read_file(path)).to eq('file contents')
    end

    it 'POSIX-escapes the raw path passed to the read_file fallback' do
      allow(subject).to receive(:readable?).with(path).and_return(true)
      allow(subject).to receive(:command_exists?).with('cat').and_return(false)
      expect(session).to receive(:shell_command_token).with("while read line; do echo $line; done < #{escaped_path}").and_return('file contents')

      expect(subject.read_file(path)).to eq('file contents')
    end

    it 'POSIX-escapes the raw path passed to md5sum at the final command boundary' do
      digest = Digest::MD5.hexdigest('file contents')
      expect(session).to receive(:shell_command_token).with("md5sum < #{escaped_path}").and_return(digest)

      expect(subject.file_remote_digestmd5(path, util: 'md5sum')).to eq(digest)
    end

    it 'POSIX-escapes the raw path passed to sha1sum at the final command boundary' do
      digest = Digest::SHA1.hexdigest('file contents')
      expect(session).to receive(:shell_command_token).with("sha1sum < #{escaped_path}").and_return(digest)

      expect(subject.file_remote_digestsha1(path, util: 'sha1sum')).to eq(digest)
    end

    it 'POSIX-escapes the raw path passed to lsattr at the final command boundary' do
      command_path = "./#{path}"
      expect(subject).to receive(:cmd_exec).with("lsattr -l #{escaped_option_path}").and_return("#{command_path} Immutable\n")

      expect(subject.attributes(path)).to eq(['Immutable'])
    end

    it 'POSIX-escapes the raw path passed to stat at the final command boundary' do
      allow(subject).to receive(:command_exists?).with('stat').and_return(true)
      expect(session).to receive(:shell_command_token).with("stat --format='%d,%i,%h,%u,%g,%t,%s,%B,%o,%X,%Y,%Z,%f' #{escaped_option_path}").and_return('1,2,3,4,5,6,14,8,9,10,11,12,1')

      expect(subject.send(:stat, path).size).to eq(14)
    end

    context 'with a real POSIX shell' do
      around do |example|
        Dir.mktmpdir do |remote_working_directory|
          @remote_working_directory = remote_working_directory
          example.run
        end
      end

      let(:raw_paths) do
        [
          'name with spaces',
          "name'with'single-quotes",
          'name"with"double-quotes',
          '$(touch command-substitution-injected)',
          '`touch backtick-substitution-injected`',
          "'; touch semicolon-injected; #",
          'name;with;semicolons',
          'wildcard*',
          '-leading-dash',
          "embedded\nnewline"
        ]
      end

      before do
        allow(session).to receive(:shell_command_token) do |command, *_args|
          IO.popen(['/bin/sh', '-c', command], chdir: @remote_working_directory, err: %i[child out], &:read)
        end
        allow(subject).to receive(:print_warning)
        allow(subject).to receive(:register_dir_for_cleanup)
        allow(subject).to receive(:vprint_status)
        allow(subject).to receive(:command_exists?).with('cat').and_return(true)
      end

      it 'preserves raw filenames without executing shell metacharacters' do
        raw_paths.each_with_index do |raw_path, index|
          contents = "file contents #{index}\n"
          ::File.binwrite(::File.join(@remote_working_directory, raw_path), contents)

          aggregate_failures(raw_path.inspect) do
            expect(subject.file?(raw_path)).to be(true)
            expect(subject.exist?(raw_path)).to be(true)
            expect(subject.exists?(raw_path)).to be(true)
            expect(subject.readable?(raw_path)).to be(true)
            expect(subject.read_file(raw_path)).to eq(contents)
          end
        end

        injected_paths = %w[command-substitution-injected backtick-substitution-injected semicolon-injected]
        expect(injected_paths.select { |injected_path| ::File.exist?(::File.join(@remote_working_directory, injected_path)) }).to be_empty
      end

      it 'preserves a wildcard filename through the fallback read command' do
        allow(subject).to receive(:command_exists?).with('cat').and_return(false)
        ::File.binwrite(::File.join(@remote_working_directory, 'wildcard*'), "literal wildcard\n")
        ::File.binwrite(::File.join(@remote_working_directory, 'wildcard-decoy'), "decoy\n")

        expect(subject.read_file('wildcard*')).to eq("literal wildcard\n")
      end

      it 'preserves raw directory and entry names through the fallback listing command' do
        allow(subject).to receive(:command_exists?).with('ls').and_return(false)
        raw_directory = %q{-fallback ' " $(touch injected) `touch injected` ; touch injected; wildcard*}
        decoy_directory = raw_directory.sub('*', 'decoy')
        entry = %q{entry ' " $(touch injected) `touch injected` ; touch injected; wildcard*}
        ::Dir.mkdir(::File.join(@remote_working_directory, raw_directory))
        ::Dir.mkdir(::File.join(@remote_working_directory, decoy_directory))
        ::File.binwrite(::File.join(@remote_working_directory, raw_directory, entry), '')

        expect(subject.dir(raw_directory)).to eq([entry])
        expect(::File.exist?(::File.join(@remote_working_directory, 'injected'))).to be(false)
      end

      it 'preserves a raw path through POSIX creation, permission, mutation, and cleanup commands' do
        subject.mkdir(path, cleanup: false)
        allow(subject).to receive(:command_exists?).with('ls').and_return(true)
        source = "#{path}/-source"
        copied = "#{path}/-copied"
        renamed = "#{path}/-renamed"

        aggregate_failures do
          expect(subject.directory?(path)).to be(true)
          expect(subject.write_file(source, '')).to be(true)
          expect(subject.append_file(source, "file contents\n")).to be(true)
          expect(subject.dir(path)).to include('-source')
          expect(subject.writable?(source)).to be(true)
          expect(subject.chmod(source, 0o700)).to be_a(String)
          expect(subject.executable?(source)).to be(true)
          expect(subject.copy_file(source, copied)).to be(true)
          expect(subject.rename_file(copied, renamed)).to be(true)
          expect(subject.rm_f(source, renamed)).to be_an(Array)
          expect(subject.rm_rf(path)).to be_an(Array)
        end

        expect(::File.exist?(::File.join(@remote_working_directory, 'injected'))).to be(false)
      end
    end
  end
end

RSpec.describe Msf::Post::File do
  describe 'Windows shell path handling' do
    subject do
      described_mixin = described_class
      klass = Class.new do
        include described_mixin
        attr_accessor :session
      end
      obj = klass.allocate
      obj.session = session
      obj
    end

    let(:session) { double('session', type: 'shell', platform: 'windows') }
    let(:path) { %q{C:\path with ' " %TEMP% & whoami | cmd ^ semicolon; $() `whoami` wildcard*} }
    let(:escaped_path) { Msf::Sessions::CommandShellWindows.to_cmd([path]) }

    before do
      allow(session).to receive(:to_cmd) { |args| Msf::Sessions::CommandShellWindows.to_cmd(args) }
    end

    it 'expands cmd.exe environment variables without evaluating the rest of the raw path' do
      allow(subject).to receive(:cmd_exec).with('echo %TEMP%').and_return('C:\Temp')

      expect(subject.expand_path(path)).to eq(path.sub('%TEMP%') { 'C:\Temp' })
    end

    it 'expands standard cmd.exe environment variables containing parentheses' do
      allow(subject).to receive(:cmd_exec).with('echo %ProgramFiles(x86)%').and_return('C:\Program Files (x86)')

      expect(subject.expand_path('%ProgramFiles(x86)%\Vendor')).to eq('C:\Program Files (x86)\Vendor')
    end

    it 'does not expand unrecognized cmd.exe environment variables containing parentheses' do
      expect(subject).not_to receive(:cmd_exec)

      expect(subject.expand_path('%ProgramFiles(whoami)%\Vendor')).to eq('%ProgramFiles(whoami)%\Vendor')
    end

    it 'encodes a raw path passed to file? inside the cmd.exe command' do
      expect(subject).to receive(:cmd_exec).with("cmd.exe /C IF exist #{escaped_path} ( echo true )").and_return('')

      expect(subject.file?(path)).to be(false)
    end

    it 'encodes a raw path passed to read_file inside the cmd.exe command' do
      allow(subject).to receive(:readable?).with(path).and_return(true)
      expect(session).to receive(:shell_command_token).with("type #{escaped_path}").and_return('file contents')

      expect(subject.read_file(path)).to eq('file contents')
    end

    it 'encodes the raw path passed to exist? and its exists? alias' do
      expect(subject).to receive(:cmd_exec).with("cmd.exe /C IF exist #{escaped_path} ( echo true )").twice.and_return('true')

      expect(subject.exist?(path)).to be(true)
      expect(subject.exists?(path)).to be(true)
    end

    it 'rejects a line break before sending a cmd.exe path command' do
      expect(subject).not_to receive(:cmd_exec)

      expect { subject.file?("#{path}\r\nwhoami") }.to raise_error(ArgumentError, /cannot contain carriage returns or line feeds/)
    end
  end
end

RSpec.describe Msf::Post::File do
  describe 'PowerShell path handling' do
    subject do
      described_mixin = described_class
      klass = Class.new do
        include described_mixin
        attr_accessor :session
      end
      obj = klass.allocate
      obj.session = double('session', type: 'powershell', platform: 'windows')
      obj
    end

    let(:path) { "C:\\path with '\u2018\u2019\u201A\u201B \" \$(whoami) `whoami` ; wildcard*\nline" }
    let(:literal_path) { "'C:\\path with ''\u2018\u2018\u2019\u2019\u201A\u201A\u201B\u201B \" \$(whoami) `whoami` ; wildcard*\nline'" }

    it 'creates a literal PowerShell string from the raw path' do
      expect(subject.send(:_powershell_literal, path)).to eq(literal_path)
    end

    it 'doubles every PowerShell single-quote delimiter in a literal string' do
      expect(subject.send(:_powershell_literal, "'\u2018\u2019\u201A\u201B")).to eq("'''\u2018\u2018\u2019\u2019\u201A\u201A\u201B\u201B'")
    end

    it 'passes a literal string to PowerShell environment expansion' do
      expect(subject).to receive(:cmd_exec).with("[Environment]::ExpandEnvironmentVariables(#{literal_path})").and_return(path)

      expect(subject.expand_path(path)).to eq(path)
    end

    it 'uses the literal raw path in the file? PowerShell script' do
      expect(subject).to receive(:cmd_exec).with("[System.IO.File]::Exists(#{literal_path})").and_return('True')

      expect(subject.file?(path)).to be(true)
    end

    it 'uses the literal raw path in the readable? PowerShell script' do
      allow(Rex::Text).to receive(:rand_text_alpha).with(8).and_return('ReadTest')
      allow(subject).to receive(:exists?).with(path).and_return(true)
      allow(subject).to receive(:directory?).with(path).and_return(false)
      expect(subject).to receive(:cmd_exec).with("[System.IO.File]::OpenRead(#{literal_path});if($?){echo          ReadTest}").and_return('ReadTest')

      expect(subject.readable?(path)).to be(true)
    end

    it 'uses the literal raw path in exist? and its exists? alias' do
      expect(subject).to receive(:cmd_exec).with("Test-Path -LiteralPath #{literal_path}").twice.and_return('True')

      expect(subject.exist?(path)).to be(true)
      expect(subject.exists?(path)).to be(true)
    end

    it 'uses the literal raw path in the PowerShell read script' do
      expect(subject).to receive(:cmd_exec) do |command|
        expect(command).to include("[System.IO.File]::ReadAllBytes(#{literal_path})")
        ''
      end

      expect(subject.send(:_read_file_powershell_fragment, path, 65_536)).to be_nil
    end

    it 'uses the literal raw path in the PowerShell write script' do
      allow(Rex::Text).to receive(:rand_text_alpha).with(32).and_return('WriteTest')
      expect(subject).to receive(:cmd_exec) do |command|
        expect(command).to include("$filestream = [System.IO.File]::Open(#{literal_path},")
        '1 Done'
      end

      expect(subject.send(:_write_file_powershell_fragment, path, 'A', 0, 1000)).to be(true)
    end
  end
end

RSpec.describe Msf::Post::File do
  describe '#find_writable_directories' do
    subject do
      described_mixin = described_class
      klass = Class.new do
        include described_mixin
        attr_accessor :session

        def cmd_exec(*_args)
          ''
        end

        def create_process(*_args, **_kwargs); ''; end
        def print_warning(_msg); end
        def print_error(_msg); end
        def elog(*_args); end
      end
      obj = klass.allocate
      obj.session = double('session', platform: 'linux', type: 'shell')
      obj
    end

    context 'on Windows' do
      before(:each) do
        allow(subject.session).to receive(:platform).and_return('windows')
      end

      it 'raises an error' do
        expect { subject.find_writable_directories }.to raise_error(RuntimeError, /does not support Windows/)
      end
    end

    it 'raises an error for relative paths' do
      expect { subject.find_writable_directories(path: 'relative/path') }.to raise_error(ArgumentError, /absolute path/)
    end

    it 'raises an error for negative max_depth' do
      expect { subject.find_writable_directories(max_depth: -1) }.to raise_error(ArgumentError, /max_depth must not be negative/)
    end

    context 'on Unix' do
      it 'returns writable directories' do
        allow(subject).to receive(:cmd_exec).and_return("/tmp\n/var/tmp\n")
        expect(subject.find_writable_directories).to eq(['/tmp', '/var/tmp'])
      end

      it 'filters out non-absolute paths and error lines' do
        allow(subject).to receive(:cmd_exec).and_return("/tmp\nfind: permission denied\n/var/tmp\n")
        expect(subject.find_writable_directories).to eq(['/tmp', '/var/tmp'])
      end

      it 'returns an empty array when no directories are found' do
        allow(subject).to receive(:cmd_exec).and_return('')
        expect(subject.find_writable_directories).to eq([])
      end

      it 'passes the timeout to cmd_exec' do
        expect(subject).to receive(:cmd_exec).with('find / -maxdepth 2 -type d -writable', nil, 15).and_return("/tmp\n")
        subject.find_writable_directories
      end

      it 'passes a custom timeout to cmd_exec' do
        expect(subject).to receive(:cmd_exec).with('find / -maxdepth 2 -type d -writable', nil, 60).and_return("/tmp\n")
        subject.find_writable_directories(timeout: 60)
      end

      it 'uses default timeout when timeout is 0' do
        expect(subject).to receive(:cmd_exec).with('find / -maxdepth 2 -type d -writable', nil, 15).and_return("/tmp\n")
        subject.find_writable_directories(timeout: 0)
      end

      it 'warns when max_depth is greater than 2' do
        expect(subject).to receive(:print_warning).with(/Large max_depth/)
        allow(subject).to receive(:cmd_exec).and_return("/tmp\n")
        subject.find_writable_directories(max_depth: 5)
      end

      it 'does not warn when max_depth is 2 or less' do
        expect(subject).not_to receive(:print_warning)
        allow(subject).to receive(:cmd_exec).and_return("/tmp\n")
        subject.find_writable_directories(max_depth: 2)
      end

      it 'passes -maxdepth 0 to search only the base directory' do
        expect(subject).to receive(:cmd_exec).with('find / -maxdepth 0 -type d -writable', nil, 15).and_return("/\n")
        expect(subject.find_writable_directories(max_depth: 0)).to eq(['/'])
      end

      it 'POSIX-escapes a custom path at the final command boundary' do
        allow(subject).to receive(:print_warning)
        raw_path = '/var/with spaces* $(touch injected)'
        expect(subject).to receive(:cmd_exec).with("find #{Shellwords.escape(raw_path)} -maxdepth 3 -type d -writable", nil, 15).and_return("#{raw_path}/tmp\n")

        expect(subject.find_writable_directories(path: raw_path, max_depth: 3)).to eq(["#{raw_path}/tmp"])
      end

      it 'returns nil on failure' do
        allow(subject).to receive(:cmd_exec).and_raise(RuntimeError, 'connection failed')
        allow(subject).to receive(:print_error)
        allow(subject).to receive(:elog)
        expect(subject.find_writable_directories).to be_nil
      end
    end
  end

  describe '#writable?' do
    subject do
      described_mixin = described_class
      klass = Class.new do
        include described_mixin
        attr_accessor :session
        def cmd_exec(_cmd); ''; end
        def create_process(*_args, **_kwargs); ''; end
      end
      obj = klass.allocate
      obj.session = double('session')
      obj
    end

    before(:each) do
      allow(Rex::Text).to receive(:rand_text_alpha_upper).and_return('TESTTOKEN')
    end

    context 'on a Windows shell session' do
      before(:each) do
        allow(subject.session).to receive(:type).and_return('shell')
        allow(subject.session).to receive(:platform).and_return('windows')
        allow(subject.session).to receive(:to_cmd) { |args| "\"#{args.first}\"" }
        allow(subject).to receive(:directory?).and_return(false)
      end

      it 'returns true when the file is writable' do
        allow(subject).to receive(:file?).with('C:\\writable.txt').and_return(true)
        allow(subject).to receive(:create_process).and_return('TESTTOKEN')
        expect(subject.writable?('C:\\writable.txt')).to be true
      end

      it 'returns false when the file is not writable' do
        allow(subject).to receive(:file?).with('C:\\locked.txt').and_return(true)
        allow(subject).to receive(:create_process).and_return('')
        expect(subject.writable?('C:\\locked.txt')).to be false
      end

      it 'returns true when the directory is writable' do
        allow(subject).to receive(:directory?).with('C:\\somedir').and_return(true)
        allow(Rex::Text).to receive(:rand_text_alpha).and_return('RANDFILE')
        allow(subject).to receive(:create_process)
          .with('cmd.exe', args: ['/C', 'type nul >> "C:\\somedir\\RANDFILE.tmp" 2>nul && del "C:\\somedir\\RANDFILE.tmp" && echo TESTTOKEN'])
          .and_return('TESTTOKEN')
        expect(subject.writable?('C:\\somedir')).to be true
      end

      it 'returns false when the directory is not writable' do
        allow(subject).to receive(:directory?).with('C:\\somedir').and_return(true)
        allow(Rex::Text).to receive(:rand_text_alpha).and_return('RANDFILE')
        allow(subject).to receive(:create_process).and_return('')
        expect(subject.writable?('C:\\somedir')).to be false
      end

      it 'returns false when the path does not exist' do
        allow(subject).to receive(:directory?).with('C:\\missing').and_return(false)
        allow(subject).to receive(:file?).with('C:\\missing').and_return(false)
        expect(subject.writable?('C:\\missing')).to be false
      end

      it 'issues the correct cmd.exe command' do
        allow(subject).to receive(:file?).with('C:\\test.txt').and_return(true)
        expect(subject).to receive(:create_process)
          .with('cmd.exe', args: ['/C', 'type nul >> "C:\\test.txt" 2>nul && echo TESTTOKEN'])
          .and_return('')
        subject.writable?('C:\\test.txt')
      end
    end

    context 'on a Windows meterpreter session' do
      let(:mock_fs)             { double('fs') }
      let(:mock_fs_file)        { double('fs_file') }
      let(:mock_fd)             { double('fd') }
      let(:request_error_class) { Class.new(StandardError) }

      before(:each) do
        stub_const('Rex::Post::Meterpreter::RequestError', request_error_class)
        allow(subject.session).to receive(:type).and_return('meterpreter')
        allow(subject.session).to receive(:platform).and_return('windows')
        allow(subject.session).to receive(:fs).and_return(mock_fs)
        allow(mock_fs).to receive(:file).and_return(mock_fs_file)
        allow(mock_fd).to receive(:close)
        allow(subject).to receive(:directory?).and_return(false)
      end

      it 'returns true when the file is writable' do
        allow(subject).to receive(:file?).with('C:\\writable.txt').and_return(true)
        allow(mock_fs_file).to receive(:new).and_return(mock_fd)
        expect(subject.writable?('C:\\writable.txt')).to be true
      end

      it 'returns false when opening the file raises a RequestError' do
        allow(subject).to receive(:file?).with('C:\\locked.txt').and_return(true)
        allow(mock_fs_file).to receive(:new).and_raise(request_error_class)
        expect(subject.writable?('C:\\locked.txt')).to be false
      end

      it 'opens the file with write mode' do
        allow(subject).to receive(:file?).with('C:\\test.txt').and_return(true)
        expect(mock_fs_file).to receive(:new).with('C:\\test.txt', 'wb').and_return(mock_fd)
        subject.writable?('C:\\test.txt')
      end

      it 'returns false for a non-file path' do
        allow(subject).to receive(:directory?).with('C:\\somedir').and_return(false)
        allow(subject).to receive(:file?).with('C:\\somedir').and_return(false)
        expect(mock_fs_file).not_to receive(:new)
        expect(subject.writable?('C:\\somedir')).to be false
      end

      it 'returns true when the directory is writable' do
        allow(subject).to receive(:directory?).with('C:\\somedir').and_return(true)
        allow(Rex::Text).to receive(:rand_text_alpha).and_return('RANDFILE')
        allow(mock_fs_file).to receive(:new).with('C:\\somedir\\RANDFILE.tmp', 'wb').and_return(mock_fd)
        allow(mock_fs_file).to receive(:rm).with('C:\\somedir\\RANDFILE.tmp')
        expect(subject.writable?('C:\\somedir')).to be true
      end

      it 'returns false when the directory is not writable' do
        allow(subject).to receive(:directory?).with('C:\\somedir').and_return(true)
        allow(Rex::Text).to receive(:rand_text_alpha).and_return('RANDFILE')
        allow(mock_fs_file).to receive(:new).with('C:\\somedir\\RANDFILE.tmp', 'wb').and_raise(request_error_class)
        expect(subject.writable?('C:\\somedir')).to be false
      end
    end

    context 'on a Windows PowerShell session' do
      before(:each) do
        allow(subject.session).to receive(:type).and_return('powershell')
        allow(subject.session).to receive(:platform).and_return('windows')
        allow(subject).to receive(:directory?).and_return(false)
      end

      it 'returns true when the file is writable' do
        allow(subject).to receive(:file?).with('C:\\writable.txt').and_return(true)
        allow(subject).to receive(:create_process).and_return('TESTTOKEN')
        expect(subject.writable?('C:\\writable.txt')).to be true
      end

      it 'returns false for a non-file path' do
        allow(subject).to receive(:directory?).with('C:\\somedir').and_return(false)
        allow(subject).to receive(:file?).with('C:\\somedir').and_return(false)
        expect(subject.writable?('C:\\somedir')).to be false
      end

      it 'returns true when the directory is writable' do
        allow(subject).to receive(:directory?).with('C:\\somedir').and_return(true)
        allow(Rex::Text).to receive(:rand_text_alpha).and_return('RANDFILE')
        allow(subject).to receive(:create_process)
          .with('powershell.exe', args: ['-NoProfile', '-Command', "$f=[System.IO.File]::Create('C:\\somedir\\RANDFILE.tmp');if($?){$f.Close();[System.IO.File]::Delete('C:\\somedir\\RANDFILE.tmp');echo TESTTOKEN}"])
          .and_return('TESTTOKEN')
        expect(subject.writable?('C:\\somedir')).to be true
      end

      it 'returns false when the directory is not writable' do
        allow(subject).to receive(:directory?).with('C:\\somedir').and_return(true)
        allow(Rex::Text).to receive(:rand_text_alpha).and_return('RANDFILE')
        allow(subject).to receive(:create_process).and_return('')
        expect(subject.writable?('C:\\somedir')).to be false
      end
    end

    context 'on a Unix shell session' do
      before(:each) do
        allow(subject.session).to receive(:type).and_return('shell')
        allow(subject.session).to receive(:platform).and_return('linux')
      end

      it 'returns true when test -w succeeds' do
        allow(subject).to receive(:cmd_exec).and_return('true')
        expect(subject.writable?('/tmp/file')).to be true
      end

      it 'returns false when test -w fails' do
        allow(subject).to receive(:cmd_exec).and_return('')
        expect(subject.writable?('/etc/shadow')).to be false
      end
    end
  end
end
