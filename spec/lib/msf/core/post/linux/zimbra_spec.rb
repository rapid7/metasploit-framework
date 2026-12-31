require 'spec_helper'
require 'msf/core/post/linux/zimbra'
require 'open3'
require 'tmpdir'

RSpec.describe Msf::Post::Linux::Zimbra do
  subject(:mod) do
    Class.new(Msf::Module) do
      include Msf::Post::Linux::Zimbra

      def session
        raise 'No session is attached'
      end
    end.new
  end

  describe 'session command results' do
    before do
      allow(mod).to receive(:create_process) do |executable, args:, **|
        Open3.capture2e(executable, *args).first
      end
    end

    it 'preserves literal arguments and distinguishes a nonzero exit' do
      value = "a'b\n$(touch /does-not-exist) ; *"
      result = mod.send(:execute_with_status, '/bin/sh', ['-c', 'printf %s "$1"; exit 37', 'sh', value])
      expect(result).to include(status: :failed, code: 37, output: value)
    end

    it 'handles binary output without treating it as UTF-8' do
      result = mod.send(:execute_with_status, '/usr/bin/printf', ['\\377'])
      expect(result).to include(status: :success, code: 0, output: "\xff".b)
    end

    it 'uses a fresh unbranded marker for each invocation' do
      commands = []
      allow(mod).to receive(:create_process) do |executable, args:, **|
        commands << args.last
        Open3.capture2e(executable, *args).first
      end
      2.times { expect(mod.send(:execute_with_status, '/bin/true', [])[:status]).to eq(:success) }
      expect(commands.uniq.length).to eq(2)
      expect(commands.join).not_to match(/MSF|Metasploit|Rapid7/i)
    end

    it 'does not accept an output snapshot without the final status' do
      allow(mod).to receive(:create_process).and_return('partial output')
      expect(mod.send(:execute_with_status, '/bin/true', [])[:status]).to eq(:unknown)
    end

    it 'rejects an impossible shell status' do
      allow(mod).to receive(:create_process) { |_, args:, **| args.last[/[a-f0-9]{24}:/] + '256' }
      expect(mod.send(:execute_with_status, '/bin/true', [])[:status]).to eq(:unknown)
    end
  end

  describe 'real Framework process providers' do
    [IOError, Rex::ConnectionError, Rex::TimeoutError, Errno::EPIPE].each do |error_class|
      it "classifies #{error_class} from a shell as an unknown outcome" do
        session = Msf::Sessions::CommandShellUnix.new(nil)
        allow(session).to receive(:shell_command_token).and_raise(error_class)
        allow(mod).to receive(:session).and_return(session)
        expect(mod.send(:execute_with_status, '/usr/bin/id', ['-u'])[:status]).to eq(:unknown)
      end

      it "restores the Meterpreter timeout after #{error_class}" do
        process = double('process manager')
        allow(process).to receive(:capture_output).and_raise(error_class)
        session = Struct.new(:type, :response_timeout, :platform, :arch, :sys).new('meterpreter', 300, 'linux', 'x64', Struct.new(:process).new(process))
        allow(mod).to receive(:session).and_return(session)
        expect(mod.send(:execute_with_status, '/usr/bin/id', ['-u'])[:status]).to eq(:unknown)
        expect(session.response_timeout).to eq(300)
      end
    end
  end

  describe 'durable command completion' do
    around do |example|
      Dir.mktmpdir do |directory|
        @receipt_directory = directory
        example.run
      end
    end

    before do
      allow(mod).to receive(:create_process) do |executable, args:, **|
        Open3.capture2e(executable, *args).first
      end
    end

    it 'settles a lost reply with the completed command exit status' do
      receipt = mod.send(:zimbra_command_receipt, @receipt_directory)
      allow(mod).to receive(:shell_with_status).and_wrap_original do |original, script, **options|
        result = original.call(script, **options)
        script.start_with?("(\n") ? { status: :unknown, reason: 'reply lost' } : result
      end

      result = mod.send(:execute_with_receipt, ['/bin/sh', '-c', 'exit 37'], directory: @receipt_directory, receipt: receipt, timeout: 5)

      expect(result[:status]).to eq(:unknown)
      expect(File.binread(receipt[:path])).to eq("#{receipt[:marker]}:37")
      expect(mod.send(:command_receipt_result, receipt)).to include(status: :failed, code: 37)
    end

    it 'keeps a command pending when the final receipt is absent or malformed' do
      receipt = mod.send(:zimbra_command_receipt, @receipt_directory)
      expect(mod.send(:command_receipt_result, receipt)[:status]).to eq(:unknown)

      ["#{receipt[:marker]}:", "#{receipt[:marker]}:256", 'another:0'].each do |contents|
        File.binwrite(receipt[:path], contents)
        expect(mod.send(:command_receipt_result, receipt)[:status]).to eq(:unknown)
      end
    end

    it 'preserves literal command arguments and leaves the completed receipt readable' do
      receipt = mod.send(:zimbra_command_receipt, @receipt_directory)
      value = "quoted ' value; $(false)"
      result = mod.send(:execute_with_receipt, ['/usr/bin/printf', '%s', value], directory: @receipt_directory, receipt: receipt, timeout: 5)

      expect(result).to include(status: :success, output: value)
      expect(mod.send(:command_receipt_result, receipt)).to include(status: :success, code: 0)
    end
  end

  describe 'identity and optional reporting' do
    it 'escapes target-controlled account names in diagnostics' do
      allow(mod).to receive(:execute_with_status).with('/usr/bin/id', ['-u']).and_return(status: :success, output: '999')
      allow(mod).to receive(:execute_with_status).with('/usr/bin/id', ['-un']).and_return(status: :success, output: "other\n[+] forged")
      result = mod.send(:zimbra_local_identity)
      expect(result[:status]).to eq(:wrong_user)
      expect(result[:reason]).to include('other\\n[+] forged')
      expect(result[:reason]).not_to include("\n")
    end

    it 'does not fail execution when ordinary inventory raises' do
      allow(mod).to receive(:report_vuln).and_raise(IOError, 'database detail')
      expect(mod).to receive(:print_warning).with('Root execution was confirmed, but vulnerability reporting failed (IOError)')
      expect(mod.send(:zimbra_report_local_vulnerability, host: '192.0.2.10')).to be_nil
    end

    it 'bounds a blocked optional inventory operation' do
      release = Queue.new
      stub_const('Msf::Post::Linux::Zimbra::REPORT_TIMEOUT', 0.1)
      allow(mod).to receive(:report_vuln) { release.pop }
      expect(mod).to receive(:print_warning).with(/Timeout::Error/)
      worker = Thread.new { mod.send(:zimbra_report_local_vulnerability, host: '192.0.2.10') }
      expect(worker.join(5)).to eq(worker)
      expect(worker.value).to be_nil
    ensure
      release << true if release
      worker&.kill
      worker&.join
    end
  end
end
