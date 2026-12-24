require 'spec_helper'

RSpec.describe 'post/linux/gather/zimbra_unbound_file_access' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:mod) do
    load_and_create_module(module_type: 'post', reference_name: 'linux/gather/zimbra_unbound_file_access')
  end

  it 'refuses shell collection before target access unless recording was approved' do
    allow(mod.session).to receive(:type).and_return('shell')
    expect(mod).not_to receive(:zimbra_local_identity)
    expect(mod).not_to receive(:execute_with_status)
    expect { mod.run }.to raise_error(Msf::Post::Failed, /ALLOW_SHELL_RECORDING/)
  end

  it 'permits an explicitly approved shell recording path' do
    allow(mod.session).to receive(:type).and_return('shell')
    mod.datastore['ALLOW_SHELL_RECORDING'] = true
    expect(mod).to receive(:zimbra_local_identity).and_return(status: :unavailable, reason: 'reached identity check')
    expect { mod.run }.to raise_error(Msf::Post::Failed, /reached identity check/)
  end

  let(:files) { {} }
  let(:commands) { [] }
  let(:saved) { [] }
  let(:success) { { status: :success, code: 0, output: '' } }

  before do
    allow(mod).to receive(:session).and_return(double('session', type: 'meterpreter', session_host: '192.0.2.10'))
    allow(mod).to receive(:zimbra_loot_directory_error).and_return(nil)
    allow(mod).to receive(:zimbra_local_identity).and_return(status: :success, uid: 999)
    allow(mod).to receive(:execute_with_status) do |executable, args, **|
      commands << [executable, args]
      args == ['-r', '/etc/shadow'] ? { status: :failed, code: 1 } : success
    end
    allow(mod).to receive(:read_file) do |path|
      path.end_with?('/libexec/zmunbound') ? 'exec /opt/zimbra/common/sbin/unbound "$@"' : files[path]
    end
    allow(mod).to receive(:write_file) do |path, contents|
      files[path] = contents
      true
    end
    allow(mod).to receive(:execute_with_status).with('/bin/bash', anything, timeout: 20) do |_executable, args, **|
      expect(args.first(3)).to eq(['-o', 'pipefail', '-c'])
      expect(args.last).to include('/usr/bin/timeout', '-u root', '/usr/bin/head -c 1048577')
      path, contents = files.first
      marker = contents.lines.last.split(':').first
      { status: :failed, code: 1, output: "/etc/shadow:1: error: unknown keyword 'root'\n#{path}:8: error: unknown keyword '#{marker}'" }
    end
    allow(mod).to receive(:zimbra_store_loot) do |type, content_type, _host, data, filename, _info|
      saved << { type: type, content_type: content_type, data: data, filename: filename }
      { path: "/private/#{saved.length}", reporting: { status: :local_only } }
    end
    allow(mod).to receive(:report_vuln)
  end

  def removed_paths
    commands.select { |exe, _args| ['/bin/rm', '/bin/rmdir'].include?(exe) }
  end

  it 'rejects the 10.1.23 argument-free wrapper before creating a configuration' do
    wrapper = <<~SH
      if [[ "$#" -ne 0 ]]; then
        echo "Error: command-line arguments are not permitted" >&2
        exit 1
      fi
      exec /opt/zimbra/common/sbin/unbound
    SH
    allow(mod).to receive(:read_file).with('/opt/zimbra/libexec/zmunbound').and_return(wrapper)
    expect(mod).not_to receive(:write_file)
    expect(mod).not_to receive(:zimbra_store_loot)
    expect(mod).not_to receive(:report_vuln)

    expect { mod.run }.to raise_error(Msf::Post::Failed, /blocked in 10\.1\.23.*does not replace/)
    expect(commands.map(&:first)).not_to include('/bin/mkdir', '/bin/bash')
    expect(removed_paths).to be_empty
  end

  it 'accepts a generic Unix command shell on the Linux target' do
    shell = Msf::Sessions::CommandShellUnix.new(nil)
    expect(mod.session_incompatibility_reasons(shell)).to be_empty
  end

  it 'saves both results before reporting a privileged disclosure and removes only its configuration' do
    expect(mod).to receive(:report_vuln) { expect(saved.length).to eq(2) }
    mod.run
    config_path, config = files.first
    marker = config.lines.last.split(':').first
    expect(saved).to eq([
      { type: 'zimbra.unbound.diagnostics', content_type: 'text/plain', data: "/etc/shadow:1: error: unknown keyword 'root'\n#{config_path}:8: error: unknown keyword '#{marker}'", filename: 'unbound-diagnostics.txt' },
      { type: 'zimbra.unbound.reconstructed', content_type: 'application/octet-stream', data: "root\n", filename: 'shadow' }
    ])
    expect(removed_paths.map(&:first)).to eq(['/bin/rm', '/bin/rmdir'])
    expect(removed_paths.first.last).to eq(['-f', '--', files.keys.first])
    expect(removed_paths.last.last).to eq(['--', File.dirname(files.keys.first)])
  end

  it 'does not report a file already readable by zimbra as a privilege disclosure' do
    allow(mod).to receive(:execute_with_status).with('/usr/bin/test', ['-r', '/etc/shadow']).and_return(success)
    expect(mod).not_to receive(:report_vuln)
    mod.run
    expect(saved.length).to eq(2)
  end

  it 'does not remove a directory whose creation was unconfirmed' do
    allow(mod).to receive(:execute_with_status).with('/bin/mkdir', anything).and_return(status: :unknown)
    expect { mod.run }.to raise_error(Msf::Post::Failed, /create the private/)
    expect(removed_paths).to be_empty
    expect(saved).to be_empty
  end

  it 'removes the owned configuration after a partial write' do
    allow(mod).to receive(:write_file) do |path, _contents|
      files[path] = 'partial'
      false
    end
    expect { mod.run }.to raise_error(Msf::Post::Failed, /could not be verified/)
    expect(removed_paths.length).to eq(2)
    expect(saved).to be_empty
  end

  it 'cleans up when the operator interrupts the parser' do
    allow(mod).to receive(:execute_with_status).with('/bin/bash', anything, timeout: 20).and_raise(Interrupt)
    expect { mod.run }.to raise_error(Interrupt)
    expect(removed_paths.length).to eq(2)
    expect(saved).to be_empty
  end

  it 'does not report a finding when private persistence fails' do
    allow(mod).to receive(:zimbra_store_loot).and_raise(Errno::ENOSPC)
    expect(mod).not_to receive(:report_vuln)
    expect { mod.run }.to raise_error(Msf::Post::Failed, /save the recovered data locally/)
    expect(removed_paths.length).to eq(2)
  end

  it 'rejects a parser timeout even if diagnostics were already received' do
    allow(mod).to receive(:execute_with_status).with('/bin/bash', anything, timeout: 20).and_return(status: :failed, code: 124, output: 'partial')
    expect { mod.run }.to raise_error(Msf::Post::Failed, /configuration-error exit/)
    expect(removed_paths.length).to eq(2)
    expect(saved).to be_empty
  end
end
