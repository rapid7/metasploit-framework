require 'spec_helper'
require 'tmpdir'

RSpec.describe 'auxiliary/admin/networking/mikrotik_mikrotrick_ssh' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:mod) do
    load_and_create_module(module_type: 'auxiliary', reference_name: 'admin/networking/mikrotik_mikrotrick_ssh')
  end

  let(:directory) { Dir.mktmpdir('mikrotrick-module-') }
  let(:recovery) { Msf::Exploit::Remote::SSH::Mikrotrick::AccountRecovery.new(directory: directory, host: '192.0.2.10', port: 2222) }
  let(:console) { instance_double(Msf::Exploit::Remote::SSH::Mikrotrick) }
  let(:output) { Rex::Ui::Text::Output::Buffer.new }
  let(:marker) { 'm' * 18 }
  let(:record) do
    { 'host' => '192.0.2.10', 'port' => 2222, 'username' => 'lab_user', 'password' => 'Example-password-123', 'token' => 'a' * 32, 'status' => 'pending' }
  end

  def prepare_module(instance)
    instance.datastore['RHOST'] = '192.0.2.10'
    instance.datastore['RPORT'] = 2222
    instance.datastore['AutoCheck'] = false
    instance.datastore['ACTION'] = 'AddUser'
    instance.datastore['NEW_USERNAME'] = record['username']
    instance.datastore['NEW_PASSWORD'] = record['password']
    instance.instance_variable_set(:@console, console)
    instance.instance_variable_set(:@routeros_version, Rex::Version.new('7.23.3'))
    instance.init_ui(nil, output)
    allow(instance).to receive(:account_recovery).and_return(recovery)
    allow(instance).to receive(:active_db?).and_return(false)
    instance
  end

  before do
    prepare_module(mod)
    allow(Rex::Text).to receive(:rand_text_alpha).with(18).and_return(marker)
    allow(Rex::Text).to receive(:rand_text_hex).with(32).and_return(record['token'])
  end

  after do
    FileUtils.remove_entry(directory)
  end

  describe '#check' do
    it 'returns Unknown when the version command is interrupted' do
      allow(mod).to receive(:close_console)
      allow(mod).to receive(:establish_console).and_raise(Msf::Exploit::Remote::SSH::Mikrotrick::UnexpectedReply, 'Console closed')

      expect(mod.check).to eq(Msf::Exploit::CheckCode::Unknown)
    end

    it 'returns Unknown when SSH disconnects without a recognized rejection' do
      allow(mod).to receive(:close_console)
      allow(mod).to receive(:establish_console).and_raise(Net::SSH::Disconnect, 'connection closed by remote host')

      expect(mod.check).to eq(Msf::Exploit::CheckCode::Unknown)
    end

    it 'returns Unknown when the SSH rekey times out' do
      allow(mod).to receive(:close_console)
      allow(mod).to receive(:establish_console).and_raise(Net::SSH::Timeout, 'timeout waiting for next packet')

      expect(mod.check).to eq(Msf::Exploit::CheckCode::Unknown)
    end

    it 'returns Safe for the recognized patched RouterOS rejection' do
      allow(mod).to receive(:close_console)
      allow(mod).to receive(:establish_console).and_raise(Msf::Exploit::Remote::SSH::Mikrotrick::Rejected, 'RouterOS rejected the pre-authentication rekey: disconnected:  (2)')

      expect(mod.check).to eq(Msf::Exploit::CheckCode::Safe)
    end
  end

  describe '#ssh_options' do
    it 'uses strict verification against the explicitly selected known_hosts file' do
      mod.datastore['SSHKnownHostsFile'] = '/tmp/router_known_hosts'

      expect(mod.ssh_options).to include(verify_host_key: :always, user_known_hosts_file: ['/tmp/router_known_hosts'], global_known_hosts_file: [])
    end

    it 'preserves the shared SSH defaults when no known_hosts file is selected' do
      expect(mod.ssh_options[:verify_host_key]).to eq(:never)
    end
  end

  describe '#add_user' do
    it 'saves the account credentials before sending a command that may lose its reply' do
      allow(console).to receive(:execute) do
        expect(JSON.parse(File.read(recovery.path))).to eq([record])
        raise Timeout::Error, 'Lost confirmation'
      end

      expect { mod.add_user }.to raise_error(Timeout::Error)
      expect(recovery.synchronize(&:read)).to eq([record])
    end

    it 'recovers an owned account on a fresh module instance without creating another account' do
      recovery.synchronize { |locked| locked.write([record]) }
      fresh = prepare_module(framework.modules.create('auxiliary/admin/networking/mikrotik_mikrotrick_ssh'))
      fresh.datastore['NEW_USERNAME'] = 'different_user'
      expect(console).to receive(:execute).once.with(a_string_including('name="lab_user" and comment="' + record['token'] + '"')).and_return("#{marker}owned")

      fresh.add_user

      expect(recovery.synchronize(&:read)).to eq([record.merge('status' => 'created')])
    end

    it 'reports a recovered account to the workspace selected for the current run' do
      recovery.synchronize { |locked| locked.write([record]) }
      fresh = prepare_module(framework.modules.create('auxiliary/admin/networking/mikrotik_mikrotrick_ssh'))
      allow(fresh).to receive(:active_db?).and_return(true)
      allow(fresh).to receive(:myworkspace_id).and_return(2)
      expect(console).to receive(:execute).once.and_return("#{marker}owned")
      expect(fresh).to receive(:create_credential_and_login).with(hash_including(workspace_id: 2, username: record['username'])).and_return(double('credential login'))

      fresh.add_user
    end

    it 'recovers the same account after reporting newly created credentials is interrupted' do
      expect(console).to receive(:execute).once.with(a_string_including('/user add ')).and_return("#{marker}created")
      allow(mod).to receive(:report_created_account).and_raise(Interrupt, 'Reporting interrupted')

      expect { mod.add_user }.to raise_error(Interrupt, 'Reporting interrupted')
      expect(recovery.synchronize(&:read)).to eq([record])

      fresh = prepare_module(framework.modules.create('auxiliary/admin/networking/mikrotik_mikrotrick_ssh'))
      fresh.datastore['NEW_USERNAME'] = 'different_user'
      expect(console).to receive(:execute).once.with(a_string_including('name="lab_user" and comment="' + record['token'] + '"')).and_return("#{marker}owned")

      fresh.add_user

      expect(output.dump_buffer).to include('Recovered full-privilege RouterOS account "lab_user"', record['password'])
      expect(recovery.synchronize(&:read)).to eq([record.merge('status' => 'created')])
    end

    it 'keeps an owned account pending if reporting its recovered credentials is interrupted' do
      recovery.synchronize { |locked| locked.write([record]) }
      expect(console).to receive(:execute).once.and_return("#{marker}owned")
      allow(mod).to receive(:report_created_account).and_raise(Interrupt, 'Reporting interrupted')

      expect { mod.add_user }.to raise_error(Interrupt, 'Reporting interrupted')
      expect(recovery.synchronize(&:read)).to eq([record])
    end

    it 'retries an absent pending account using the original credentials' do
      recovery.synchronize { |locked| locked.write([record]) }
      allow(console).to receive(:execute).and_return("#{marker}absent", "#{marker}created")
      expect(console).to receive(:execute).with(a_string_including('password="Example-password-123" comment="' + record['token'] + '"')).and_return("#{marker}created")

      mod.add_user

      expect(recovery.synchronize(&:read)).to eq([record.merge('status' => 'created')])
    end

    it 'keeps a conflicting pending attempt unresolved and preserves the existing account' do
      recovery.synchronize { |locked| locked.write([record]) }
      expect(console).to receive(:execute).once.and_return("#{marker}conflict")

      expect { mod.add_user }.to raise_error(Msf::Auxiliary::Failed, /ownership marker/)
      expect(recovery.synchronize(&:read)).to eq([record])
    end

    it 'allows an operator to resolve a reconciled attempt without changing the router' do
      recovery.synchronize { |locked| locked.write([record]) }
      mod.datastore['ResolvePendingAccount'] = true
      expect(console).not_to receive(:execute)

      mod.add_user

      expect(recovery.synchronize(&:read)).to eq([record.merge('status' => 'resolved')])
    end

    it 'can resolve the local recovery record while the router is unavailable' do
      recovery.synchronize { |locked| locked.write([record]) }
      mod.datastore['ResolvePendingAccount'] = true
      allow(mod).to receive(:close_console)
      expect(mod).not_to receive(:establish_console)

      mod.run

      expect(recovery.synchronize(&:read)).to eq([record.merge('status' => 'resolved')])
    end

    it 'records a duplicate-name refusal without replacing the account' do
      allow(console).to receive(:execute).and_return("#{marker}exists")

      expect { mod.add_user }.to raise_error(Msf::Auxiliary::Failed, /already exists/)
      expect(recovery.synchronize(&:read)).to eq([record.merge('status' => 'exists')])
    end

    it 'reports inactive credential storage while retaining the confirmed account details' do
      allow(console).to receive(:execute).and_return("#{marker}created")
      expect(mod).not_to receive(:create_credential_and_login)

      mod.add_user

      expect(output.dump_buffer).to include('credential database is inactive', recovery.path)
    end

    it 'records a created account as an untried SSH login' do
      allow(console).to receive(:execute).and_return("#{marker}created")
      allow(mod).to receive(:active_db?).and_return(true)
      allow(mod).to receive(:myworkspace_id).and_return(1)
      expect(mod).to receive(:create_credential_and_login).with(hash_including(username: 'lab_user', status: Metasploit::Model::Login::Status::UNTRIED)).and_return(double('credential login'))

      mod.add_user
    end

    it 'keeps the credentials and cleanup instructions available if database recording raises' do
      allow(console).to receive(:execute).and_return("#{marker}created")
      allow(mod).to receive(:active_db?).and_return(true)
      allow(mod).to receive(:myworkspace_id).and_return(1)
      allow(mod).to receive(:create_credential_and_login).and_raise(ActiveRecord::ActiveRecordError, 'Database unavailable')

      mod.add_user

      expect(output.dump_buffer).to include('Created full-privilege RouterOS account', record['password'], '/user remove', 'Could not record the account', recovery.path)
    end

    it 'reports an unacknowledged database write separately from account creation' do
      allow(console).to receive(:execute).and_return("#{marker}created")
      allow(mod).to receive(:active_db?).and_return(true)
      allow(mod).to receive(:myworkspace_id).and_return(1)
      allow(mod).to receive(:create_credential_and_login).and_return(nil)

      mod.add_user

      expect(output.dump_buffer).to include('Created full-privilege RouterOS account', 'did not confirm recording', recovery.path)
    end
  end
end
