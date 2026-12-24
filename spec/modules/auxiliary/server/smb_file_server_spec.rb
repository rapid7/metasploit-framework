require 'spec_helper'

RSpec.describe 'auxiliary/server/smb_file_server' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:mod) do
    load_and_create_module(
      module_type: 'auxiliary',
      reference_name: 'server/smb_file_server'
    )
  end

  describe '#build_gss_provider' do
    it 'allows anonymous access and has no accounts when SMBUser is unset' do
      provider = mod.build_gss_provider
      expect(provider.allow_anonymous).to be(true)
      expect(provider.allow_guests).to be(false)
      expect(provider.get_account('anyone')).to be_nil
    end

    context 'when SMBUser is set' do
      before do
        mod.datastore['SMBUser'] = 'alice'
        mod.datastore['SMBPass'] = 'Passw0rd!'
      end

      it 'requires authentication by default' do
        expect(mod.build_gss_provider.allow_anonymous).to be(false)
      end

      it 'adds the account to the configured domain' do
        mod.datastore['SMBDomain'] = 'LAB'
        account = mod.build_gss_provider.get_account('ALICE', domain: 'lab')
        expect(account).not_to be_nil
        expect(account.password).to eq('Passw0rd!')
      end

      it 'keeps anonymous access when ALLOW_ANONYMOUS is enabled' do
        mod.datastore['ALLOW_ANONYMOUS'] = true
        expect(mod.build_gss_provider.allow_anonymous).to be(true)
      end
    end
  end

  describe '#setup' do
    it 'rejects a SHARE_PATH that is not a directory' do
      mod.datastore['SHARE_PATH'] = __FILE__
      expect { mod.setup }.to raise_error(Msf::Auxiliary::Failed, /SHARE_PATH must be an existing directory/)
    end

    it 'rejects disabling every SMB dialect family' do
      mod.datastore['SHARE_PATH'] = File.dirname(__FILE__)
      %w[SMB1 SMB2 SMB3].each { |option| mod.datastore[option] = false }
      expect { mod.setup }.to raise_error(Msf::Auxiliary::Failed, /At least one of SMB1, SMB2 or SMB3/)
    end

    it 'accepts an existing directory' do
      mod.datastore['SHARE_PATH'] = File.dirname(__FILE__)
      expect { mod.setup }.not_to raise_error
    end

    it 'rejects reserved share names' do
      mod.datastore['SHARE_PATH'] = File.dirname(__FILE__)
      %w[IPC$ admin$ C$].each do |name|
        mod.datastore['SHARE'] = name
        expect { mod.setup }.to raise_error(Msf::Auxiliary::Failed, /is reserved/)
      end
    end
  end

  # Rex::ServiceManager gives jobs on the same listener with the same anonymous policy and domain one shared RubySMB
  # server, so a second job must not silently join or change a server that was set up differently.
  describe '#start_service on a shared listener' do
    include_context 'Msf::Framework#threads cleaner'

    # a second instance of the already loaded module, like a second `run` from the console
    let(:other) { mod.replicant }

    let(:shared_dir) { File.dirname(__FILE__) }

    def configure(instance, share, **options)
      instance.datastore['SRVHOST'] = '127.0.0.1'
      instance.datastore['SRVPORT'] = 0 # an ephemeral port, both instances still map to the same service
      instance.datastore['SHARE'] = share
      instance.datastore['SHARE_PATH'] = shared_dir
      options.each { |key, value| instance.datastore[key.to_s] = value }
      allow(instance).to receive(:print_status)
    end

    after do
      other.cleanup
      mod.cleanup
    end

    it 'adds a second share to the same server when the settings match' do
      configure(mod, 'one')
      configure(other, 'two')
      mod.start_service
      other.start_service

      expect(other.send(:service)).to equal(mod.send(:service))
      expect(mod.send(:service).shares.keys).to contain_exactly('IPC$', 'one', 'two')
    end

    it 'removes the share when the job is stopped right after adding it' do
      configure(mod, 'one')
      configure(other, 'two')
      mod.start_service
      allow(mod.send(:service)).to receive(:add_share).and_wrap_original do |add_share, *args|
        add_share.call(*args)
        raise Interrupt
      end

      expect { other.start_service }.to raise_error(Interrupt)
      other.cleanup
      expect(mod.send(:service).shares.keys).to contain_exactly('IPC$', 'one')
    end

    it 'leaves a share that another job registered under the same name' do
      configure(mod, 'one')
      mod.start_service
      replacement = RubySMB::Server::Share::Provider::Disk.new('one', shared_dir)
      service = mod.send(:service)
      service.add_share(replacement)

      mod.cleanup
      expect(service.shares['one']).to equal(replacement)
    end

    it 'rejects a second job with a different account and leaves the running server alone' do
      configure(mod, 'one', SMBUser: 'alice', SMBPass: 'Passw0rd!')
      configure(other, 'two', SMBUser: 'bob', SMBPass: 'hunter2')
      mod.start_service

      callback = mod.send(:service).on_client_connect_proc

      expect { other.start_service }.to raise_error(Msf::Auxiliary::Failed, /different settings/)
      expect(mod.send(:service).shares.keys).to contain_exactly('IPC$', 'one')
      expect(mod.send(:service).gss_provider.get_account('bob')).to be_nil
      expect(mod.send(:service).on_client_connect_proc).to equal(callback)
    end

    it 'rejects conflicting dialects without filtering the running server' do
      configure(mod, 'one', SMB3: false)
      configure(other, 'two', SMB2: false)
      mod.start_service
      dialects = mod.send(:service).dialects.dup

      expect { other.start_service }.to raise_error(Msf::Auxiliary::Failed, /different settings/)
      expect(mod.send(:service).dialects).to eq(dialects)
      expect(mod.send(:service).dialects.map { |dialect| RubySMB::Dialect[dialect].family }).to include(RubySMB::Dialect::FAMILY_SMB2)
      expect(mod.send(:service).shares.keys).to contain_exactly('IPC$', 'one')
    end

    it 'rejects a share name that only differs in case' do
      configure(mod, 'loot')
      configure(other, 'LOOT')
      mod.start_service

      callback = mod.send(:service).on_client_connect_proc

      expect { other.start_service }.to raise_error(Msf::Auxiliary::Failed, /already exists/)
      expect(mod.send(:service).on_client_connect_proc).to equal(callback)
      expect(mod.send(:service).shares.keys).to contain_exactly('IPC$', 'loot')
    end
  end
end
