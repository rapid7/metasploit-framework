# frozen_string_literal: true

require 'rspec'
require 'metasploit/framework/login_scanner/ldap'

RSpec.describe 'LDAP Login Scanner' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:mod) do
    load_and_create_module(
      module_type: 'auxiliary',
      reference_name: 'scanner/ldap/ldap_login'
    )
  end

  describe '#run_host' do
    let(:result) do
      Metasploit::Framework::LoginScanner::Result.new(
        credential: Metasploit::Framework::Credential.new(public: nil, private: nil),
        status: Metasploit::Model::Login::Status::SUCCESSFUL
      )
    end

    before do
      mod.datastore['RHOSTS'] = '192.0.2.1'
      mod.datastore['SSL'] = true
      mod.datastore['LDAP::Auth'] = 'schannel'
      mod.datastore['CreateSession'] = false

      allow_any_instance_of(Metasploit::Framework::LoginScanner::LDAP).to receive(:scan!).and_yield(result)
      allow(mod).to receive(:myworkspace_id)
      allow(mod).to receive(:print_brute)
    end

    context 'when a Schannel login succeeds with a stored certificate' do
      it 'reports the successful login' do
        expect(mod).to receive(:report_successful_login).with(public: 'Unknown', private: 'Stored Certificate')

        expect(mod.run_host('192.0.2.1')[:successful_logins]).to eq([result])
      end
    end
  end
end
