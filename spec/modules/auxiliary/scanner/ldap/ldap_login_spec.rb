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
    let(:attempted_usernames) { [] }

    before do
      mod.datastore['RHOSTS'] = '192.0.2.1'
      mod.datastore['SSL'] = true
      mod.datastore['LDAP::Auth'] = 'schannel'

      allow(Metasploit::Framework::LoginScanner::LDAP).to receive(:new) do |config|
        config[:cred_details].each { |credential| attempted_usernames << credential.public }
        instance_double(Metasploit::Framework::LoginScanner::LDAP, scan!: nil)
      end
    end

    context 'when using Schannel with a username' do
      it 'attempts the login with that username' do
        mod.datastore['LDAPUsername'] = 'bob'
        mod.run_host('192.0.2.1')

        expect(attempted_usernames).to eq(['bob'])
      end
    end

    context 'when using Schannel without a username' do
      it 'still attempts one login' do
        mod.run_host('192.0.2.1')

        expect(attempted_usernames).to eq([nil])
      end
    end
  end
end
