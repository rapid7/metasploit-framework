require 'spec_helper'
require 'json'

RSpec.describe 'vCenter LDAP SASL authentication bypass' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:mod) do
    load_and_create_module(module_type: 'auxiliary', reference_name: 'admin/vmware/vcenter_ldap_sasl_auth_bypass')
  end

  let(:framework) do
    Msf::Simple::Framework.create('ConfigDirectory' => framework_config_pathname.to_s, 'DisableDatabase' => true, 'DeferModuleLoads' => true)
  end
  let(:ldap) { instance_double(Net::LDAP) }
  let(:recovery) { instance_double(Net::LDAP) }
  let(:login) { instance_double(Net::LDAP, get_operation_result: ldap_result) }
  let(:ldap_result) { OpenStruct.new(code: Net::LDAP::ResultCodeSuccess, message: 'Success', error_message: '') }
  let(:base_dn) { 'dc=vsphere,dc=local' }
  let(:group_dn) { "cn=Administrators,cn=Builtin,#{base_dn}" }
  let(:user_dn) { "cn=avery.gray,cn=Users,#{base_dn}" }
  let(:marker) { 'a' * 32 }
  let(:guid) { '018f97be-0582-4baf-b7bf-0520bf3aed85' }
  let(:context) do
    { base_dn: base_dn, group_dn: group_dn, realm: 'vsphere.local', check: Msf::Exploit::CheckCode::Vulnerable('Protected directory data became readable') }
  end
  let(:directory) { { entry: nil, members: [] } }
  let(:output) { Rex::Ui::Text::Output::Buffer.new }

  def account_entry(description: marker, object_guid: guid)
    Net::LDAP::Entry.new(user_dn).tap do |entry|
      entry[:description] = [description]
      entry[:objectguid] = [object_guid]
    end
  end

  before do
    mod.datastore['RHOSTS'] = '192.0.2.1'
    mod.datastore['AutoCheck'] = false
    mod.datastore['ACTION'] = 'ADD_ADMIN'
    mod.datastore['NEW_USERNAME'] = 'avery.gray'
    mod.datastore['NEW_PASSWORD'] = 'ABCDabcd1234!abcdefg'
    mod.datastore['DELETE_CREDS'] = true
    mod.init_ui(nil, output)
    allow(Rex::Text).to receive(:rand_text_alphanumeric).with(32).and_return(marker)
    allow(mod).to receive(:create_credential_and_login)
    allow(mod).to receive(:directory_search).with(anything, base: base_dn, scope: Net::LDAP::SearchScope_WholeSubtree, filter: anything, attributes: ['1.1']).and_return(code: 0, entries: [])
    allow(mod).to receive(:directory_search).with(anything, base: user_dn, attributes: %w[description objectGUID]) do
      { code: directory[:entry] ? 0 : Net::LDAP::ResultCodeNoSuchObject, entries: [directory[:entry]].compact }
    end
    allow(mod).to receive(:directory_search).with(anything, base: group_dn, attributes: ['member']) do
      entry = Net::LDAP::Entry.new(group_dn)
      entry[:member] = directory[:members].dup
      { code: 0, entries: [entry] }
    end
    allow(ldap).to receive(:add).with(dn: user_dn, attributes: hash_including('description' => marker)) do
      directory[:entry] = account_entry
      true
    end
    allow(ldap).to receive(:add_attribute).with(group_dn, 'member', user_dn) do
      directory[:members] << user_dn
      true
    end
    allow(mod).to receive(:with_directory).with(auth: { method: :simple, username: user_dn, password: mod.datastore['NEW_PASSWORD'] }).and_yield(login)
    [ldap, recovery].each do |connection|
      allow(connection).to receive(:get_operation_result).and_return(ldap_result)
      allow(connection).to receive(:modify).with(dn: group_dn, operations: [[:delete, 'member', user_dn]]) do
        directory[:members].delete(user_dn)
        true
      end
      allow(connection).to receive(:delete).with(dn: user_dn) do
        directory[:entry] = nil
        true
      end
    end
  end

  it 'removes a verified temporary account and its group reference without storing credentials' do
    expect(mod).not_to receive(:create_credential_and_login)
    expect(mod).not_to receive(:with_bypass)

    mod.add_admin(ldap, context)

    expect(directory).to eq(entry: nil, members: [])
  end

  it 'can create and clean up the same username on a second execution' do
    2.times { mod.add_admin(ldap, context) }

    expect(directory).to eq(entry: nil, members: [])
  end

  it 'recovers a verified account when the original connection fails before cleanup' do
    expect(mod).to receive(:directory_search).with(ldap, base: user_dn, attributes: %w[description objectGUID]).ordered.and_return(code: 0, entries: [account_entry])
    expect(mod).to receive(:directory_search).with(ldap, base: user_dn, attributes: %w[description objectGUID]).ordered.and_raise(EOFError, 'Cleanup ownership response was lost')
    expect(mod).to receive(:with_bypass).once.and_yield(recovery, context)
    expect(ldap).not_to receive(:modify)
    expect(ldap).not_to receive(:delete)

    mod.add_admin(ldap, context)

    expect(directory).to eq(entry: nil, members: [])
  end

  it 'recovers a verified account when membership removal loses its response' do
    allow(ldap).to receive(:modify) do
      directory[:members].delete(user_dn)
      raise Net::LDAP::ResponseMissingOrInvalidError, 'Membership removal response was lost'
    end
    expect(mod).to receive(:with_bypass).once.and_yield(recovery, context)
    expect(ldap).not_to receive(:delete)

    mod.add_admin(ldap, context)

    expect(directory).to eq(entry: nil, members: [])
  end

  it 'reconciles a committed deletion after its response is lost' do
    allow(ldap).to receive(:delete) do
      directory[:entry] = nil
      raise EOFError, 'Delete response was lost'
    end
    expect(mod).to receive(:with_bypass).once.and_yield(recovery, context)
    expect(recovery).not_to receive(:modify)
    expect(recovery).not_to receive(:delete)

    mod.add_admin(ldap, context)

    expect(directory).to eq(entry: nil, members: [])
  end

  it 'preserves the recorded objectGUID when reconnecting during cleanup' do
    allow(ldap).to receive(:modify) do
      directory[:entry] = account_entry(object_guid: '82b46aa0-353c-4470-a3a7-7c34da0998f4')
      raise EOFError, 'Membership removal response was lost'
    end
    expect(mod).to receive(:with_bypass).once.and_yield(recovery, context)
    expect(recovery).not_to receive(:modify)
    expect(recovery).not_to receive(:delete)

    expect { mod.add_admin(ldap, context) }.to raise_error(Msf::Auxiliary::Failed, /cleanup .* was not confirmed/)
    expect(output.dump_buffer).to include('no longer matches the created account')
  end

  it 'fails visibly after one interrupted cleanup recovery attempt' do
    allow(ldap).to receive(:modify).and_raise(EOFError, 'Original connection failed')
    expect(mod).to receive(:with_bypass).once.and_yield(recovery, context)
    allow(recovery).to receive(:modify).and_raise(EOFError, 'Recovery connection failed')

    expect { mod.add_admin(ldap, context) }.to raise_error(Msf::Auxiliary::Failed, /cleanup .* was not confirmed/)
    expect(directory[:members]).to contain_exactly(user_dn)
    expect(output.dump_buffer).to include('Recovery connection failed; manual cleanup is required')
  end

  it 'retains a verified account when DELETE_CREDS is false' do
    mod.datastore['DELETE_CREDS'] = false
    allow(mod).to receive(:myworkspace_id).and_return(1)
    expect(ldap).not_to receive(:delete)

    mod.add_admin(ldap, context)

    expect(directory[:members]).to contain_exactly(user_dn)
  end

  it 'does not claim an account when the server explicitly rejects its creation' do
    ldap_result.code = Net::LDAP::ResultCodeEntryAlreadyExists
    allow(ldap).to receive(:add).and_return(false)
    expect(mod).not_to receive(:cleanup_created_account)

    expect { mod.add_admin(ldap, context) }.to raise_error(Msf::Auxiliary::Failed, /Create SSO account failed/)
  end

  it 'recovers the marked account after the Add succeeds but its response is lost' do
    allow(ldap).to receive(:add) do
      directory[:entry] = account_entry
      raise EOFError, 'Add response was lost'
    end
    expect(mod).to receive(:with_bypass).and_yield(recovery, context)
    expect(ldap).not_to receive(:delete)
    expect(recovery).to receive(:delete).with(dn: user_dn) do
      directory[:entry] = nil
      true
    end

    expect { mod.add_admin(ldap, context) }.to raise_error(EOFError, 'Add response was lost')
    expect(directory[:entry]).to be_nil
  end

  it 'recovers an acknowledged account when its ownership read-back loses the connection' do
    allow(mod).to receive(:directory_search).with(ldap, base: user_dn, attributes: %w[description objectGUID]).and_raise(EOFError, 'Ownership response was lost')
    expect(mod).to receive(:with_bypass).once.and_yield(recovery, context)
    expect(ldap).not_to receive(:modify)
    expect(ldap).not_to receive(:delete)

    expect { mod.add_admin(ldap, context) }.to raise_error(EOFError, 'Ownership response was lost')
    expect(directory).to eq(entry: nil, members: [])
  end

  it 'removes the account and committed membership when the membership reply is lost' do
    allow(ldap).to receive(:add_attribute).with(group_dn, 'member', user_dn) do
      directory[:members] << user_dn
      raise Net::LDAP::ResponseMissingOrInvalidError, 'Membership response was lost'
    end
    expect(mod).to receive(:with_bypass).once.and_yield(recovery, context)
    expect(ldap).not_to receive(:modify)
    expect(ldap).not_to receive(:delete)

    expect { mod.add_admin(ldap, context) }.to raise_error(Net::LDAP::ResponseMissingOrInvalidError, 'Membership response was lost')
    expect(directory).to eq(entry: nil, members: [])
  end

  it 'preserves the recorded objectGUID when reconnecting after a membership failure' do
    allow(ldap).to receive(:add_attribute).with(group_dn, 'member', user_dn) do
      directory[:members] << user_dn
      directory[:entry] = account_entry(object_guid: '82b46aa0-353c-4470-a3a7-7c34da0998f4')
      raise EOFError, 'Membership response was lost'
    end
    expect(mod).to receive(:with_bypass).once.and_yield(recovery, context)
    expect(recovery).not_to receive(:modify)
    expect(recovery).not_to receive(:delete)

    expect { mod.add_admin(ldap, context) }.to raise_error(EOFError, 'Membership response was lost')
    expect(output.dump_buffer).to include('no longer matches the created account')
  end

  it 'preserves the provisioning error when the cleanup connection also fails' do
    allow(ldap).to receive(:add_attribute).and_raise(EOFError, 'Membership response was lost')
    expect(mod).to receive(:with_bypass).once.and_raise(IOError, 'Recovery connection failed')

    expect { mod.add_admin(ldap, context) }.to raise_error(EOFError, 'Membership response was lost')
    expect(output.dump_buffer).to include('Recovery connection failed; manual cleanup is required')
  end

  it 'leaves an unrelated entry alone after an unacknowledged Add' do
    allow(ldap).to receive(:add) do
      directory[:entry] = account_entry(description: 'A different account')
      raise EOFError, 'Add response was lost'
    end
    expect(mod).to receive(:with_bypass).and_yield(recovery, context)
    expect(recovery).not_to receive(:modify)
    expect(recovery).not_to receive(:delete)

    expect { mod.add_admin(ldap, context) }.to raise_error(EOFError, 'Add response was lost')
    expect(output.dump_buffer).to include('no longer matches the created account')
  end

  it 'treats an absent entry as reconciled after an unacknowledged Add' do
    allow(ldap).to receive(:add).and_raise(EOFError, 'Add response was lost')
    expect(mod).to receive(:with_bypass).and_yield(recovery, context)
    expect(recovery).not_to receive(:delete)

    expect { mod.add_admin(ldap, context) }.to raise_error(EOFError, 'Add response was lost')
    expect(output.dump_buffer).not_to include('manual cleanup is required')
  end

  it 'refuses to remove membership or delete a replacement with a different objectGUID' do
    allow(mod).to receive(:with_directory) do |&block|
      block.call(login)
      directory[:entry] = account_entry(object_guid: '82b46aa0-353c-4470-a3a7-7c34da0998f4')
    end
    expect(ldap).not_to receive(:modify)
    expect(ldap).not_to receive(:delete)
    expect(mod).not_to receive(:with_bypass)

    expect { mod.add_admin(ldap, context) }.to raise_error(Msf::Auxiliary::Failed, /cleanup .* was not confirmed/)
  end

  it 'rechecks ownership between removing membership and deleting the entry' do
    allow(ldap).to receive(:modify) do
      directory[:members].clear
      directory[:entry] = account_entry(object_guid: '82b46aa0-353c-4470-a3a7-7c34da0998f4')
      true
    end
    expect(ldap).not_to receive(:delete)

    expect { mod.add_admin(ldap, context) }.to raise_error(Msf::Auxiliary::Failed, /cleanup .* was not confirmed/)
    expect(output.dump_buffer).to include('directory entry changed during cleanup')
  end

  it 'continues with deletion but fails the action when membership removal fails' do
    allow(ldap).to receive(:modify).and_return(false)
    expect(mod).not_to receive(:with_bypass)
    expect(ldap).to receive(:delete).with(dn: user_dn) do
      directory[:entry] = nil
      true
    end

    expect { mod.add_admin(ldap, context) }.to raise_error(Msf::Auxiliary::Failed, /cleanup .* was not confirmed/)
  end

  it 'fails the action when deletion fails' do
    allow(ldap).to receive(:delete).and_return(false)

    expect { mod.add_admin(ldap, context) }.to raise_error(Msf::Auxiliary::Failed, /cleanup .* was not confirmed/)
  end

  it 'fails the action when a successful delete cannot be confirmed by read-back' do
    allow(ldap).to receive(:delete).and_return(true)

    expect { mod.add_admin(ldap, context) }.to raise_error(Msf::Auxiliary::Failed, /cleanup .* was not confirmed/)
  end

  it 'preserves the original provisioning failure when rollback also fails' do
    ldap_result.code = Net::LDAP::ResultCodeInsufficientAccessRights
    allow(ldap).to receive(:add_attribute).and_return(false)
    expect(mod).to receive(:with_bypass).once.and_yield(recovery, context)
    allow(recovery).to receive(:modify).and_return(false)
    allow(recovery).to receive(:delete).and_return(false)

    expect { mod.add_admin(ldap, context) }.to raise_error(Msf::Auxiliary::Failed, /Add SSO account to Administrators failed/)
    expect(mod.fail_reason).to eq(Msf::Module::Failure::NoAccess)
  end
end

RSpec.describe 'vCenter LDAP SASL authentication bypass check' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:mod) do
    load_and_create_module(module_type: 'auxiliary', reference_name: 'admin/vmware/vcenter_ldap_sasl_auth_bypass')
  end

  let(:framework) do
    Msf::Simple::Framework.create('ConfigDirectory' => framework_config_pathname.to_s, 'DisableDatabase' => true, 'DeferModuleLoads' => true)
  end
  let(:ldap_result) { OpenStruct.new(code: Net::LDAP::ResultCodeSuccess, message: 'Success', error_message: '') }
  let(:ldap) { instance_double(Net::LDAP, get_operation_result: ldap_result) }
  let(:base_dn) { 'dc=vsphere,dc=local' }
  let(:group_dn) { "cn=Administrators,cn=Builtin,#{base_dn}" }
  let(:user_dn) { "cn=avery.gray,cn=Users,#{base_dn}" }
  let(:context) { { base_dn: base_dn, group_dn: group_dn, realm: 'vsphere.local', claim: claim } }
  let(:claim) { 'administrator@vsphere.local' }
  let(:challenge_seen) { true }
  let(:bind_code) { Net::LDAP::ResultCodeInvalidCredentials }
  let(:baseline) do
    { group_code: 50, group_entries: 0, members: [], admin_code: 50, security_descriptors: 0 }
  end
  let(:after_snapshot) { baseline }
  let(:challenge_credentials) do
    fixture = JSON.parse(File.read(File.expand_path('../../../../file_fixtures/ldap/sasl_srp.json', __dir__)))
    [fixture.fetch('challenge')].pack('H*')
  end

  before do
    mod.datastore['RHOSTS'] = '192.0.2.1'
    mod.datastore['AutoCheck'] = false
    mod.datastore['ACTION'] = 'PROVE'
    mod.init_ui(nil, Rex::Ui::Text::Output::Buffer.new)
    allow(mod).to receive(:with_directory).with(no_args).and_yield(ldap)
    allow(mod).to receive(:directory_context).with(ldap).and_return(context)
    allow(mod).to receive(:directory_snapshot).and_return(baseline, after_snapshot)
    allow(ldap).to receive(:bind) do |options|
      options.fetch(:challenge_response).call(challenge_credentials) if challenge_seen
      ldap_result.code = bind_code
      false
    end
  end

  context 'when the claimed principal does not reach an SRP challenge' do
    let(:challenge_seen) { false }

    it 'returns Unknown with guidance to check the claimed principal' do
      result = mod.check

      expect(result).to eq(Msf::Exploit::CheckCode::Unknown)
      expect(result.reason).to include('verify CLAIM_UPN')
    end

    it 'stops AutoCheck before running the selected action' do
      mod.datastore['AutoCheck'] = true
      expect(mod).to receive(:with_bypass).once.and_call_original
      expect(mod).not_to receive(:store_loot)

      expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /verify CLAIM_UPN/)
    end
  end

  context 'when the server returns an unexpected bind result' do
    let(:bind_code) { Net::LDAP::ResultCodeSuccess }

    it 'returns Unknown with the unexpected LDAP result' do
      result = mod.check

      expect(result).to eq(Msf::Exploit::CheckCode::Unknown)
      expect(result.reason).to include('code 0')
    end
  end

  context 'when the completed exchange does not increase access' do
    it 'returns Safe for the configured principal' do
      result = mod.check

      expect(result).to eq(Msf::Exploit::CheckCode::Safe)
      expect(result.reason).to include(claim)
    end

    it 'stops AutoCheck before running the selected action' do
      mod.datastore['AutoCheck'] = true
      expect(mod).to receive(:with_bypass).once.and_call_original
      expect(mod).not_to receive(:store_loot)

      expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /without increasing directory access/)
    end
  end

  context 'when protected data becomes readable' do
    let(:after_snapshot) do
      { group_code: 0, group_entries: 1, members: [user_dn], admin_code: 0, security_descriptors: 1 }
    end

    it 'returns Vulnerable with evidence of increased access' do
      result = mod.check

      expect(result).to eq(Msf::Exploit::CheckCode::Vulnerable)
      expect(result.reason).to include('exposed protected vmdir data')
    end
  end
end
