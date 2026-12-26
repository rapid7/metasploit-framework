require 'rspec'

RSpec.describe 'auxiliary/admin/ldap/shadow_credentials' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:mod) do
    load_and_create_module(module_type: 'auxiliary', reference_name: 'admin/ldap/shadow_credentials')
  end

  let(:attribute) { 'msDS-KeyCredentialLink' }
  let(:dn) { 'CN=WS01,CN=Computers,DC=example,DC=com' }
  let(:ldap) { instance_double(Rex::Proto::LDAP::Client) }
  let(:credential) do
    Rex::Proto::MsAdts::KeyCredential.new.tap do |credential|
      credential.set_key(OpenSSL::PKey::RSA.new(2048).public_key, Rex::Proto::MsAdts::KeyCredential::KEY_USAGE_NGC)
      credential.key_approximate_last_logon_time = Time.now
      credential.key_creation_time = Time.now
    end
  end
  let(:value) { encode(credential.to_struct.to_binary_s) }
  # Computer keys registered by Windows have no DeviceId (0x06) entry
  let(:windows_value) do
    struct = credential.to_struct
    key_id, _key_hash, *entries = struct.credential_entries.reject { |entry| entry.identifier == 6 }.map(&:to_binary_s)
    key_hash = [32, 2].pack('vC') + OpenSSL::Digest::SHA256.digest(entries.join)
    encode([struct.version].pack('V') + key_id + key_hash + entries.join)
  end
  let(:obj) { Net::LDAP::Entry.new(dn).tap { |entry| entry[attribute] = [windows_value, value] } }

  def encode(data)
    Rex::Proto::LDAP::DnBinary.new(dn, data).encode
  end

  before(:each) do
    mod.instance_variable_set(:@ldap, ldap)
    allow(mod).to receive(:print_status)
    allow(mod).to receive(:print_good)
  end

  it 'lists a key without a device ID' do
    mod.action_list(obj)

    expect(mod).to have_received(:print_status).with(/DeviceID: \(none\) - Created/)
    expect(mod).to have_received(:print_status).with(/DeviceID: #{credential.device_id} - Created/)
  end

  it 'lists a key without a creation time' do
    credential.key_creation_time_raw = nil
    mod.action_list(obj)

    expect(mod).to have_received(:print_status).with(/DeviceID: #{credential.device_id} - Created \(unknown\)/)
  end

  it 'removes only the matching key and leaves the other unchanged' do
    mod.datastore['DEVICE_ID'] = credential.device_id.to_s
    expect(ldap).to receive(:replace_attribute).with(dn, attribute, [windows_value]).and_return(true)

    mod.action_remove(obj)
  end
end
