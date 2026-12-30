require 'rspec'

RSpec.describe 'ldap_esc_vulnerable_cert_finder SID names' do
  include_context 'Msf::Simple::Framework#modules loading'

  let(:subject) do
    load_and_create_module(
      module_type: 'auxiliary',
      reference_name: 'gather/ldap_esc_vulnerable_cert_finder'
    )
  end

  # A SID that is still in a template ACL after its account was deleted, so LDAP can't resolve it
  let(:deleted_sid) { 'S-1-5-21-2324486357-3075865580-3606784161-1603' }
  let(:domain_users_sid) { 'S-1-5-21-2324486357-3075865580-3606784161-513' }

  let(:domain_users) do
    entry = Net::LDAP::Entry.new('CN=Domain Users,CN=Users,DC=demo,DC=local')
    entry['sAMAccountName'] = ['Domain Users']
    entry
  end

  before(:each) do
    allow(subject).to receive(:print_warning)
    allow(subject).to receive(:get_object_by_sid).with(deleted_sid).and_return(nil)
    allow(subject).to receive(:get_object_by_sid).with(domain_users_sid).and_return(domain_users)
  end

  it 'does not name an unresolved SID after the module' do
    sid = subject.map_sids_to_names([deleted_sid]).first
    expect(sid.value).to eq(deleted_sid)
    expect(sid.name).to be_nil
  end

  it 'prints an unresolved SID without a name' do
    sid = subject.map_sids_to_names([deleted_sid]).first
    expect(subject.highlight_sid(sid)).to eq("#{deleted_sid}%clr")
  end

  it 'prints a resolved SID with its name' do
    sid = subject.map_sids_to_names([domain_users_sid]).first
    expect(subject.highlight_sid(sid)).to eq("%grn#{domain_users_sid} (Domain Users)%clr")
  end
end
