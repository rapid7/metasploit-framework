require 'spec_helper'

RSpec.describe 'auxiliary/admin/ldap/vmware_vcenter_vmdir_auth_bypass' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:mod) do
    load_and_create_module(
      module_type: 'auxiliary',
      reference_name: 'admin/ldap/vmware_vcenter_vmdir_auth_bypass'
    )
  end

  before do
    mod.datastore['NEW_USERNAME'] = 'msfadmin'
    mod.datastore['NEW_PASSWORD'] = 'P@ssw0rd123!'
    allow(mod).to receive(:print_status)
    allow(mod).to receive(:print_good)
    allow(mod).to receive(:print_error)
  end

  describe '#domain' do
    it 'defaults to vsphere.local when no custom base DN is set' do
      expect(mod.domain).to eq('vsphere.local')
    end

    it 'derives the domain from a custom base DN' do
      mod.instance_variable_set(:@base_dn, 'dc=corp,dc=example,dc=com')
      expect(mod.domain).to eq('corp.example.com')
    end

    it 'handles uppercase DC components, whitespace, and non-DC prefixes' do
      mod.instance_variable_set(:@base_dn, 'ou=SSO, DC = MyOrg , dc = Local ')
      expect(mod.domain).to eq('MyOrg.Local')
    end

    it 'falls back to vsphere.local when base DN has no DC components' do
      mod.instance_variable_set(:@base_dn, 'o=custom')
      expect(mod.domain).to eq('vsphere.local')
    end
  end

  describe '#add_admin' do
    let(:ldap) { instance_double(Net::LDAP) }

    it 'uses the custom domain for sn and userPrincipalName' do
      mod.instance_variable_set(:@base_dn, 'DC=Corp,DC=Example,DC=Local')

      expect(ldap).to receive(:add).with(
        dn: 'cn=msfadmin,cn=Users,DC=Corp,DC=Example,DC=Local',
        attributes: hash_including(
          'cn' => 'msfadmin',
          'sn' => 'corp.example.local',
          'userPrincipalName' => 'msfadmin@CORP.EXAMPLE.LOCAL'
        )
      ).and_return(true)

      expect(ldap).to receive(:add_attribute).with(
        'cn=Administrators,cn=Builtin,DC=Corp,DC=Example,DC=Local',
        'member',
        'cn=msfadmin,cn=Users,DC=Corp,DC=Example,DC=Local'
      ).and_return(true)

      expect(mod.add_admin(ldap)).to be(true)
    end

    it 'preserves vsphere.local defaults when using the default base DN' do
      expect(ldap).to receive(:add).with(
        dn: 'cn=msfadmin,cn=Users,dc=vsphere,dc=local',
        attributes: hash_including(
          'sn' => 'vsphere.local',
          'userPrincipalName' => 'msfadmin@VSPHERE.LOCAL'
        )
      ).and_return(true)

      expect(ldap).to receive(:add_attribute).with(
        'cn=Administrators,cn=Builtin,dc=vsphere,dc=local',
        'member',
        'cn=msfadmin,cn=Users,dc=vsphere,dc=local'
      ).and_return(true)

      expect(mod.add_admin(ldap)).to be(true)
    end
  end

  describe '#run' do
    let(:ldap) { double('ldap', peerinfo: '127.0.0.1:636', bind: true) }

    it 'uses the auto-discovered base DN from checkcode.reason when BASE_DN is blank' do
      mod.datastore['BASE_DN'] = ''
      allow(mod).to receive(:check).and_return(Msf::Exploit::CheckCode::Vulnerable('dc=custom,dc=local'))
      allow(mod).to receive(:ldap_connect).and_yield(ldap)

      expect(ldap).to receive(:add).with(
        dn: 'cn=msfadmin,cn=Users,dc=custom,dc=local',
        attributes: hash_including(
          'sn' => 'custom.local',
          'userPrincipalName' => 'msfadmin@CUSTOM.LOCAL'
        )
      ).and_return(true)

      expect(ldap).to receive(:add_attribute).with(
        'cn=Administrators,cn=Builtin,dc=custom,dc=local',
        'member',
        'cn=msfadmin,cn=Users,dc=custom,dc=local'
      ).and_return(true)

      mod.run
    end

    it 'prefers user-specified BASE_DN over checkcode.reason' do
      mod.datastore['BASE_DN'] = ' dc=override,dc=corp '
      allow(mod).to receive(:check).and_return(Msf::Exploit::CheckCode::Vulnerable('dc=custom,dc=local'))
      allow(mod).to receive(:ldap_connect).and_yield(ldap)

      expect(ldap).to receive(:add).with(
        dn: 'cn=msfadmin,cn=Users,dc=override,dc=corp',
        attributes: hash_including(
          'sn' => 'override.corp',
          'userPrincipalName' => 'msfadmin@OVERRIDE.CORP'
        )
      ).and_return(true)

      expect(ldap).to receive(:add_attribute).with(
        'cn=Administrators,cn=Builtin,dc=override,dc=corp',
        'member',
        'cn=msfadmin,cn=Users,dc=override,dc=corp'
      ).and_return(true)

      mod.run
    end
  end
end
