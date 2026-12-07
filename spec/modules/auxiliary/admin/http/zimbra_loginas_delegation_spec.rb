require 'spec_helper'
require 'csv'

RSpec.describe 'Zimbra loginAs delegation' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:mod) do
    load_and_create_module(module_type: 'auxiliary', reference_name: 'admin/http/zimbra_loginas_delegation')
  end

  before do
    mod.datastore.merge!(
      'RHOST' => '192.0.2.10', 'RHOSTS' => '192.0.2.10', 'AutoCheck' => false,
      'USERNAME' => 'grantee@example.test', 'PASSWORD' => 'grantee-password',
      'VICTIM' => 'owner@example.test', 'VICTIM_PASSWORD' => 'owner-password'
    )
  end

  it 'quotes CSV structure and marks formula-like message fields as text' do
    fields = ['=1+1', '+123@example.test', '-1', '@SUM(A1)', " \t=1", "\uFEFF=1", "\uFF1D1", "text,\"quoted\"\n=1", 'ordinary subject']
    messages = fields.map.with_index { |field, index| { id: (index + 1).to_s, folder: '2', from: field, subject: field } }
    mod.datastore['ACTION'] = 'LIST'
    allow(mod).to receive(:prepare_grantee_context).and_return(status: :success, victim: 'owner@example.test', grantee: 'grantee@example.test')
    allow(mod).to receive(:delegated_search).and_return(status: :success, messages: messages)
    expect(mod).to receive(:print_line).with(include('=1+1'))
    expect(mod).to receive(:store_loot) do |type, content_type, _host, data, *_rest|
      expect([type, content_type]).to eq(['zimbra.loginas.messages', 'text/csv'])
      rows = CSV.parse(data)
      expect(rows.shift).to eq(%w[Id Folder From Subject])
      expect(rows.map { |row| row[0, 2] }).to eq(fields.each_index.map { |index| [(index + 1).to_s, '2'] })
      expected = fields.map.with_index { |field, index| index < 7 ? "'#{field.strip}" : field }
      expect(rows.map { |row| row[2, 2] }).to eq(expected.map { |field| [field, field] })
      '/tmp/messages.csv'
    end

    mod.run
  end

  it 'cannot use REVOKE to discard an unacknowledged grant on the same instance' do
    pending = { acknowledged: false, receipt: '/tmp/grant-recovery.json' }
    mod.instance_variable_set(:@created_grant, pending)
    mod.datastore['ACTION'] = 'REVOKE'
    expect(mod).not_to receive(:run_revoke)
    expect(mod).not_to receive(:mutate_permission)

    expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /server-side evidence.*grant-recovery/)
    expect(mod.instance_variable_get(:@created_grant)).to equal(pending)
  end

  %w[LIST READ].each do |operation|
    it "refuses #{operation} without revoking a pending acknowledged grant during cleanup" do
      pending = { acknowledged: true, receipt: '/tmp/grant-recovery.json' }
      mod.instance_variable_set(:@created_grant, pending)
      mod.instance_variable_set(:@grant_cleanup_authorized, true)
      mod.datastore.merge!('ACTION' => operation, 'ITEM_ID' => '123')
      expect(mod).not_to receive(:cleanup_created_grant)
      expect(mod).not_to receive(:mutate_permission)

      expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /explicit recovery/)
      mod.cleanup
      expect(mod.instance_variable_get(:@created_grant)).to equal(pending)
    end
  end

  it 'does not let check_simple authorize cleanup left over from a GRANT run' do
    pending = { acknowledged: true, receipt: '/tmp/grant-recovery.json' }
    mod.instance_variable_set(:@created_grant, pending)
    mod.instance_variable_set(:@grant_cleanup_authorized, true)
    mod.datastore['ACTION'] = 'GRANT'
    allow(mod).to receive(:prepare_owner_context).and_return(status: :success)
    allow(mod).to receive(:permission_state).and_return(status: :success, allow: true, deny: false)
    expect(mod).not_to receive(:cleanup_created_grant)
    expect(mod).not_to receive(:mutate_permission)

    expect(mod.check_simple).to eq(Msf::Exploit::CheckCode::Unknown)
    expect(mod.instance_variable_get(:@created_grant)).to equal(pending)
  end

  it 'distinguishes a missing grant from a fixed revocation handler' do
    mod.datastore.merge!('ACTION' => 'REVOKE', 'GRANT_API' => 'LEGACY_MAIL', 'AutoCheck' => true)
    allow(mod).to receive(:prepare_owner_context).and_return(status: :success, version: Rex::Version.new('10.1.22'))
    allow(mod).to receive(:permission_state).and_return(status: :success, allow: false, deny: false)
    expect(mod).not_to receive(:mutate_permission)
    expect(mod).not_to receive(:report_vuln)

    expect(mod.check).to eq(Msf::Exploit::CheckCode::Detected)
    expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /allow entry does not exist/)
    mod.datastore['GRANT_API'] = 'ACCOUNT'
    expect(mod.check).to eq(Msf::Exploit::CheckCode::Safe)
  end

  it 'preserves an acknowledged grant when cleanup cannot save its revoke receipt' do
    context = {
      victim: 'owner@example.test', victim_uuid: '11111111-1111-4111-8111-111111111111',
      grantee: 'grantee@example.test', grantee_uuid: '22222222-2222-4222-8222-222222222222'
    }
    pending = { acknowledged: true, receipt: '/tmp/grant-recovery.json', context: context, api: 'LEGACY_MAIL', target: mod.send(:cleanup_target) }
    mod.instance_variable_set(:@created_grant, pending)
    mod.instance_variable_set(:@grant_cleanup_authorized, true)
    mod.datastore['ACTION'] = 'GRANT'
    allow(mod).to receive(:permission_state).and_return(status: :success, allow: true, deny: false)
    allow(mod).to receive(:store_loot).and_raise(Errno::ENOSPC)
    expect(mod).not_to receive(:mutate_permission)

    expect { mod.cleanup }.not_to raise_error
    expect(mod.instance_variable_get(:@created_grant)).to equal(pending)
    expect(mod.instance_variable_get(:@pending_revoke)).to be_nil
  end
end
