require 'spec_helper'
require 'csv'

RSpec.describe 'Zimbra loginAs delegation' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:mod) do
    load_and_create_module(module_type: 'auxiliary', reference_name: 'admin/http/zimbra_loginas_delegation')
  end

  before do
    mod.datastore.merge!(
      'RHOST' => '192.0.2.10', 'AutoCheck' => false,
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
end
