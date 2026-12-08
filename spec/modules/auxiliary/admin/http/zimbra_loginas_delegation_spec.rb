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

  describe 'fresh-session grant verification' do
    let(:context) do
      {
        status: :success, token: 'owner-token', version: Rex::Version.new('10.1.22'),
        victim: 'owner@example.test', victim_uuid: '11111111-1111-4111-8111-111111111111',
        grantee: 'grantee@example.test', grantee_uuid: '22222222-2222-4222-8222-222222222222'
      }
    end
    let(:delegated) { context.merge(token: 'grantee-token') }
    let(:absent) { { status: :success, allow: false, deny: false } }
    let(:present) { { status: :success, allow: true, deny: false } }

    before do
      mod.datastore.merge!('ACTION' => 'GRANT', 'GRANT_API' => 'LEGACY_MAIL', 'REVOKE_AFTER' => false)
      allow(mod).to receive(:prepare_owner_context).and_return(context)
      allow(mod).to receive(:prepare_grantee_context).and_return(delegated)
      allow(mod).to receive(:permission_state).with(context).and_return(absent, present)
      allow(mod).to receive(:store_permission_recovery).with(context, 'LEGACY_MAIL', grant: true, preflight: absent).and_return('/tmp/grant-recovery.json')
      allow(mod).to receive(:mutate_permission).with(context, 'LEGACY_MAIL', grant: true).and_return(status: :success, changed: true)
    end

    it 'reports fresh access when both account identities match' do
      expect(mod).to receive(:delegated_search).with(delegated, limit: 1).and_return(status: :success)
      expect(mod).to receive(:report_confirmation).with(/fresh grantee session accessed the owner mailbox/, 'LEGACY_MAIL')
      expect(mod).not_to receive(:cleanup_created_grant)

      mod.run
      expect(mod.instance_variable_get(:@created_grant)).to be_nil
    end

    %i[victim_uuid grantee_uuid].each do |identity|
      it "rejects a changed #{identity} and cleans up using the original grant identities" do
        delegated[identity] = '33333333-3333-4333-8333-333333333333'
        allow(mod).to receive(:permission_state).with(context).and_return(absent, present, present, absent)
        expect(mod).to receive(:store_permission_recovery).with(context, 'LEGACY_MAIL', grant: false, preflight: present).and_return('/tmp/revoke-recovery.json')
        expect(mod).to receive(:mutate_permission).with(context, 'LEGACY_MAIL', grant: false).and_return(status: :success, changed: true)
        expect(mod).not_to receive(:delegated_search)
        expect(mod).not_to receive(:report_confirmation)

        expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /account UUIDs changed/)
        expect(mod.instance_variable_get(:@created_grant)).to be_nil
        expect(mod.instance_variable_get(:@pending_revoke)).to be_nil
      end
    end

    it 'retains the authenticated grantee UUID in the prepared context' do
      allow(mod).to receive(:prepare_grantee_context).and_call_original
      allow(mod).to receive(:zimbra_authenticate).with('grantee@example.test', 'grantee-password').and_return(status: :success, token: 'grantee-token')
      allow(mod).to receive(:record_authentication)
      allow(mod).to receive(:report_soap_service)
      allow(mod).to receive(:zimbra_get_info).with('grantee-token').and_return(status: :success, name: context[:grantee], id: context[:grantee_uuid], version: context[:version])
      allow(mod).to receive(:zimbra_account_info).with('grantee-token', context[:victim]).and_return(status: :success, name: context[:victim], id: context[:victim_uuid])

      expect(mod.send(:prepare_grantee_context)).to include(victim_uuid: context[:victim_uuid], grantee_uuid: context[:grantee_uuid])
    end
  end

  describe 'receipt-based revocation' do
    let(:context) do
      {
        status: :success, token: 'owner-token', version: Rex::Version.new('10.1.22'),
        victim: 'owner@example.test', victim_uuid: '11111111-1111-4111-8111-1111111111aa',
        grantee: 'grantee@example.test', grantee_uuid: '22222222-2222-4222-8222-2222222222bb'
      }
    end
    let(:present) { { status: :success, allow: true, deny: false } }
    let(:absent) { { status: :success, allow: false, deny: false } }

    before do
      mod.datastore.merge!(
        'ACTION' => 'REVOKE', 'GRANT_API' => 'LEGACY_MAIL',
        'EXPECTED_OWNER_UUID' => context[:victim_uuid].upcase,
        'EXPECTED_GRANTEE_UUID' => context[:grantee_uuid].upcase
      )
      allow(mod).to receive(:prepare_owner_context).and_return(context)
    end

    {
      'EXPECTED_OWNER_UUID' => :victim_uuid,
      'EXPECTED_GRANTEE_UUID' => :grantee_uuid
    }.each do |option, identity|
      it "refuses a changed #{identity} before reading or changing permissions" do
        context[identity] = '33333333-3333-4333-8333-333333333333'
        expect(mod).not_to receive(:permission_state)
        expect(mod).not_to receive(:store_permission_recovery)
        expect(mod).not_to receive(:mutate_permission)

        result = mod.check
        expect(result).to eq(Msf::Exploit::CheckCode::Unknown)
        expect(result.message).to include(option)
        expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /#{option}/)
      end

      it "cannot bypass the #{identity} pin with ForceExploit" do
        context[identity] = '33333333-3333-4333-8333-333333333333'
        mod.datastore.merge!('AutoCheck' => true, 'ForceExploit' => true)
        expect(mod).not_to receive(:permission_state)
        expect(mod).not_to receive(:mutate_permission)

        expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /#{option}/)
      end

      [nil, 'not-a-uuid'].each do |value|
        it "rejects #{value.nil? ? 'missing' : 'malformed'} #{option} before authentication" do
          mod.datastore[option] = value
          expect(mod).not_to receive(:prepare_owner_context)
          expect(mod).not_to receive(:mutate_permission)

          expect(mod.check).to eq(Msf::Exploit::CheckCode::Unknown)
          expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /#{option}/)
        end
      end
    end

    it 'checks the UUIDs case-insensitively and stores pinned recovery guidance before revoking' do
      allow(mod).to receive(:permission_state).with(context).and_return(present, absent)
      stored = nil
      expect(mod).to receive(:store_loot) do |type, content_type, _host, data, *_rest|
        expect([type, content_type]).to eq(['zimbra.loginas.recovery', 'application/json'])
        stored = JSON.parse(data)
        expect(stored.fetch('owner').fetch('id')).to eq(context[:victim_uuid])
        expect(stored.fetch('grantee').fetch('id')).to eq(context[:grantee_uuid])
        expect(stored.fetch('recovery')).to include('EXPECTED_OWNER_UUID to owner.id', 'EXPECTED_GRANTEE_UUID to grantee.id')
        '/tmp/revoke-recovery.json'
      end
      expect(mod).to receive(:mutate_permission).with(context, 'LEGACY_MAIL', grant: false) do
        expect(stored).not_to be_nil
        { status: :success, changed: true }
      end

      mod.run
      expect(mod.instance_variable_get(:@pending_revoke)).to be_nil
    end

    it 'preserves ordinary name-based revocation when neither expected UUID is configured' do
      mod.datastore.merge!('EXPECTED_OWNER_UUID' => nil, 'EXPECTED_GRANTEE_UUID' => nil)
      allow(mod).to receive(:permission_state).with(context).and_return(present, absent)
      allow(mod).to receive(:store_permission_recovery).with(context, 'LEGACY_MAIL', grant: false, preflight: present).and_return('/tmp/revoke-recovery.json')
      expect(mod).to receive(:mutate_permission).with(context, 'LEGACY_MAIL', grant: false).and_return(status: :success, changed: true)

      mod.run
      expect(mod.instance_variable_get(:@pending_revoke)).to be_nil
    end

    context 'when an acknowledged grant is still awaiting cleanup' do
      let(:pending) do
        recorded = context.merge(victim_uuid: context[:victim_uuid].upcase, grantee_uuid: context[:grantee_uuid].upcase)
        { acknowledged: true, receipt: '/tmp/grant-recovery.json', context: recorded, api: 'LEGACY_MAIL', target: mod.send(:cleanup_target) }
      end

      before do
        mod.datastore.merge!('EXPECTED_OWNER_UUID' => nil, 'EXPECTED_GRANTEE_UUID' => nil)
        mod.instance_variable_set(:@created_grant, pending)
      end

      %i[victim_uuid grantee_uuid].each do |identity|
        it "preserves the pending grant when the current #{identity} has changed" do
          context[identity] = '33333333-3333-4333-8333-333333333333'
          expect(mod).not_to receive(:permission_state)
          expect(mod).not_to receive(:store_permission_recovery)
          expect(mod).not_to receive(:mutate_permission)

          expect(mod.check).to eq(Msf::Exploit::CheckCode::Unknown)
          expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /pending grant's .* UUID/)
          mod.datastore.merge!(
            'EXPECTED_OWNER_UUID' => context[:victim_uuid], 'EXPECTED_GRANTEE_UUID' => context[:grantee_uuid],
            'AutoCheck' => true, 'ForceExploit' => true
          )
          expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /pending grant's .* UUID/)
          expect(mod.instance_variable_get(:@created_grant)).to equal(pending)
        end
      end

      it 'refuses to recover a pending grant through different target settings' do
        mod.datastore['RPORT'] = 8443
        expect(mod).not_to receive(:permission_state)
        expect(mod).not_to receive(:mutate_permission)

        expect(mod.check).to eq(Msf::Exploit::CheckCode::Unknown)
        expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /different target settings/)
        expect(mod.instance_variable_get(:@created_grant)).to equal(pending)
      end

      it 'refuses pending recovery when its original owner UUID is missing' do
        pending[:context][:victim_uuid] = nil
        expect(mod).not_to receive(:permission_state)
        expect(mod).not_to receive(:mutate_permission)

        expect(mod.check).to eq(Msf::Exploit::CheckCode::Unknown)
        expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /pending grant's owner UUID/)
        expect(mod.instance_variable_get(:@created_grant)).to equal(pending)
      end

      it 'revokes only the matching recorded pair and clears the pending state' do
        allow(mod).to receive(:permission_state).with(context).and_return(present, absent)
        allow(mod).to receive(:store_permission_recovery).with(context, 'LEGACY_MAIL', grant: false, preflight: present).and_return('/tmp/revoke-recovery.json')
        expect(mod).to receive(:mutate_permission).with(context, 'LEGACY_MAIL', grant: false).and_return(status: :success, changed: true)

        mod.run
        expect(mod.instance_variable_get(:@created_grant)).to be_nil
        expect(mod.instance_variable_get(:@pending_revoke)).to be_nil
      end
    end
  end

  describe 'owner identity required for permission operations' do
    before do
      mod.datastore.merge!('GRANT_API' => 'LEGACY_MAIL', 'PASSWORD' => nil)
      allow(mod).to receive(:zimbra_authenticate).with('owner@example.test', 'owner-password').and_return(status: :success, token: 'owner-token')
      allow(mod).to receive(:record_authentication)
      response = Nokogiri::XML('<GetInfoResponse xmlns="urn:zimbraAccount"><name>owner@example.test</name><version>10.1.22</version></GetInfoResponse>')
      allow(mod).to receive(:zimbra_soap_request).with(
        anything, expected_response: 'GetInfoResponse', namespace: 'urn:zimbraAccount', auth_token: 'owner-token'
      ).and_return(status: :success, http_code: 200, node: response.root)
    end

    %w[GRANT REVOKE].each do |operation|
      it "refuses #{operation} when a valid GetInfoResponse omits the account ID" do
        mod.datastore['ACTION'] = operation
        expect(mod).not_to receive(:zimbra_account_info)
        expect(mod).not_to receive(:permission_state)
        expect(mod).not_to receive(:store_permission_recovery)
        expect(mod).not_to receive(:mutate_permission)

        result = mod.check
        expect(result).to eq(Msf::Exploit::CheckCode::Unknown)
        expect(result.message).to include('valid owner account UUID')
        expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /valid owner account UUID/)
        mod.datastore.merge!('AutoCheck' => true, 'ForceExploit' => true)
        expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /valid owner account UUID/)
      end
    end
  end
end
