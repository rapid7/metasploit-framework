require 'spec_helper'

RSpec.describe 'Zimbra OnlyOffice DownloadAs SSRF' do
  include_context 'Msf::Simple::Framework#modules loading'
  let(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'gather/zimbra_onlyoffice_downloadas_ssrf') }
  let(:context) { { status: :success, token: 'editor-token', proxy_path: '/zdocument/server1234567890', document_key: 'document123', version: nil } }

  before do
    allow(mod).to receive(:zimbra_loot_directory_error).and_return(nil)
    mod.datastore.merge!('RHOST' => '192.0.2.10', 'RHOSTS' => '192.0.2.10', 'USERNAME' => 'user@example.invalid', 'PASSWORD' => 'synthetic', 'SOURCE_URL' => 'http://127.0.0.1:8080/data', 'AutoCheck' => false)
    allow(mod).to receive(:print_status)
    allow(mod).to receive(:print_good)
    allow(mod).to receive(:print_warning)
    allow(mod).to receive(:report_onlyoffice_service)
    allow(mod).to receive(:report_soap_service)
    allow(mod).to receive(:zimbra_store_valid_credential)
  end

  { '10.1.15' => 'detected', '10.1.16' => 'appears', '10.1.23' => 'appears', '10.1.24' => 'detected' }.each do |version, expected|
    it "returns #{expected} for authenticated editor version #{version}" do
      allow(mod).to receive(:zimbra_authenticate).and_return(status: :success, token: 'check-token')
      allow(mod).to receive(:zimbra_get_info).and_return(status: :success, version: Rex::Version.new(version))
      allow(mod).to receive(:zimbra_onlyoffice_probe_editor).and_return(status: :success)
      expect(mod).to receive(:zimbra_onlyoffice_end_session).with('check-token').and_return(status: :success)

      expect(mod.check.code).to eq(expected)
    end
  end

  it 'rejects unusable loot storage before contacting Zimbra, even with ForceExploit' do
    allow(mod).to receive(:zimbra_loot_directory_error).and_return('Framework loot directory is not usable')
    expect(mod).not_to receive(:zimbra_authenticate)
    expect(mod).not_to receive(:send_request_cgi)
    expect(mod.check.code).to eq('unknown')
    mod.datastore.merge!('AutoCheck' => true, 'ForceExploit' => true)
    expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /loot directory is not usable/)
  end

  it 'saves the actual converted response before reporting success' do
    allow(mod).to receive(:owned_context).and_return(context)
    expect(mod).to receive(:zimbra_onlyoffice_save_from_origin).and_return(status: :success, key: 'document123_123')
    expect(mod).to receive(:zimbra_onlyoffice_conversion_pdf).with(context, 'document123_123', timeout: 90).and_return(status: :success, data: '%PDF-1.7 contents')
    expect(mod).to receive(:zimbra_store_loot).with('zimbra.onlyoffice.ssrf', 'application/pdf', '192.0.2.10', '%PDF-1.7 contents', anything, anything, anything).ordered.and_return(path: '/tmp/result.pdf', reporting: { status: :reported })
    expect(mod).to receive(:report_vuln).ordered
    mod.run
  end

  it 'does not report acceptance of a conversion as a retrieved response' do
    allow(mod).to receive(:owned_context).and_return(context)
    allow(mod).to receive(:zimbra_onlyoffice_save_from_origin).and_return(status: :success, key: 'document123_123')
    allow(mod).to receive(:zimbra_onlyoffice_conversion_pdf).and_return(status: :timeout, reason: 'No PDF')
    expect(mod).not_to receive(:report_vuln)
    expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /No PDF/)
  end

  it 'requires the original account UUID before uploading a document' do
    allow(mod).to receive(:authenticate).and_return(status: :success, token: 'original-token')
    allow(mod).to receive(:zimbra_get_info).and_return(status: :success, id: nil)
    expect(mod).not_to receive(:zimbra_onlyoffice_create_document)
    expect(mod.send(:owned_context)[:status]).to eq(:malformed)
  end

  it 'logs out while retaining an indeterminate upload for manual recovery' do
    mod.instance_variable_set(:@cleanup_target, mod.send(:target_context))
    mod.instance_variable_set(:@auth_token, 'original-token')
    state = { name: 'owned.docx', attempted: true }
    mod.instance_variable_set(:@owned_document, state)
    allow(mod).to receive(:zimbra_onlyoffice_remove_document).with('original-token', state: state).and_return(status: :indeterminate, reason: 'Upload has not settled')
    expect(mod).to receive(:zimbra_onlyoffice_end_session).with('original-token').and_return(status: :success)
    expect(mod.send(:cleanup_owned_state)).to be(false)
    expect(mod.instance_variable_get(:@auth_token)).to be_nil
    expect(mod.instance_variable_get(:@owned_document)).to equal(state)
    expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /cleanup is still pending/)
  end

  it 'does not send cleanup to changed target settings' do
    mod.instance_variable_set(:@cleanup_target, mod.send(:target_context))
    mod.instance_variable_set(:@auth_token, 'original-token')
    mod.datastore['RPORT'] = 8443
    expect(mod).not_to receive(:zimbra_onlyoffice_end_session)
    expect(mod.send(:cleanup_owned_state)).to be(false)
  end

  it 'retains a check-created session until a later cleanup succeeds' do
    allow(mod).to receive(:zimbra_authenticate).and_return(status: :success, token: 'check-token')
    allow(mod).to receive(:zimbra_get_info).and_return(status: :success, version: Rex::Version.new('10.1.22'))
    allow(mod).to receive(:zimbra_onlyoffice_probe_editor).and_return(status: :success)
    expect(mod).to receive(:zimbra_onlyoffice_end_session).with('check-token').ordered.and_return(status: :unreachable, reason: 'No response')
    expect(mod).to receive(:zimbra_onlyoffice_end_session).with('check-token').ordered.and_return(status: :success)

    expect(mod.check.code).to eq('appears')
    expect(mod.instance_variable_get(:@auth_token)).to eq('check-token')
    expect(mod.send(:cleanup_owned_state)).to be(true)
    expect(mod.instance_variable_get(:@auth_token)).to be_nil
  end

  it 'permits reuse after a lost logout response followed by an expired-token fault' do
    allow(mod).to receive(:zimbra_authenticate).and_return(status: :success, token: 'check-token')
    allow(mod).to receive(:zimbra_get_info).and_return(status: :success, version: Rex::Version.new('10.1.22'))
    allow(mod).to receive(:zimbra_onlyoffice_probe_editor).and_return(status: :success)
    expect(mod).to receive(:zimbra_soap_request).with(anything, expected_response: 'EndSessionResponse', namespace: 'urn:zimbraAccount', auth_token: 'check-token').ordered.and_return(status: :unreachable, reason: 'No response')
    expect(mod).to receive(:zimbra_soap_request).with(anything, expected_response: 'EndSessionResponse', namespace: 'urn:zimbraAccount', auth_token: 'check-token').ordered.and_return(status: :soap_fault, fault_code: 'service.AUTH_EXPIRED', http_code: 500)
    expect(mod).to receive(:zimbra_soap_request).with(anything, expected_response: 'EndSessionResponse', namespace: 'urn:zimbraAccount', auth_token: 'check-token').ordered.and_return(status: :success)

    expect(mod.check.code).to eq('appears')
    expect(mod.check.code).to eq('unknown')
    expect(mod.send(:cleanup_owned_state)).to be(true)
    expect(mod.instance_variable_get(:@auth_token)).to be_nil
    expect(mod.check.code).to eq('appears')

    allow(mod).to receive(:owned_context).and_return(context)
    allow(mod).to receive(:zimbra_onlyoffice_save_from_origin).and_return(status: :success, key: 'document123_123')
    allow(mod).to receive(:zimbra_onlyoffice_conversion_pdf).and_return(status: :success, data: '%PDF-1.7 contents')
    allow(mod).to receive(:zimbra_store_loot).and_return(path: '/tmp/result.pdf', reporting: { status: :reported })
    expect(mod).to receive(:report_vuln)
    mod.run
  end

  it 'retains the session if credential reporting raises before the check requests' do
    allow(mod).to receive(:zimbra_authenticate).and_return(status: :success, token: 'check-token')
    allow(mod).to receive(:zimbra_store_valid_credential).and_raise(IOError, 'reporting unavailable')
    expect(mod).to receive(:zimbra_onlyoffice_end_session).with('check-token').and_return(status: :success)

    expect { mod.check }.to raise_error(IOError, 'reporting unavailable')
    expect(mod.instance_variable_get(:@auth_token)).to be_nil
  end

  it 'stops public-owner discovery on a transport failure' do
    mod.datastore.merge!('MODE' => 'GUEST', 'PUBLIC_OWNER' => 'owner@example.test')
    allow(mod).to receive(:zimbra_onlyoffice_public_documents).and_return(status: :success, locators: %w[first second])
    expect(mod).to receive(:zimbra_onlyoffice_editor_context).with('first').and_return(status: :unreachable, reason: 'No response')
    expect(mod).not_to receive(:zimbra_onlyoffice_editor_context).with('second')

    expect(mod.send(:guest_context)).to eq(status: :unreachable, reason: 'No response')
  end

  it 'continues to the next document after a document-specific denial' do
    mod.datastore.merge!('MODE' => 'GUEST', 'PUBLIC_OWNER' => 'owner@example.test')
    allow(mod).to receive(:zimbra_onlyoffice_public_documents).and_return(status: :success, locators: %w[first second])
    expect(mod).to receive(:zimbra_onlyoffice_editor_context).with('first').and_return(status: :no_access, reason: 'Denied')
    usable = context.merge(user_id: mod.class::PUBLIC_ZID, permissions: { 'download' => true })
    expect(mod).to receive(:zimbra_onlyoffice_editor_context).with('second').and_return(usable)

    expect(mod.send(:guest_context)).to eq(usable)
  end

  it 'saves recoverable ownership before an upload can be interrupted' do
    Dir.mktmpdir do |directory|
      allow(Msf::Config).to receive(:loot_directory).and_return(directory)
      allow(mod).to receive(:report_loot)
      allow(mod).to receive(:zimbra_authenticate).and_return(status: :success, token: 'private-mailbox-token')
      allow(mod).to receive(:zimbra_get_info).and_return(status: :success, name: 'owner@example.test', id: '11111111-1111-4111-8111-111111111111')
      expect(mod).to receive(:zimbra_onlyoffice_create_document) do |_token, state:, **_options|
        record = JSON.parse(File.read(Dir.glob(File.join(directory, '*.json')).sole))
        expect(record['owner']['id']).to eq('11111111-1111-4111-8111-111111111111')
        expect(record['document']['sha256']).to eq(Digest::SHA256.hexdigest(state[:data]))
        expect(record.to_json).not_to include('private-mailbox-token', 'synthetic')
        state[:attempted] = true
        raise Interrupt
      end
      allow(mod).to receive(:zimbra_onlyoffice_remove_document).and_return(status: :indeterminate, reason: 'Upload is unresolved')
      expect(mod).to receive(:zimbra_onlyoffice_end_session).with('private-mailbox-token').and_return(status: :success)

      expect { mod.run }.to raise_error(Interrupt)
      expect(File).to exist(Dir.glob(File.join(directory, '*.json')).sole)
    end
  end

  it 'retains the durable item identity when post-upload read-back is interrupted' do
    allow(mod).to receive(:authenticate).and_return(status: :success, token: 'original-token')
    allow(mod).to receive(:zimbra_get_info).and_return(status: :success, name: 'owner@example.test', id: '11111111-1111-4111-8111-111111111111')
    expect(mod).to receive(:zimbra_store_loot).ordered.and_return(path: '/tmp/document-recovery.json', reporting: { status: :unavailable })
    expect(mod).to receive(:zimbra_store_loot).ordered do |_type, _mime, _host, data, *_rest|
      expect(JSON.parse(data).dig('document', 'id')).to eq('42')
      { path: '/tmp/document-identity.json', reporting: { status: :unavailable } }
    end
    expect(mod).to receive(:zimbra_onlyoffice_create_document) do |_token, state:, **_options, &persist|
      state.merge!(attempted: true, acknowledged: true, id: '42')
      persist.call(state)
      raise Interrupt
    end

    expect { mod.send(:owned_context) }.to raise_error(Interrupt)
    expect(mod.instance_variable_get(:@document_receipt)).to eq('/tmp/document-identity.json')
    expect(mod.instance_variable_get(:@owned_document)).to include(attempted: true, acknowledged: true, id: '42')
  end

  it 'does not upload when the recovery receipt cannot be saved' do
    allow(mod).to receive(:zimbra_authenticate).and_return(status: :success, token: 'mailbox-token')
    allow(mod).to receive(:zimbra_get_info).and_return(status: :success, name: 'owner@example.test', id: '11111111-1111-4111-8111-111111111111')
    allow(mod).to receive(:zimbra_store_loot).and_raise(Errno::ENOSPC)
    expect(mod).not_to receive(:zimbra_onlyoffice_create_document)
    expect(mod).to receive(:zimbra_onlyoffice_end_session).with('mailbox-token').and_return(status: :success)

    expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /no upload was attempted/)
  end
end

RSpec.describe 'Zimbra OnlyOffice DownloadAs SSRF manual-recovery logout' do
  include_context 'Msf::Simple::Framework#modules loading'
  let(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'gather/zimbra_onlyoffice_downloadas_ssrf') }
  let(:state) { { name: 'owned.docx', id: '42', data: 'owned bytes', attempted: true, acknowledged: true } }

  before do
    allow(mod).to receive(:zimbra_loot_directory_error).and_return(nil)
    mod.datastore.merge!('RHOST' => '192.0.2.10', 'RHOSTS' => '192.0.2.10', 'USERNAME' => 'user@example.invalid', 'PASSWORD' => 'synthetic', 'SOURCE_URL' => 'http://127.0.0.1:8080/data', 'AutoCheck' => false)
    mod.instance_variable_set(:@cleanup_target, mod.send(:target_context))
    mod.instance_variable_set(:@auth_token, 'original-token')
    mod.instance_variable_set(:@owned_document, state)
    mod.instance_variable_set(:@document_receipt, '/tmp/document-recovery.json')
  end

  it 'preserves a staged-upload identity through cleanup and mailbox logout' do
    upload_id = '11111111-1111-4111-8111-111111111111:22222222-2222-4222-8222-222222222222'
    state.clear
    state.merge!(name: 'owned.docx', data: 'owned bytes', upload_id: upload_id,
                 recovery_context: { account: 'user@example.invalid', account_uuid: '33333333-3333-4333-8333-333333333333' })
    expect(mod).to receive(:zimbra_store_loot) do |_type, _mime, _host, data, *_rest|
      expect(JSON.parse(data)['staged_upload']).to eq(upload_id)
      { path: '/tmp/staged-upload-recovery.json', reporting: { status: :unavailable } }
    end
    expect(mod).not_to receive(:zimbra_onlyoffice_document_state)
    expect(mod).not_to receive(:zimbra_soap_request)
    expect(mod).to receive(:zimbra_onlyoffice_end_session).with('original-token').and_return(status: :success)

    expect(mod.send(:cleanup_owned_state)).to be(false)
    expect(mod.instance_variable_get(:@auth_token)).to be_nil
    expect(mod.instance_variable_get(:@owned_document)).to equal(state)
    expect(state[:receipt_upload_id]).to eq(upload_id)
    expect(mod.instance_variable_get(:@document_receipt)).to eq('/tmp/staged-upload-recovery.json')
    expect(mod.check.code).to eq('unknown')
  end

  it 'saves an acknowledged item ID before preserving a later revision and logging out' do
    state[:recovery_context] = { account: 'user@example.invalid', account_uuid: '33333333-3333-4333-8333-333333333333' }
    expect(mod).to receive(:zimbra_store_loot).ordered do |_type, _mime, _host, data, *_rest|
      expect(JSON.parse(data).dig('document', 'id')).to eq('42')
      { path: '/tmp/document-identity.json', reporting: { status: :unavailable } }
    end
    expect(mod).to receive(:zimbra_onlyoffice_document_state).with('original-token', id: '42').ordered.and_return(status: :success, id: '42', version: 2)
    expect(mod).not_to receive(:zimbra_soap_request)
    expect(mod).to receive(:zimbra_onlyoffice_end_session).with('original-token').ordered.and_return(status: :success)

    expect(mod.send(:cleanup_owned_state)).to be(false)
    expect(mod.instance_variable_get(:@auth_token)).to be_nil
    expect(mod.instance_variable_get(:@owned_document)).to equal(state)
    expect(state[:receipt_id]).to eq('42')
    expect(mod.instance_variable_get(:@document_receipt)).to eq('/tmp/document-identity.json')
    expect(mod.check.code).to eq('unknown')
  end

  it 'logs out while preserving a revised document and its recovery receipt' do
    expect(mod).to receive(:zimbra_onlyoffice_remove_document).with('original-token', state: state).and_return(status: :indeterminate, reason: 'The document has been revised')
    expect(mod).to receive(:zimbra_onlyoffice_end_session).with('original-token').and_return(status: :success)
    expect(mod).not_to receive(:zimbra_authenticate)

    expect(mod.send(:cleanup_owned_state)).to be(false)
    expect(mod.instance_variable_get(:@auth_token)).to be_nil
    expect(mod.instance_variable_get(:@owned_document)).to equal(state)
    expect(mod.instance_variable_get(:@document_receipt)).to eq('/tmp/document-recovery.json')
    expect(mod.check.code).to eq('unknown')
  end

  it 'retries failed logout while leaving document recovery pending' do
    allow(mod).to receive(:zimbra_onlyoffice_remove_document).and_return(status: :indeterminate, reason: 'The document has been revised')
    expect(mod).to receive(:zimbra_onlyoffice_end_session).with('original-token').ordered.and_return(status: :unreachable, reason: 'No response')
    expect(mod).to receive(:zimbra_onlyoffice_end_session).with('original-token').ordered.and_return(status: :success)

    expect(mod.send(:cleanup_owned_state)).to be(false)
    expect(mod.instance_variable_get(:@auth_token)).to eq('original-token')
    expect(mod.send(:cleanup_owned_state)).to be(false)
    expect(mod.instance_variable_get(:@auth_token)).to be_nil
    expect(mod.instance_variable_get(:@owned_document)).to equal(state)
  end

  it 'attempts logout when document cleanup is interrupted' do
    expect(mod).to receive(:zimbra_onlyoffice_remove_document).and_raise(Interrupt, 'Interrupted cleanup')
    expect(mod).to receive(:zimbra_onlyoffice_end_session).with('original-token').and_return(status: :success)

    expect { mod.send(:cleanup_owned_state) }.to raise_error(Interrupt, 'Interrupted cleanup')
    expect(mod.instance_variable_get(:@auth_token)).to be_nil
    expect(mod.instance_variable_get(:@owned_document)).to equal(state)
  end
end

RSpec.describe 'zimbra_onlyoffice_downloadas_ssrf retained TLS identity' do
  include_context 'Msf::Simple::Framework#modules loading'
  let(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'gather/zimbra_onlyoffice_downloadas_ssrf') }

  it 'refuses cleanup when only the verified TLS server name changed' do
    mod.datastore.merge!('RHOSTS' => '192.0.2.10', 'RHOST' => '192.0.2.10', 'SSL' => true, 'VHOST' => 'mail.example.test', 'SSLServerNameIndication' => 'original.example.test')
    mod.instance_variable_set(:@cleanup_target, mod.send(:target_context))
    mod.instance_variable_set(:@auth_token, 'retained-token')
    mod.datastore['SSLServerNameIndication'] = 'replacement.example.test'
    expect(mod).not_to receive(:zimbra_onlyoffice_end_session)
    expect(mod).not_to receive(:zimbra_onlyoffice_remove_document)
    expect(mod.send(:cleanup_owned_state)).to be(false)
    expect(mod.instance_variable_get(:@auth_token)).to eq('retained-token')
  end
end

RSpec.describe 'Zimbra DownloadAs SSRF SOAP peer registration' do
  include_context 'Msf::Simple::Framework#modules loading'
  let(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'gather/zimbra_onlyoffice_downloadas_ssrf') }

  it 'registers the accepting SOAP peer before storing credentials' do
    mod.datastore.merge!('RHOST' => 'mail.example.test', 'RHOSTS' => 'mail.example.test', 'USERNAME' => 'owner@example.test', 'PASSWORD' => 'synthetic')
    peer = { 'addr' => '192.0.2.20', 'port' => mod.rport }
    allow(mod).to receive(:zimbra_credential_report_context).and_return(nil)
    allow(mod).to receive(:zimbra_authenticate).and_return(status: :success, token: 'owned-session', peerinfo: peer)
    expect(mod).to receive(:report_service).with(hash_including(host: '192.0.2.20', name: 'zimbra-soap', parents: hash_including(host: '192.0.2.20'))).ordered
    expect(mod).to receive(:zimbra_store_valid_credential).with(nil, hash_including(peerinfo: peer)).ordered

    expect(mod.send(:authenticate)[:status]).to eq(:success)
  end
end
