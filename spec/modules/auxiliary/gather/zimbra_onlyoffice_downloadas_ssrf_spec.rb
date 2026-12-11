require 'spec_helper'

RSpec.describe 'Zimbra OnlyOffice DownloadAs SSRF' do
  include_context 'Msf::Simple::Framework#modules loading'
  let(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'gather/zimbra_onlyoffice_downloadas_ssrf') }
  let(:context) { { status: :success, token: 'editor-token', proxy_path: '/zdocument/server1234567890', document_key: 'document123', version: nil } }

  before do
    mod.datastore.merge!('RHOST' => '192.0.2.10', 'RHOSTS' => '192.0.2.10', 'USERNAME' => 'user@example.invalid', 'PASSWORD' => 'synthetic', 'SOURCE_URL' => 'http://127.0.0.1:8080/data', 'AutoCheck' => false)
    allow(mod).to receive(:print_status)
    allow(mod).to receive(:print_good)
    allow(mod).to receive(:print_warning)
    allow(mod).to receive(:report_onlyoffice_service)
  end

  it 'saves the actual converted response before reporting success' do
    allow(mod).to receive(:owned_context).and_return(context)
    expect(mod).to receive(:zimbra_onlyoffice_save_from_origin).and_return(status: :success, key: 'document123_123')
    expect(mod).to receive(:zimbra_onlyoffice_conversion_pdf).with(context, 'document123_123', timeout: 90).and_return(status: :success, data: '%PDF-1.7 contents')
    expect(mod).to receive(:zimbra_store_loot).with('zimbra.onlyoffice.ssrf', 'application/pdf', '192.0.2.10', '%PDF-1.7 contents', anything, anything, anything).ordered.and_return('/tmp/result.pdf')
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

  it 'preserves the original session when an upload remains indeterminate' do
    mod.instance_variable_set(:@cleanup_target, mod.send(:target_context))
    mod.instance_variable_set(:@auth_token, 'original-token')
    state = { name: 'owned.docx', attempted: true }
    mod.instance_variable_set(:@owned_document, state)
    allow(mod).to receive(:zimbra_onlyoffice_remove_document).with('original-token', state: state).and_return(status: :indeterminate, reason: 'Upload has not settled')
    expect(mod).not_to receive(:zimbra_onlyoffice_end_session)
    expect(mod.send(:cleanup_owned_state)).to be(false)
    expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /cleanup is still pending/)
  end

  it 'does not send cleanup to changed target settings' do
    mod.instance_variable_set(:@cleanup_target, mod.send(:target_context))
    mod.instance_variable_set(:@auth_token, 'original-token')
    mod.datastore['RPORT'] = 8443
    expect(mod).not_to receive(:zimbra_onlyoffice_end_session)
    expect(mod.send(:cleanup_owned_state)).to be(false)
  end
end
