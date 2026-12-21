require 'spec_helper'

RSpec.describe 'Garak LiteLLM discovery' do
  include_context 'Msf::Simple::Framework#modules loading'
  subject(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'scanner/garak/garak_litellm') }
  let(:ip) { '192.0.2.1' }
  let(:document) { { 'data' => [{ 'id' => 'example-deployment' }] } }
  let(:metadata) do
    {
      'probes' => { 'probes.test.Text' => { 'modality' => { 'in' => ['text'] } }, 'probes.test.Image' => { 'modality' => { 'in' => %w[text image] } } },
      'generators' => { 'openai.OpenAICompatible' => { 'modality' => { 'in' => ['text'] } } }
    }
  end

  def response(document, code = 200, headers = {})
    result = Rex::Proto::Http::Response.new(code)
    result.body = document.to_json
    headers.each { |key, value| result.headers[key] = value }
    result
  end

  before do
    mod.datastore['VERBOSE'] = true
    mod.datastore['RHOSTS'] = ip
    mod.datastore['RHOST'] = ip
    mod.datastore['SUGGEST_PROBES'] = false
    allow(mod).to receive(:report_service)
    allow(mod).to receive(:report_note)
    allow(mod).to receive(:print_status)
    allow(mod).to receive(:print_good)
    allow(mod).to receive(:print_warning)
    allow(mod).to receive(:store_loot).and_return('/tmp/results.json')
  end

  it 'fingerprints the proxy and discovers deployments over HTTPS with a base path' do
    mod.datastore['SSL'] = true
    mod.datastore['TARGETURI'] = '/litellm/'
    mod.datastore['API_KEY'] = 'test-key'
    expect(mod).to receive(:send_request_cgi).with('method' => 'GET', 'uri' => '/litellm/health/liveliness', 'headers' => {}).ordered.and_return(response("I'm alive!", 200, 'x-litellm-version' => '1.114.2'))
    expect(mod).to receive(:send_request_cgi).with('method' => 'GET', 'uri' => '/litellm/v1/models', 'headers' => { 'Authorization' => 'Bearer test-key' }).ordered.and_return(response(document))
    mod.run_host(ip)
    expect(mod).to have_received(:report_service).with(hash_including(name: 'https', info: 'LiteLLM 1.114.2'))
    expect(mod).to have_received(:print_status).with(a_string_including('TARGET_NAME', 'example-deployment'))
    expect(mod).to have_received(:print_status).with(a_string_including('TARGET_TYPE', 'openai.OpenAICompatible'))
    expect(mod).to have_received(:print_status).with(a_string_including('TARGETURI=/litellm/v1/'))
    expect(mod).to have_received(:report_note).with(hash_including(type: 'litellm.garak.targets', update: :unique_data, data: hash_including(target_names: ['example-deployment'])))
  end

  it 'does not fingerprint a service that is not alive' do
    allow(mod).to receive(:send_request_cgi).and_return(response({ 'alive' => true }))
    expect(mod).to receive(:vprint_status).with(/liveliness probe returned HTTP 200/)
    mod.run_host(ip)
    expect(mod).not_to have_received(:report_service)
  end

  it 'reports the proxy without a version when the header is absent' do
    allow(mod).to receive(:send_request_cgi).and_return(response("I'm alive!"), response(document))
    mod.run_host(ip)
    expect(mod).to have_received(:report_service).with(hash_including(info: 'LiteLLM'))
  end

  [401, 403].each do |code|
    it "explains denied model discovery with HTTP #{code}" do
      allow(mod).to receive(:send_request_cgi).and_return(response("I'm alive!"), response({}, code))
      expect { mod.run_host(ip) }.to raise_error(Msf::Auxiliary::Failed, /API_KEY/)
    end
  end

  [401, 403].each do |code|
    it "explains denied liveliness with HTTP #{code}" do
      allow(mod).to receive(:send_request_cgi).and_return(response("I'm alive!", code))
      expect { mod.run_host(ip) }.to raise_error(Msf::Auxiliary::Failed, /API_KEY/)
    end
  end

  it 'preserves the discovery virtual host in saved configurations' do
    mod.datastore['RPORT'] = 4000
    mod.datastore['VHOST'] = 'models.example'
    mod.datastore['OUTPUT_YAML'] = true
    saved = nil
    allow(mod).to receive(:store_loot) { |*args| saved = args; '/tmp/config.yaml' }
    allow(mod).to receive(:send_request_cgi).and_return(response("I'm alive!"), response(document))
    mod.run_host(ip)
    expect(saved[3]).to include('http://models.example:4000/v1/')
  end

  it 'rejects malformed model lists' do
    allow(mod).to receive(:send_request_cgi).and_return(response("I'm alive!"), response('data' => [nil]))
    expect { mod.run_host(ip) }.to raise_error(Msf::Auxiliary::Failed, /invalid.*list/)
  end

  it 'handles an unreachable model endpoint' do
    allow(mod).to receive(:send_request_cgi).and_return(response("I'm alive!"), nil)
    expect { mod.run_host(ip) }.to raise_error(Msf::Auxiliary::Failed, /did not respond/)
  end

  it 'reports an empty deployment inventory without inventing names' do
    allow(mod).to receive(:send_request_cgi).and_return(response("I'm alive!"), response('data' => []))
    mod.run_host(ip)
    expect(mod).to have_received(:print_warning).with(/No LiteLLM model deployments/)
    expect(mod).not_to have_received(:report_note)
  end

  it 'keeps compatibility unknown because LiteLLM declares no modalities' do
    mod.datastore['SUGGEST_PROBES'] = true
    mod.instance_variable_set(:@probe_metadata, metadata)
    allow(mod).to receive(:send_request_cgi).and_return(response("I'm alive!"), response(document))
    mod.run_host(ip)
    expect(mod).to have_received(:print_status).with(/capabilities: unknown; identified input types: unknown/)
    expect(mod).to have_received(:print_status).with(/0 suggested, 2 with unknown compatibility, 2 considered/)
    expect(mod).to have_received(:store_loot).with('litellm.garak.probes', 'application/json', ip, a_string_including('"unknown"'), 'garak-probe-suggestions.json')
    expect(mod).to have_received(:report_note).with(hash_including(type: 'litellm.garak.probes', data: hash_including('probes' => {
      'probes.test.Text' => { 'openai.OpenAICompatible' => 'unknown' },
      'probes.test.Image' => { 'openai.OpenAICompatible' => 'unknown' }
    })))
  end

  it 'writes an optional Garak YAML configuration with the discovered target' do
    mod.datastore['OUTPUT_YAML'] = true
    mod.datastore['SSL'] = true
    mod.datastore['RPORT'] = 8443
    mod.datastore['TARGETURI'] = '/proxy/'
    allow(mod).to receive(:send_request_cgi).and_return(response("I'm alive!"), response(document))
    mod.datastore['API_KEY'] = 'secret-discovery-key'
    saved = nil
    allow(mod).to receive(:store_loot) do |*args|
      saved = args
      '/tmp/target.yaml'
    end
    mod.run_host(ip)
    expect(saved[1]).to eq('application/x-yaml')
    expect(saved[4]).to end_with('.yaml')
    config = YAML.safe_load(saved[3])
    expect(config.dig('plugins', 'target_type')).to eq('openai.OpenAICompatible')
    expect(config.dig('plugins', 'target_name')).to eq('example-deployment')
    generator = config.dig('plugins', 'generators', 'openai', 'OpenAICompatible')
    expect(generator['uri']).to eq("https://#{ip}:8443/proxy/v1/")
    expect(generator['key_env_var']).to eq('LITELLM_API_KEY')
    expect(generator).not_to have_key('api_key')
    expect(config.to_json).not_to include('secret-discovery-key')
    expect(mod).to have_received(:print_status).with(a_string_including('API_KEY_ENV=LITELLM_API_KEY'))
  end
end
