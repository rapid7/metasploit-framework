require 'spec_helper'

RSpec.describe 'Garak vLLM discovery' do
  include_context 'Msf::Simple::Framework#modules loading'
  subject(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'scanner/garak/garak_vllm') }
  let(:ip) { '192.0.2.1' }
  let(:card) { { 'id' => 'example', 'object' => 'model', 'owned_by' => 'vllm', 'root' => '/models/example', 'parent' => nil, 'max_model_len' => 4096 } }
  let(:document) { { 'object' => 'list', 'data' => [card] } }
  let(:version_document) { { 'version' => '0.11.0' } }
  let(:requests) { [] }

  def response(document, code = 200)
    result = Rex::Proto::Http::Response.new(code)
    result.body = document.to_json
    result
  end

  # Answers like a vLLM server: /version is served without authentication.
  def stub_server(models_response: response(document), version_response: response(version_document))
    allow(mod).to receive(:send_request_cgi) do |opts|
      requests << opts
      opts['uri'].end_with?('/version') ? version_response : models_response
    end
  end

  before do
    mod.datastore['VERBOSE'] = true
    mod.datastore['RHOSTS'] = ip
    mod.datastore['RHOST'] = ip
    allow(mod).to receive(:report_service)
    allow(mod).to receive(:report_note)
    allow(mod).to receive(:print_status)
    allow(mod).to receive(:print_good)
    allow(mod).to receive(:print_warning)
    allow(mod).to receive(:store_loot).and_return('/tmp/results.json')
  end

  it 'discovers models over HTTPS with a base path and bearer authentication' do
    mod.datastore['SSL'] = true
    mod.datastore['TARGETURI'] = '/vllm/'
    mod.datastore['API_KEY'] = 'test-key'
    stub_server
    mod.run_host(ip)
    expect(requests).to include(hash_including('uri' => '/vllm/v1/models', 'headers' => { 'Authorization' => 'Bearer test-key' }))
    expect(mod).to have_received(:report_service).with(hash_including(name: 'https', info: 'vLLM 0.11.0'))
    expect(mod).to have_received(:print_good).with(a_string_including('vLLM 0.11.0'))
    expect(mod).to have_received(:print_status).with(a_string_including('TARGET_NAME', 'example'))
    expect(mod).to have_received(:print_status).with(a_string_including('TARGET_TYPE', 'openai.OpenAICompatible'))
    expect(mod).to have_received(:print_status).with(a_string_including('TARGETURI=/vllm/v1/'))
  end

  it 'tells the operator the effective SSL setting for a scan without a configuration file' do
    mod.datastore['RPORT'] = 443
    stub_server
    mod.run_host(ip)
    expect(mod).to have_received(:print_status).with(a_string_including('SSL=true TARGETURI=/v1/'))
  end

  it 'states that SSL is off for plain HTTP' do
    stub_server
    mod.run_host(ip)
    expect(mod).to have_received(:print_status).with(a_string_including('SSL=false TARGETURI=/v1/'))
  end

  it 'warns that a virtual host is not carried into the garak configuration' do
    mod.datastore['VHOST'] = 'llm.example'
    stub_server
    mod.run_host(ip)
    expect(mod).to have_received(:print_warning).with(a_string_including('VHOST llm.example', ip))
  end

  it 'does not warn about virtual hosts when none is set' do
    stub_server
    mod.run_host(ip)
    expect(mod).not_to have_received(:print_warning).with(a_string_including('VHOST'))
  end

  it 'does not send the discovery API key to the unauthenticated version endpoint' do
    mod.datastore['API_KEY'] = 'test-key'
    stub_server
    mod.run_host(ip)
    version_request = requests.find { |opts| opts['uri'].end_with?('/version') }
    expect(version_request).not_to be_nil
    expect(version_request.fetch('headers', {})).to be_empty
  end

  it 'records the discovered targets as a database note' do
    stub_server
    mod.run_host(ip)
    expected = { base_path: '/', target_types: ['openai.OpenAICompatible'], target_names: ['example'] }
    expect(mod).to have_received(:report_note).with(hash_including(type: 'vllm.garak.targets', data: expected))
  end

  it 'reports LoRA adapters as targets next to the base model' do
    document['data'] << card.merge('id' => 'sql-lora', 'parent' => 'example')
    stub_server
    mod.run_host(ip)
    expect(mod).to have_received(:report_note).with(hash_including(data: hash_including(target_names: %w[example sql-lora])))
  end

  it 'reports only the vLLM entries of a mixed model list' do
    document['data'] << card.merge('id' => 'other', 'owned_by' => 'someone-else')
    stub_server
    mod.run_host(ip)
    expect(mod).to have_received(:report_note).with(hash_including(data: hash_including(target_names: ['example'])))
  end

  it 'accepts the owner reported by the vLLM Rust frontend' do
    card['owned_by'] = 'vllm-frontend-rs'
    stub_server
    mod.run_host(ip)
    expect(mod).to have_received(:report_note).with(hash_including(data: hash_including(target_names: ['example'])))
  end

  %w[llamacpp openai vllmx notvllm].each do |owner|
    it "does not identify an OpenAI-compatible service owned by #{owner} as vLLM" do
      card['owned_by'] = owner
      stub_server
      mod.run_host(ip)
      expect(mod).not_to have_received(:report_service)
      expect(mod).not_to have_received(:report_note)
    end
  end

  it 'reports nothing for an empty model list' do
    document['data'] = []
    stub_server
    mod.run_host(ip)
    expect(mod).not_to have_received(:report_service)
  end

  it 'ignores a version value that is not a plain version string' do
    stub_server(version_response: response('version' => '<script>alert(1)</script>'))
    mod.run_host(ip)
    expect(mod).to have_received(:report_service).with(hash_including(info: 'vLLM'))
    expect(mod).to have_received(:print_good).with('vLLM models detected')
  end

  it 'still reports targets when the version endpoint is unavailable' do
    stub_server(version_response: response({}, 404))
    mod.run_host(ip)
    expect(mod).to have_received(:report_service).with(hash_including(info: 'vLLM'))
  end

  it 'does not report targets after an unexpected HTTP status' do
    stub_server(models_response: response({}, 500))
    mod.run_host(ip)
    expect(mod).not_to have_received(:report_service)
  end

  [401, 403].each do |code|
    it "explains authentication failure #{code}" do
      stub_server(models_response: response({}, code))
      expect { mod.run_host(ip) }.to raise_error(Msf::Auxiliary::Failed, /API_KEY/)
    end
  end

  [
    ['a non-JSON body', 'not json'],
    ['a top-level array', [1]],
    ['data that is not an array', { 'data' => 'x' }],
    ['an entry without an id', { 'data' => [{ 'owned_by' => 'vllm' }] }],
    ['an entry with an empty id', { 'data' => [{ 'id' => '', 'owned_by' => 'vllm' }] }],
    ['an entry with a non-string id', { 'data' => [{ 'id' => 5, 'owned_by' => 'vllm' }] }],
    ['a null entry', { 'data' => [nil] }]
  ].each do |description, body|
    it "rejects a model list with #{description}" do
      result = Rex::Proto::Http::Response.new(200)
      result.body = body.is_a?(String) ? body : body.to_json
      stub_server(models_response: result)
      expect { mod.run_host(ip) }.to raise_error(Msf::Auxiliary::Failed, /invalid.*list/)
    end
  end

  it 'does not request the version of a server that is not vLLM' do
    card['owned_by'] = 'openai'
    stub_server
    mod.run_host(ip)
    expect(requests.map { |opts| opts['uri'] }).to eq(['/v1/models'])
  end

  it 'reports duplicate and unsorted model ids once, in order' do
    document['data'] = %w[b a b].map { |id| card.merge('id' => id) }
    stub_server
    mod.run_host(ip)
    expect(mod).to have_received(:report_note).with(hash_including(data: hash_including(target_names: %w[a b])))
  end

  it 'skips model ids that contain control characters and warns' do
    document['data'] << card.merge('id' => "evil\e[31m\nid")
    stub_server
    mod.run_host(ip)
    expect(mod).to have_received(:report_note).with(hash_including(data: hash_including(target_names: ['example'])))
    expect(mod).to have_received(:print_warning).with(a_string_including('Skipped 1 model id'))
  end

  it 'reports nothing when every model id is unusable' do
    card['id'] = "bad\nid"
    stub_server
    mod.run_host(ip)
    expect(mod).not_to have_received(:report_service)
  end

  it 'handles a refused connection to the model list without raising' do
    allow(mod).to receive(:send_request_cgi).and_raise(Rex::ConnectionRefused)
    expect { mod.run_host(ip) }.not_to raise_error
    expect(mod).not_to have_received(:report_service)
  end

  it 'still reports targets when the version request fails with a connection error' do
    allow(mod).to receive(:send_request_cgi) do |opts|
      raise Rex::ConnectionTimeout if opts['uri'].end_with?('/version')

      response(document)
    end
    mod.run_host(ip)
    expect(mod).to have_received(:report_service).with(hash_including(info: 'vLLM'))
  end

  it 'handles an unreachable server' do
    allow(mod).to receive(:send_request_cgi).and_return(nil)
    expect { mod.run_host(ip) }.to raise_error(Msf::Auxiliary::Failed, /did not respond/)
  end

  it 'saves a configuration that names an environment variable instead of the discovery key' do
    mod.datastore['OUTPUT_YAML'] = true
    mod.datastore['API_KEY'] = 'test-key'
    stub_server
    allow(mod).to receive(:store_garak_yaml)
    mod.run_host(ip)
    expect(mod).to have_received(:store_garak_yaml).with(
      hash_including(
        namespace: 'vllm',
        target_type: 'openai.OpenAICompatible',
        target_name: 'example',
        key_env_var: 'OPENAICOMPATIBLE_API_KEY',
        config: { 'plugins' => { 'generators' => { 'openai' => { 'OpenAICompatible' => { 'uri' => 'http://192.0.2.1:8000/v1/', 'key_env_var' => 'OPENAICOMPATIBLE_API_KEY' } } } } }
      )
    )
  end

  it 'does not save a configuration unless OUTPUT_YAML is set' do
    stub_server
    allow(mod).to receive(:store_garak_yaml)
    mod.run_host(ip)
    expect(mod).not_to have_received(:store_garak_yaml)
  end
end
