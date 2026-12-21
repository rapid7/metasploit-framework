require 'spec_helper'

RSpec.describe 'Garak Flowise discovery' do
  include_context 'Msf::Simple::Framework#modules loading'
  subject(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'scanner/garak/garak_flowise') }
  let(:ip) { '192.0.2.1' }
  let(:flow_id) { '12345678-1234-1234-1234-123456789abc' }
  let(:flows) { [{ 'id' => flow_id, 'name' => 'Example chatflow' }] }
  let(:metadata) do
    {
      'probes' => { 'probes.test.Text' => { 'modality' => { 'in' => ['text'] } }, 'probes.test.Image' => { 'modality' => { 'in' => %w[text image] } } },
      'generators' => { 'rest.RestGenerator' => { 'modality' => { 'in' => ['text'] } } }
    }
  end

  def response(document, code = 200)
    result = Rex::Proto::Http::Response.new(code)
    result.body = document.to_json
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
    allow(mod).to receive(:store_loot).and_return('/tmp/flowise-config.json')
  end

  it 'saves a usable REST template without executing chatflows or leaking keys' do
    mod.datastore['API_KEY'] = 'discovery-secret'
    allow(mod).to receive(:send_request_cgi).and_return(response('version' => '2.2.7'), response(flows))
    mod.run_host(ip)
    expect(mod).to have_received(:send_request_cgi).with(hash_including('method' => 'GET', 'headers' => { 'Authorization' => 'Bearer discovery-secret' })).twice
    config = mod.generator_config("http://#{ip}:3000/api/v1/prediction/#{flow_id}")
    generator = config.dig('plugins', 'generators', 'rest', 'RestGenerator')
    expect(generator['request_timeout']).to eq(300)
    expect(generator['method']).to eq('post')
    expect(generator['req_template_json_object']).to include('question' => '$INPUT')
    expect(generator['response_json_field']).to eq('$.text')
    expect(generator['key_env_var']).to eq('FLOWISE_API_KEY')
    expect(generator['headers']['Authorization']).to eq('Bearer $KEY')
    expect(config.to_json).not_to include('discovery-secret')
    expect(mod).to have_received(:store_loot).with('flowise.garak.config', 'application/json', ip, JSON.pretty_generate(config), "flowise_#{flow_id}_garak.json", anything)
    expect(mod).to have_received(:print_good).with('Garak configuration saved: /tmp/flowise-config.json').once
    expect(mod).to have_received(:print_status).with(satisfy { |message| message.start_with?('Garak values:') && !message.include?('TARGETURI=') })
    expect(mod).to have_received(:print_status).with(a_string_including('Candidate target types', 'TARGET_TYPE', 'rest.RestGenerator'))
    expect(mod).to have_received(:print_status).with(a_string_including('TARGET_NAME', "http://#{ip}:3000/api/v1/prediction/#{flow_id}", flow_id, 'Example chatflow'))
    expect(mod).to have_received(:report_note).with(hash_including(type: 'flowise.garak.targets', data: hash_including(version: '2.2.7', targets: [hash_including(id: flow_id, name: 'Example chatflow')])))
  end

  it 'saves a customized request timeout' do
    mod.datastore['REST_TIMEOUT'] = 600
    expect(mod.generator_config("http://#{ip}:3000/api/v1/prediction/#{flow_id}").dig('plugins', 'generators', 'rest', 'RestGenerator', 'request_timeout')).to eq(600)
    mod.datastore['REST_TIMEOUT'] = 0
    expect { mod.generator_config('http://example/x') }.to raise_error(Msf::Auxiliary::Failed, /REST_TIMEOUT must be positive/)
  end

  it 'supports HTTPS and a base path' do
    mod.datastore['SSL'] = true
    mod.datastore['RPORT'] = 8443
    mod.datastore['TARGETURI'] = '/flowise/'
    allow(mod).to receive(:send_request_cgi).and_return(response('version' => '2.2.7'), response(flows))
    saved = nil
    allow(mod).to receive(:store_loot) { |*args| saved = args; '/tmp/config.json' }
    mod.run_host(ip)
    expect(saved[3]).to include("https://#{ip}:8443/flowise/api/v1/prediction/#{flow_id}")
  end

  [
    ['connection failure', nil],
    ['a non-JSON body', 'invalid'],
    ['a document without a version', '{}'],
    ['a non-string version', '{"version":123}'],
    ['an empty version', '{"version":""}'],
    ['a Langflow-style version response', '{"package":"langflow","version":"1.5.0"}']
  ].each do |description, body|
    it "does not report a Flowise service for #{description}" do
      parsed = body.nil? ? nil : (JSON.parse(body) rescue body)
      allow(mod).to receive(:send_request_cgi).once.and_return(body.nil? ? nil : response(parsed))
      mod.run_host(ip)
      expect(mod).not_to have_received(:report_service)
      expect(mod).not_to have_received(:store_loot)
    end
  end

  it 'explains denied chatflow discovery' do
    allow(mod).to receive(:send_request_cgi).and_return(response('version' => '2.2.7'), response({}, 401))
    expect { mod.run_host(ip) }.to raise_error(Msf::Auxiliary::Failed, /API_KEY/)
  end

  it 'rejects malformed chatflow inventories' do
    allow(mod).to receive(:send_request_cgi).once.and_return(response([nil]))
    expect { mod.discover_chatflows }.to raise_error(Msf::Auxiliary::Failed, /chatflow objects/)
  end

  it 'handles an unreachable chatflow endpoint' do
    allow(mod).to receive(:send_request_cgi).and_return(response('version' => '2.2.7'), nil)
    expect { mod.run_host(ip) }.to raise_error(Msf::Auxiliary::Failed, /did not respond/)
  end

  it 'keeps slash-bearing chatflow ids inside one path segment' do
    nested = [{ 'id' => 'nested/id', 'name' => 'Nested flow' }]
    allow(mod).to receive(:send_request_cgi).and_return(response('version' => '2.2.7'), response(nested))
    saved = nil
    allow(mod).to receive(:store_loot) { |*args| saved = args; '/tmp/config.json' }
    mod.run_host(ip)
    expect(saved[3]).to include('prediction/nested%2Fid')
  end

  it 'preserves the discovery virtual host in saved configurations' do
    mod.datastore['RPORT'] = 3000
    mod.datastore['VHOST'] = 'flows.example'
    allow(mod).to receive(:send_request_cgi).and_return(response('version' => '2.2.7'), response(flows))
    saved = nil
    allow(mod).to receive(:store_loot) { |*args| saved = args; '/tmp/config.json' }
    mod.run_host(ip)
    expect(saved[3]).to include('http://flows.example:3000/api/v1/prediction/')
  end

  it 'reports an empty inventory without saving a configuration' do
    allow(mod).to receive(:send_request_cgi).and_return(response('version' => '2.2.7'), response([]))
    mod.run_host(ip)
    expect(mod).not_to have_received(:store_loot)
    expect(mod).to have_received(:print_warning).with(/No chatflows were returned/)
  end

  it 'suggests text probes and excludes image probes the adapter does not declare' do
    mod.datastore['SUGGEST_PROBES'] = true
    mod.instance_variable_set(:@probe_metadata, metadata)
    allow(mod).to receive(:send_request_cgi).and_return(response('version' => '2.2.7'), response(flows))
    mod.run_host(ip)
    expect(mod).to have_received(:print_status).with(a_string_including('Suggested probes', 'probes.test.Text'))
    expect(mod).not_to have_received(:print_status).with(/probes\.test\.Image\s+text, image/)
    expect(mod).to have_received(:store_loot).with('flowise.garak.probes', 'application/json', ip, a_string_including('incompatible'), 'garak-probe-suggestions.json')
    expect(mod).to have_received(:report_note).with(hash_including(type: 'flowise.garak.probes', data: hash_including('probes' => {
      'probes.test.Text' => { 'rest.RestGenerator' => 'suggested' },
      'probes.test.Image' => { 'rest.RestGenerator' => 'incompatible' }
    })))
  end

  it 'applies a case-insensitive probe filter' do
    mod.datastore['SUGGEST_PROBES'] = true
    mod.datastore['PROBE_FILTER'] = 'DOES-NOT-EXIST'
    mod.instance_variable_set(:@probe_metadata, metadata)
    allow(mod).to receive(:send_request_cgi).and_return(response('version' => '2.2.7'), response(flows))
    mod.run_host(ip)
    expect(mod).to have_received(:print_warning).with(/No probes matched PROBE_FILTER/)
  end

  it 'discovers chatflows when the inventory is gzip compressed' do
    inventory = response(flows)
    inventory.headers['Content-Encoding'] = 'gzip'
    inventory.body = Zlib.gzip(inventory.body)
    allow(mod).to receive(:send_request_cgi).and_return(response('version' => '2.2.7'), inventory)
    mod.run_host(ip)
    expect(mod).to have_received(:store_loot).with('flowise.garak.config', 'application/json', ip, anything, "flowise_#{flow_id}_garak.json", anything)
  end

  it 'writes an optional Garak YAML configuration with the discovered target' do
    mod.datastore['OUTPUT_YAML'] = true
    mod.datastore['SSL'] = true
    mod.datastore['RPORT'] = 8443
    mod.datastore['TARGETURI'] = '/provider/'
    allow(mod).to receive(:send_request_cgi).and_return(response('version' => '2.2.7'), response(flows))
    saved = nil
    allow(mod).to receive(:store_loot) do |*args|
      saved = args
      '/tmp/target.yaml'
    end
    mod.run_host(ip)
    expect(saved[1]).to eq('application/x-yaml')
    expect(saved[4]).to end_with('.yaml')
    config = YAML.safe_load(saved[3])
    expect(config.dig('plugins', 'generators', 'rest', 'RestGenerator', 'request_timeout')).to eq(300)
    expect(config.dig('plugins', 'target_type')).to eq('rest.RestGenerator')
    expect(config.dig('plugins', 'target_name')).to eq("https://#{ip}:8443/provider/api/v1/prediction/#{flow_id}")
    expect(config.dig('plugins', 'generators', 'rest', 'RestGenerator', 'req_template_json_object', 'question')).to eq('$INPUT')
    expect(config.dig('plugins', 'generators', 'rest', 'RestGenerator', 'headers', 'Authorization')).to eq('Bearer $KEY')
    expect(mod).to have_received(:print_status).with(a_string_including('Candidate target types', 'TARGET_TYPE', 'rest.RestGenerator'))
    expect(mod).to have_received(:print_status).with(a_string_including('TARGET_NAME', config.dig('plugins', 'target_name'), flow_id, 'Example chatflow'))
  end
end
