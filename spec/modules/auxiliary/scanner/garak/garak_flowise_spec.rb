require 'spec_helper'

RSpec.describe 'Garak Flowise discovery' do # rubocop:disable Metrics/BlockLength
  include_context 'Msf::Simple::Framework#modules loading'
  subject(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'scanner/garak/garak_flowise') }
  let(:ip) { '192.0.2.1' }
  let(:public_id) { '7a45039d-e43a-4cc3-8eab-c9d42b64b3cb' }
  let(:protected_id) { '7e01a79d-3fd3-4199-bbb7-acd68222d5dc' }
  let(:flows) do
    [
      { 'id' => public_id, 'name' => 'Public bot', 'type' => 'CHATFLOW', 'deployed' => true, 'apikeyid' => nil, 'flowData' => '{}' },
      { 'id' => protected_id, 'name' => 'Protected bot', 'type' => 'CHATFLOW', 'deployed' => true, 'apikeyid' => 'key-id', 'flowData' => '{}' }
    ]
  end
  let(:requests) { [] }

  def response(document, code = 200)
    result = Rex::Proto::Http::Response.new(code)
    result.body = document.is_a?(String) ? document : document.to_json
    result
  end

  # Answers like a Flowise server: ping and version are served without authentication.
  def stub_server(ping: response('pong'), version: response('version' => '3.1.2'), list: response(flows))
    allow(mod).to receive(:send_request_cgi) do |opts|
      requests << opts
      case opts['uri']
      when %r{/api/v1/ping\z} then ping
      when %r{/api/v1/version\z} then version
      else list
      end
    end
  end

  def reported_targets
    report = nil
    expect(mod).to have_received(:report_note) { |opts| report = opts }
    report[:data][:targets]
  end

  def target_names
    reported_targets.map { |target| target[:id] }
  end

  def gzip_response(document)
    result = response(document)
    result.body = Rex::Text.gzip(result.body)
    result.headers['Content-Encoding'] = 'gzip'
    result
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

  it 'discovers flows over HTTPS with a base path and bearer authentication' do
    mod.datastore['SSL'] = true
    mod.datastore['TARGETURI'] = '/flowise/'
    mod.datastore['API_KEY'] = 'test-key'
    stub_server
    mod.run_host(ip)
    expect(requests).to include(hash_including('uri' => '/flowise/api/v1/chatflows', 'headers' => { 'Authorization' => 'Bearer test-key' }))
    expect(mod).to have_received(:report_service).with(hash_including(name: 'https', info: 'Flowise 3.1.2'))
    expect(mod).to have_received(:print_good).with(a_string_including('Flowise 3.1.2'))
    expect(mod).to have_received(:print_status).with(a_string_including('https://192.0.2.1:3000/flowise/api/v1/prediction/', public_id, 'Public bot'))
  end

  it 'warns that a virtual host is not carried into the printed scan command' do
    mod.datastore['VHOST'] = 'flows.example'
    stub_server
    mod.run_host(ip)
    expect(mod).to have_received(:print_warning).with(a_string_including('VHOST flows.example', ip))
  end

  it 'does not warn about virtual hosts when none is set' do
    stub_server
    mod.run_host(ip)
    expect(mod).not_to have_received(:print_warning).with(a_string_including('VHOST'))
  end

  it 'tells the operator the effective SSL setting for a scan without a configuration file' do
    mod.datastore['SSL'] = true
    mod.datastore['TARGETURI'] = '/flowise/'
    stub_server
    mod.run_host(ip)
    expect(mod).to have_received(:print_status).with(a_string_including('SSL=true', '/flowise/api/v1/prediction/<flow id>'))
  end

  it 'states that SSL is off for plain HTTP' do
    stub_server
    mod.run_host(ip)
    expect(mod).to have_received(:print_status).with(a_string_including('SSL=false'))
  end

  it 'does not send the API key to the unauthenticated ping and version endpoints' do
    mod.datastore['API_KEY'] = 'test-key'
    stub_server
    mod.run_host(ip)
    public_requests = requests.reject { |opts| opts['uri'].end_with?('/chatflows') }
    expect(public_requests.length).to eq(2)
    expect(public_requests.map { |opts| opts.fetch('headers', {}) }).to all(be_empty)
  end

  it 'records the flows and whether each needs its own API key' do
    stub_server
    mod.run_host(ip)
    expect(mod).to have_received(:report_note).with(hash_including(type: 'flowise.garak.targets', data: hash_including(version: '3.1.2')))
    expect(reported_targets.map { |target| [target[:id], target[:key_required]] }).to eq([[public_id, false], [protected_id, true]])
  end

  it 'reports only flow types that the prediction API can run' do
    flows << { 'id' => '11111111-1111-1111-1111-111111111111', 'name' => 'Assistant', 'type' => 'ASSISTANT' }
    flows << { 'id' => '22222222-2222-2222-2222-222222222222', 'name' => 'Agents', 'type' => 'AGENTFLOW' }
    stub_server
    mod.run_host(ip)
    expect(target_names).to eq([public_id, protected_id, '22222222-2222-2222-2222-222222222222'].sort)
  end

  it 'replaces unprintable characters in flow names' do
    flows[0]['name'] = "evil\e[31m\nname"
    stub_server
    mod.run_host(ip)
    expect(reported_targets.map { |target| target[:name] }).to include('evil?[31m?name')
  end

  it 'replaces invisible Unicode formatting characters in flow names' do
    flows[0]['name'] = "safe\u202Etxt\u200Bend"
    stub_server
    mod.run_host(ip)
    expect(reported_targets.map { |target| target[:name] }).to include('safe?txt?end')
  end

  it 'cuts long flow names to 100 characters' do
    flows[0]['name'] = 'a' * 300
    stub_server
    mod.run_host(ip)
    expect(reported_targets.map { |target| target[:name].length }).to include(100)
    expect(reported_targets.map { |target| target[:name].length }).to all(be <= 100)
  end

  it 'reports MULTIAGENT flows' do
    flows << { 'id' => '33333333-3333-3333-3333-333333333333', 'name' => 'Multi', 'type' => 'MULTIAGENT' }
    stub_server
    mod.run_host(ip)
    expect(target_names).to include('33333333-3333-3333-3333-333333333333')
  end

  it 'reports a flow that is listed twice only once' do
    flows << flows.first.dup
    stub_server
    mod.run_host(ip)
    expect(target_names.count(public_id)).to eq(1)
  end

  it 'treats an empty flow API key id as no key required' do
    flows[0]['apikeyid'] = ''
    stub_server
    mod.run_host(ip)
    expect(reported_targets.find { |target| target[:id] == public_id }[:key_required]).to be(false)
  end

  it 'omits the default HTTPS port from endpoints' do
    mod.datastore['SSL'] = true
    mod.datastore['RPORT'] = 443
    stub_server
    mod.run_host(ip)
    expect(reported_targets.map { |target| target[:endpoint] }).to include("https://192.0.2.1/api/v1/prediction/#{public_id}")
  end

  it 'decodes a gzip compressed flow list' do
    stub_server(list: gzip_response(flows))
    mod.run_host(ip)
    expect(target_names).to eq([public_id, protected_id].sort)
  end

  it 'refuses a flow list that is too large, before or after decompressing' do
    big = { 'flows' => 'a' * (11 * 1024 * 1024) }
    [response(big), gzip_response(big)].each do |list|
      stub_server(list: list)
      expect { mod.run_host(ip) }.to raise_error(Msf::Auxiliary::Failed, /larger than the limit/)
    end
  end

  it 'fails on invalid gzip data in the flow list' do
    invalid = response('not gzip')
    invalid.headers['Content-Encoding'] = 'gzip'
    stub_server(list: invalid)
    expect { mod.run_host(ip) }.to raise_error(Msf::Auxiliary::Failed, /invalid gzip/)
  end

  it 'does not warn when the virtual host is the host itself' do
    mod.datastore['VHOST'] = ip
    stub_server
    mod.run_host(ip)
    expect(mod).not_to have_received(:print_warning).with(a_string_including('VHOST'))
  end

  it 'warns and reports no targets when there are no supported flows' do
    stub_server(list: response([]))
    mod.run_host(ip)
    expect(mod).to have_received(:print_warning).with(a_string_including('No flows'))
    expect(mod).to have_received(:report_note).with(hash_including(data: hash_including(targets: [])))
  end

  [
    ['ping that does not answer pong', { ping: -> { response('hello') } }],
    ['ping that is not HTTP 200', { ping: -> { response('pong', 404) } }],
    ['a missing version', { version: -> { response({}) } }],
    ['a version that is not a plain string', { version: -> { response('version' => '<script>') } }],
    ['a version endpoint that fails', { version: -> { response('x', 500) } }]
  ].each do |description, overrides|
    it "does not identify a service with #{description} as Flowise" do
      stub_server(**overrides.transform_values { |build| instance_exec(&build) })
      mod.run_host(ip)
      expect(mod).not_to have_received(:report_service)
      expect(requests.map { |opts| opts['uri'] }).not_to include(a_string_ending_with('/chatflows'))
    end
  end

  it 'does not raise when the server does not answer the ping' do
    allow(mod).to receive(:send_request_cgi).and_return(nil)
    expect { mod.run_host(ip) }.not_to raise_error
    expect(mod).not_to have_received(:report_service)
  end

  [401, 403].each do |code|
    it "explains authentication failure #{code}" do
      stub_server(list: response({ 'error' => 'Unauthorized Access' }, code))
      expect { mod.run_host(ip) }.to raise_error(Msf::Auxiliary::Failed, /API_KEY/)
    end
  end

  it 'fails on an unexpected HTTP status when listing flows' do
    stub_server(list: response({}, 500))
    expect { mod.run_host(ip) }.to raise_error(Msf::Auxiliary::Failed, /HTTP 500/)
  end

  [
    ['a non-JSON body', 'not json'],
    ['an object instead of a list', { 'data' => [] }],
    ['an entry that is not an object', [nil]],
    ['an entry without an id', [{ 'name' => 'x', 'type' => 'CHATFLOW' }]],
    ['an entry with an id that is not a UUID', [{ 'id' => '../x', 'name' => 'x', 'type' => 'CHATFLOW' }]],
    ['an entry without a name', [{ 'id' => '7a45039d-e43a-4cc3-8eab-c9d42b64b3cb', 'type' => 'CHATFLOW' }]]
  ].each do |description, body|
    it "rejects a flow list with #{description}" do
      stub_server(list: response(body))
      expect { mod.run_host(ip) }.to raise_error(Msf::Auxiliary::Failed, /invalid flow list/)
    end
  end

  it 'fails when the flow list request gets no response' do
    allow(mod).to receive(:send_request_cgi) do |opts|
      next response('pong') if opts['uri'].end_with?('/ping')
      next response('version' => '3.1.2') if opts['uri'].end_with?('/version')

      nil
    end
    expect { mod.run_host(ip) }.to raise_error(Msf::Auxiliary::Failed, /did not respond/)
  end

  it 'handles a request timeout without raising' do
    allow(mod).to receive(:send_request_cgi).and_raise(Rex::TimeoutError)
    expect { mod.run_host(ip) }.not_to raise_error
    expect(mod).not_to have_received(:report_service)
  end

  it 'handles a refused connection without raising' do
    allow(mod).to receive(:send_request_cgi).and_raise(Rex::ConnectionRefused)
    expect { mod.run_host(ip) }.not_to raise_error
    expect(mod).not_to have_received(:report_service)
  end

  it 'saves one REST configuration per flow and keeps API keys out of the files' do
    mod.datastore['OUTPUT_YAML'] = true
    mod.datastore['API_KEY'] = 'test-key'
    stub_server
    saved = []
    allow(mod).to receive(:store_garak_yaml) { |opts| saved << opts }
    mod.run_host(ip)
    expect(saved.map { |opts| opts[:target_type] }.uniq).to eq(['rest.RestGenerator'])
    expect(saved.to_s).not_to include('test-key')
    public_config = saved.find { |opts| opts[:target_name].end_with?(public_id) }
    expect(public_config[:key_env_var]).to be_nil
    expect(public_config[:config].dig('plugins', 'generators', 'rest', 'RestGenerator')).to include(
      'uri' => "http://192.0.2.1:3000/api/v1/prediction/#{public_id}",
      'method' => 'post',
      'headers' => { 'Content-Type' => 'application/json' },
      'req_template_json_object' => { 'question' => '$INPUT' },
      'response_json' => true,
      'response_json_field' => 'text'
    )
    expect(public_config[:config].dig('plugins', 'generators', 'rest', 'RestGenerator')).not_to have_key('key_env_var')
  end

  [
    ['flows.example', 3000, false, 'flows.example:3000'],
    ['flows.example', 443, true, 'flows.example'],
    ['2001:db8::2', 3000, false, '[2001:db8::2]:3000'],
    [nil, 3000, false, nil], ['192.0.2.1', 3000, false, nil],
    [nil, 80, true, '192.0.2.1'], [nil, 443, false, '192.0.2.1']
  ].each do |vhost, port, tls, expected|
    it "saves Host #{expected.inspect} for VHOST #{vhost.inspect} on port #{port}" do
      mod.datastore.merge!('OUTPUT_YAML' => true, 'VHOST' => vhost, 'RPORT' => port, 'SSL' => tls)
      saved = []
      allow(mod).to receive(:store_garak_yaml) { |opts| saved << opts }
      stub_server
      mod.run_host(ip)
      expect(saved.map { |opts| opts[:config].dig('plugins', 'generators', 'rest', 'RestGenerator', 'headers')['Host'] }).to all(eq(expected))
    end
  end

  it 'names an environment variable for flows that need their own API key' do
    mod.datastore['OUTPUT_YAML'] = true
    stub_server
    saved = []
    allow(mod).to receive(:store_garak_yaml) { |opts| saved << opts }
    mod.run_host(ip)
    protected_config = saved.find { |opts| opts[:target_name].end_with?(protected_id) }
    expect(protected_config[:key_env_var]).to eq('FLOWISE_API_KEY')
    generator = protected_config[:config].dig('plugins', 'generators', 'rest', 'RestGenerator')
    expect(generator['headers']).to include('Authorization' => 'Bearer $KEY')
    expect(generator['key_env_var']).to eq('FLOWISE_API_KEY')
  end

  it 'does not save configurations unless OUTPUT_YAML is set' do
    stub_server
    allow(mod).to receive(:store_garak_yaml)
    mod.run_host(ip)
    expect(mod).not_to have_received(:store_garak_yaml)
  end

  it 'rejects a negative REST timeout' do
    mod.datastore['OUTPUT_YAML'] = true
    mod.datastore['REST_TIMEOUT'] = -5
    stub_server
    expect { mod.run_host(ip) }.to raise_error(Msf::Auxiliary::Failed, /REST_TIMEOUT/)
  end

  it 'rejects a REST timeout that is not positive' do
    mod.datastore['OUTPUT_YAML'] = true
    mod.datastore['REST_TIMEOUT'] = 0
    stub_server
    expect { mod.run_host(ip) }.to raise_error(Msf::Auxiliary::Failed, /REST_TIMEOUT/)
  end
end
