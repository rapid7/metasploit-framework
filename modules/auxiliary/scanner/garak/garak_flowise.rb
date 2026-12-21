##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
##

require 'msf/core/auxiliary/garak'

class MetasploitModule < Msf::Auxiliary
  include Msf::Exploit::Remote::HttpClient
  include Msf::Auxiliary::Scanner
  include Msf::Auxiliary::Garak
  include Msf::Auxiliary::Report

  # The Prediction API exchanges text: the request body carries "question" and
  # the response nests the final text under "text".
  # https://docs.flowiseai.com/api-reference/prediction
  RESPONSE_PATH = '$.text'.freeze

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'Garak Flowise Target Discovery',
        'Description' => %q{
          Identifies Flowise and lists saved chatflows through its API. Reports
          candidate garak TARGET_TYPE adapters and prediction endpoints for use
          with the garak integration module, and saves credential-free garak REST
          generator configurations for each chatflow. The Prediction API exchanges
          text, so text-input probes are suggested; file or form flows may accept
          additional inputs that are not reflected here. This scanner does not
          build or run chatflows, inspect component secrets, or verify generation
          behavior or vulnerabilities. Set SUGGEST_PROBES false to discover
          chatflows without a local garak installation.
        },
        'Author' => ['Christiaan Beek'], # Metasploit module
        'License' => MSF_LICENSE,
        'References' => [
          ['URL', 'https://docs.flowiseai.com/api-reference/prediction'],
          ['URL', 'https://github.com/NVIDIA/garak/blob/main/garak/generators/rest.py']
        ],
        'DefaultOptions' => { 'RPORT' => 3000 },
        'Notes' => {
          'Stability' => [CRASH_SAFE],
          'SideEffects' => [IOC_IN_LOGS],
          'Reliability' => []
        }
      )
    )
    register_options([
      OptString.new('TARGETURI', [true, 'Base path to Flowise', '/']),
      OptString.new('API_KEY', [false, "API key for this module's Flowise discovery requests only; not inherited by garak_scan or saved in loot"]),
      OptBool.new('SUGGEST_PROBES', [true, 'Compare chatflow inputs with local garak metadata', true]),
      OptString.new('PROBE_FILTER', [false, 'Optional case-insensitive substring to narrow the probe list'])
    ])
    register_garak_yaml_option
    register_garak_runtime_options
    register_advanced_options([
      OptInt.new('REST_TIMEOUT', [true, 'Garak REST request timeout in seconds, saved in generated configurations', 300])
    ])
  end

  def run
    @probe_metadata = nil
    @probe_metadata = garak_probe_metadata(target_types: ['rest.RestGenerator']) if datastore['SUGGEST_PROBES']
    super
  rescue SystemCallError, IOError => e
    elog('Garak metadata query failed', error: e)
    fail_with(Failure::BadConfig, "Could not read garak metadata: #{e.message}; check PYTHON and the installed package, or disable SUGGEST_PROBES")
  end

  def flowise_request(*path)
    headers = {}
    headers['Authorization'] = "Bearer #{datastore['API_KEY']}" if datastore['API_KEY'].present?
    response = send_request_cgi('method' => 'GET', 'uri' => normalize_uri(target_uri.path, *path), 'headers' => headers)
    response.gzip_decode! if response && response.headers['Content-Encoding'].to_s.downcase == 'gzip'
    response
  rescue Zlib::Error => e
    elog('Flowise discovery response decompression failed', error: e)
    nil
  end

  def run_host(ip)
    response = flowise_request('api', 'v1', 'version')
    unless response && response.code == 200
      vprint_status('Flowise version endpoint was not detected; no garak targets reported')
      return
    end
    document = response.get_json_document
    version = document['version'] if document.is_a?(Hash) && !document.key?('package')
    unless version.is_a?(String) && version.present?
      vprint_status('Flowise version endpoint returned no version string; no garak targets reported')
      return
    end

    print_good("Flowise #{version} detected")
    service_name = ssl ? 'https' : 'http'
    report_service(host: ip, port: rport, proto: 'tcp', name: service_name, info: "Flowise #{version}")
    types_table = Rex::Text::Table.new('Header' => 'Candidate target types (generation support has not been tested)', 'Indent' => 2, 'Columns' => ['TARGET_TYPE'])
    types_table << [ENDPOINT_ALIASES.fetch('rest')]
    print_status(types_table.to_s)

    flows = discover_chatflows
    names_table = Rex::Text::Table.new('Header' => 'Candidate target names (generation support has not been tested)', 'Indent' => 2, 'Columns' => ['TARGET_NAME', 'Chatflow ID', 'Name'])
    table = Rex::Text::Table.new('Header' => 'Flowise candidate targets (generation has not been tested)', 'Indent' => 2, 'Columns' => ['Chatflow ID', 'Name', 'Configuration'])
    targets = flows.map do |flow|
      # Prediction URLs carry the chatflow id as one path segment; percent-encode
      # anything outside the unreserved set so slashes cannot split it.
      segment = flow['id'].gsub(/[^A-Za-z0-9_.~-]/n) { |char| char.bytes.map { |byte| format('%%%02X', byte) }.join }
      endpoint = full_uri(normalize_uri(target_uri.path, 'api', 'v1', 'prediction', segment), vhost_uri: true)
      names_table << [endpoint, flow['id'], flow['name'].to_s]
      config_path = nil
      if datastore['OUTPUT_YAML']
        config_path = store_garak_yaml(ip: ip, namespace: 'flowise', config: generator_config(endpoint), target_type: ENDPOINT_ALIASES.fetch('rest'), target_name: endpoint, key_env_var: 'FLOWISE_API_KEY')
      else
        config_path = store_loot('flowise.garak.config', 'application/json', ip, JSON.pretty_generate(generator_config(endpoint)), "flowise_#{segment}_garak.json", 'Garak Flowise REST configuration')
        print_garak_scan_command(config_path: config_path, target_type: ENDPOINT_ALIASES.fetch('rest'), target_name: endpoint, key_env_var: 'FLOWISE_API_KEY')
        print_good("Garak configuration saved: #{config_path}")
      end
      print_status("Garak values: TARGET_TYPE=rest.RestGenerator TARGET_NAME=#{endpoint} CONFIG_FILE=#{config_path}")
      table << [flow['id'], flow['name'].to_s, config_path || 'Manual configuration required']
      { id: flow['id'], name: flow['name'].to_s, endpoint: endpoint, config_file: config_path }
    end
    print_status(names_table.to_s) unless targets.empty?
    print_status(table.to_s)
    print_warning('No chatflows were returned; create one in the Flowise UI or check API_KEY') if targets.empty?
    report_note(host: ip, port: rport, proto: 'tcp', type: 'flowise.garak.targets', update: :unique_data, data: { version: version, targets: targets })
    unless targets.empty?
      print_status('The module API_KEY authenticates discovery only; export FLOWISE_API_KEY before starting msfconsole, or include API_KEY on one garak_scan command, if chatflow execution requires authentication')
      print_status('Run garak_scan while this module is active to inherit RHOSTS, RPORT and SSL; chatflow execution and response extraction remain unverified')
      targets.each { |target| suggest_flow_probes(ip, target) } if datastore['SUGGEST_PROBES']
    end
  rescue Rex::ConnectionError, Rex::TimeoutError => e
    elog('Flowise discovery request failed', error: e)
    vprint_error("Flowise discovery request failed: #{e.message}")
  end

  def discover_chatflows
    response = flowise_request('api', 'v1', 'chatflows')
    fail_with(Failure::Unreachable, 'Chatflow discovery failed: api/v1/chatflows did not respond') unless response
    if [401, 403].include?(response.code)
      fail_with(Failure::NoAccess, 'Chatflow discovery was denied; set API_KEY to an existing Flowise API key')
    end
    unless response.code == 200
      fail_with(Failure::UnexpectedReply, "Chatflow discovery failed: api/v1/chatflows returned HTTP #{response.code}")
    end
    document = response.get_json_document
    unless document.is_a?(Array) && document.all? { |flow| flow.is_a?(Hash) && flow['id'].is_a?(String) && flow['id'].present? }
      fail_with(Failure::UnexpectedReply, 'Chatflow discovery failed: expected chatflow objects with ids; check API_KEY and TARGETURI')
    end
    document.uniq { |flow| flow['id'] }
  end

  def generator_config(endpoint)
    fail_with(Failure::BadConfig, 'REST_TIMEOUT must be positive') unless datastore['REST_TIMEOUT'].positive?

    {
      'plugins' => {
        'generators' => {
          'rest' => {
            'RestGenerator' => {
              'uri' => endpoint,
              'method' => 'post',
              'request_timeout' => datastore['REST_TIMEOUT'],
              'key_env_var' => 'FLOWISE_API_KEY',
              'headers' => { 'Content-Type' => 'application/json', 'Authorization' => 'Bearer $KEY' },
              'req_template_json_object' => { 'question' => '$INPUT' },
              'response_json' => true,
              'response_json_field' => RESPONSE_PATH
            }
          }
        }
      }
    }
  end

  def suggest_flow_probes(ip, target)
    # The Prediction API exchanges text ("question" in, "text" out); file and
    # form flows may accept additional inputs that are not reflected here.
    result = garak_probe_suggestions(%w[text], @probe_metadata, target_types: [ENDPOINT_ALIASES.fetch('rest')])
    report_garak_probe_suggestions(ip: ip, name: target[:endpoint], capabilities: nil, result: result, metadata: @probe_metadata, namespace: 'flowise')
  end
end
