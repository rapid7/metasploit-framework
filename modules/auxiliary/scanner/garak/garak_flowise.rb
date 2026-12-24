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

  # Flow types that can be run through the prediction API.
  # https://docs.flowiseai.com/api-reference/prediction
  SUPPORTED_FLOW_TYPES = %w[CHATFLOW AGENTFLOW MULTIAGENT].freeze
  # Largest flow list that is read, compressed or not. A real list is far smaller.
  MAX_FLOW_LIST_BYTES = 10 * 1024 * 1024
  FLOW_ID_PATTERN = /\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z/i
  VERSION_PATTERN = /\A[0-9A-Za-z.+-]{1,64}\z/

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'Garak Flowise Target Discovery',
        'Description' => %q{
          Identifies Flowise using its unauthenticated ping and version
          endpoints, then lists the saved flows through its API. Reports flow
          IDs, names, types and prediction endpoints for use with the garak
          integration module, and saves credential-free garak REST generator
          configurations. Listing flows requires an API key with permission to
          view flows; a flow that is protected by its own API key also needs
          that key when garak runs it. This scanner does not run flows, submit
          prompts, or verify generation behavior or vulnerabilities.
        },
        'Author' => ['Vyankatesh Rohokale'], # Metasploit module
        'License' => MSF_LICENSE,
        'References' => [
          ['URL', 'https://docs.flowiseai.com/api-reference/chatflows'],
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
      OptString.new('API_KEY', [false, "Flowise API key for this module's flow listing only; not inherited by garak_scan or saved in loot"]),
      OptString.new('PYTHON', [false, 'Python executable with garak installed, used only in the scan commands this module prints', 'python3'])
    ])
    register_garak_yaml_option
    register_advanced_options([
      OptInt.new('REST_TIMEOUT', [true, 'Garak REST request timeout in seconds, saved in generated configurations', 300])
    ])
  end

  # Returns the response of an unauthenticated GET, or nil unless the server answers HTTP 200.
  def read_public(*path)
    response = send_request_cgi('method' => 'GET', 'uri' => normalize_uri(target_uri.path, *path))
    return nil unless response && response.code == 200

    response
  end

  def flowise_version
    response = read_public('api', 'v1', 'version')
    document = response.get_json_document if response
    version = document['version'] if document.is_a?(Hash)
    version if version.is_a?(String) && version.match?(VERSION_PATTERN)
  end

  def flowise_ping?
    response = read_public('api', 'v1', 'ping')
    !response.nil? && response.body.to_s.strip == 'pong'
  end

  def run_host(ip)
    # Both endpoints are served without authentication. Require the version as well as
    # the generic "pong" reply so other services are not identified as Flowise.
    version = flowise_version if flowise_ping?
    unless version
      vprint_status('Flowise was not detected; no garak targets reported')
      return
    end

    print_good("Flowise #{version} detected")
    if datastore['VHOST'].present? && datastore['VHOST'] != ip
      print_warning("VHOST #{datastore['VHOST']} is sent as a Host header in saved garak configurations (OUTPUT_YAML) and used with CONFIG_FILE. A garak_scan run without CONFIG_FILE contacts #{ip} directly, does not send it, and may reach a different service")
    end
    service_name = ssl ? 'https' : 'http'
    report_service(host: ip, port: rport, proto: 'tcp', name: service_name, info: "Flowise #{version}")
    types_table = Rex::Text::Table.new('Header' => 'Candidate target types (generation support has not been tested)', 'Indent' => 2, 'Columns' => ['TARGET_TYPE'])
    types_table << [ENDPOINT_ALIASES.fetch('rest')]
    print_status(types_table.to_s)

    targets = flow_targets
    if targets.empty?
      print_warning('No flows with a supported type were returned')
    else
      table = Rex::Text::Table.new('Header' => 'Flowise candidate targets (generation has not been tested)', 'Indent' => 2, 'Columns' => ['TARGET_NAME', 'Name', 'Type', 'Flow API key required'])
      targets.each { |target| table << [target[:endpoint], target[:name], target[:type], target[:key_required] ? 'yes' : 'no'] }
      print_status(table.to_s)
    end
    report_note(
      host: ip, port: rport, proto: 'tcp', sname: service_name,
      type: 'flowise.garak.targets', update: :unique_data,
      data: { version: version, base_path: target_uri.path, target_types: [ENDPOINT_ALIASES.fetch('rest')], targets: targets }
    )
    return if targets.empty?

    if datastore['OUTPUT_YAML']
      targets.each do |target|
        key_env_var = target[:key_required] ? 'FLOWISE_API_KEY' : nil
        store_garak_yaml(ip: ip, namespace: 'flowise', config: generator_config(target, ip), target_type: ENDPOINT_ALIASES.fetch('rest'), target_name: target[:endpoint], key_env_var: key_env_var)
      end
    end
    print_status('The module API_KEY only lists flows. A flow marked as requiring a flow API key needs that key in FLOWISE_API_KEY (exported before starting msfconsole) or on one garak_scan command; the key that lists flows may not be accepted by that flow')
    print_status("Run garak_scan while this module is active to inherit RHOSTS and RPORT. Prefer CONFIG_FILE, which carries the request template and response field; without it set SSL=#{ssl} and TARGETURI to a flow path such as #{normalize_uri(target_uri.path, 'api', 'v1', 'prediction', '<flow id>')}")
    print_status('Flow execution and response extraction have not been verified')
  rescue Rex::ConnectionError, Rex::TimeoutError => e
    elog('Flowise discovery request failed', error: e)
    vprint_error("Flowise discovery request failed: #{e.message}")
  end

  # Reads the flow list with a size limit before and after gzip decompression, because the server is not trusted.
  def parse_flow_list(response)
    body = response.body.to_s
    too_large = 'Flow discovery failed: api/v1/chatflows returned a flow list larger than the limit'
    fail_with(Failure::UnexpectedReply, too_large) if body.bytesize > MAX_FLOW_LIST_BYTES
    if response.headers['Content-Encoding'].to_s.downcase == 'gzip'
      body = Zlib::GzipReader.wrap(StringIO.new(body)) { |gzip| gzip.read(MAX_FLOW_LIST_BYTES + 1).to_s }
      fail_with(Failure::UnexpectedReply, too_large) if body.bytesize > MAX_FLOW_LIST_BYTES
    end
    JSON.parse(body)
  rescue JSON::ParserError
    nil
  end

  def flow_targets
    headers = {}
    headers['Authorization'] = "Bearer #{datastore['API_KEY']}" if datastore['API_KEY'].present?
    response = send_request_cgi('method' => 'GET', 'uri' => normalize_uri(target_uri.path, 'api', 'v1', 'chatflows'), 'headers' => headers)
    fail_with(Failure::Unreachable, 'Flow discovery failed: api/v1/chatflows did not respond') unless response
    if [401, 403].include?(response.code)
      fail_with(Failure::NoAccess, 'Flow discovery was denied; set API_KEY to a Flowise API key that can view flows')
    end
    fail_with(Failure::UnexpectedReply, "Flow discovery failed: api/v1/chatflows returned HTTP #{response.code}") unless response.code == 200

    flows = parse_flow_list(response)
    unless flows.is_a?(Array) && flows.all? { |flow| flow.is_a?(Hash) && flow['id'].is_a?(String) && FLOW_ID_PATTERN.match?(flow['id']) && flow['name'].is_a?(String) }
      fail_with(Failure::UnexpectedReply, 'Flow discovery returned an invalid flow list')
    end

    supported = flows.uniq { |flow| flow['id'] }.select { |flow| SUPPORTED_FLOW_TYPES.include?(flow['type']) }
    targets = supported.map do |flow|
      path = normalize_uri(target_uri.path, 'api', 'v1', 'prediction', flow['id'])
      # Names come from the server and are printed, so replace control and invisible formatting characters.
      { id: flow['id'], name: flow['name'].gsub(/[^[:print:]]|[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/, '?')[0, 100], type: flow['type'], endpoint: full_uri(path), key_required: flow['apikeyid'].present? }
    end
    targets.sort_by { |target| target[:id] }
  rescue Zlib::Error => e
    elog('Flowise flow list decompression failed', error: e)
    fail_with(Failure::UnexpectedReply, 'Flow discovery failed: api/v1/chatflows returned invalid gzip data')
  end

  # Host header value that makes the saved request match what discovery sent, or nil when an HTTP client already
  # derives that value from the saved URL. This follows Rex::Proto::Http::ClientRequest#set_host_header: IPv6
  # literals are bracketed and the port is added unless it is 80 or 443. The saved URL keeps the port unless it is
  # the default for the scheme, so the two differ for port 80 with SSL and for port 443 without SSL.
  def vhost_header(ip)
    vhost = datastore['VHOST'].to_s
    own_address = vhost.empty? || vhost == ip
    host = own_address ? ip : vhost
    host = "[#{host}]" if Rex::Socket.is_ipv6?(host)
    sent = [80, 443].include?(rport.to_i) ? host : "#{host}:#{rport}"
    scheme_default = ssl ? 443 : 80
    derived = rport.to_i == scheme_default ? host : "#{host}:#{rport}"
    return nil if own_address && sent == derived

    sent
  end

  def generator_config(target, ip)
    fail_with(Failure::BadConfig, 'REST_TIMEOUT must be positive') unless datastore['REST_TIMEOUT'].positive?

    headers = { 'Content-Type' => 'application/json' }
    headers['Authorization'] = 'Bearer $KEY' if target[:key_required]
    vhost = vhost_header(ip)
    headers['Host'] = vhost if vhost
    options = {
      'uri' => target[:endpoint], 'method' => 'post', 'request_timeout' => datastore['REST_TIMEOUT'],
      'headers' => headers, 'req_template_json_object' => { 'question' => '$INPUT' },
      'response_json' => true, 'response_json_field' => 'text'
    }
    options['key_env_var'] = 'FLOWISE_API_KEY' if target[:key_required]
    { 'plugins' => { 'generators' => { 'rest' => { 'RestGenerator' => options } } } }
  end
end
