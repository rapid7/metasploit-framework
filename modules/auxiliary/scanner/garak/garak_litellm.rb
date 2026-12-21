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

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'Garak LiteLLM Target Discovery',
        'Description' => %q{
          Identifies a LiteLLM proxy through its unauthenticated liveliness
          endpoint and lists configured model deployments from its
          OpenAI-compatible model endpoint. Reports candidate garak TARGET_TYPE
          adapters and model IDs for use with the garak integration module.
          LiteLLM model records do not declare input modalities, so probe
          compatibility stays unknown rather than assuming text support. No
          prompts are submitted and generation support is not verified. Set
          SUGGEST_PROBES false to discover targets without a local garak
          installation.
        },
        'Author' => ['Christiaan Beek'], # Metasploit module
        'License' => MSF_LICENSE,
        'References' => [
          ['URL', 'https://docs.litellm.ai/docs/proxy/server'],
          ['URL', 'https://github.com/NVIDIA/garak/blob/main/garak/generators/openai.py']
        ],
        'DefaultOptions' => { 'RPORT' => 4000 },
        'Notes' => {
          'Stability' => [CRASH_SAFE],
          'SideEffects' => [IOC_IN_LOGS],
          'Reliability' => []
        }
      )
    )
    register_options([
      OptString.new('TARGETURI', [true, 'Base path to the LiteLLM proxy (without /v1)', '/']),
      OptString.new('API_KEY', [false, "Bearer API key for this module's discovery requests only; not inherited by garak_scan"]),
      OptBool.new('SUGGEST_PROBES', [true, 'Compare model capabilities with local garak metadata', true]),
      OptString.new('PROBE_FILTER', [false, 'Case-insensitive substring to narrow probe suggestions'])
    ])
    register_garak_yaml_option
    register_garak_runtime_options
  end

  def run
    @probe_metadata = nil
    @probe_metadata = garak_probe_metadata(target_types: [OPENAI_COMPATIBLE_TARGET_TYPE]) if datastore['SUGGEST_PROBES']
    super
  rescue SystemCallError, IOError => e
    elog('Garak metadata query failed', error: e)
    fail_with(Failure::BadConfig, "Could not read garak metadata: #{e.message}; check PYTHON and the installed package, or disable SUGGEST_PROBES")
  end

  def litellm_request(*path, headers: {})
    send_request_cgi('method' => 'GET', 'uri' => normalize_uri(target_uri.path, *path), 'headers' => headers)
  end

  def run_host(ip)
    # The liveliness endpoint needs no credential; keep the discovery key off
    # the public route and attach it only to the model-list request.
    response = litellm_request('health', 'liveliness')
    fail_with(Failure::Unreachable, 'LiteLLM discovery failed: health/liveliness did not respond') unless response
    fail_with(Failure::NoAccess, 'Liveliness discovery was denied; check API_KEY') if [401, 403].include?(response.code)
    unless response.code == 200 && response.get_json_document == "I'm alive!"
      vprint_status("LiteLLM liveliness probe returned HTTP #{response.code}; no garak targets reported")
      return
    end
    version = litellm_version(response)

    headers = {}
    headers['Authorization'] = "Bearer #{datastore['API_KEY']}" if datastore['API_KEY'].present?
    models_response = litellm_request('v1', 'models', headers: headers)
    fail_with(Failure::Unreachable, 'Model discovery failed: v1/models did not respond') unless models_response
    if [401, 403].include?(models_response.code)
      fail_with(Failure::NoAccess, 'Model discovery was denied; check API_KEY')
    end
    unless models_response.code == 200
      vprint_status("Model discovery returned HTTP #{models_response.code}; check TARGETURI")
      return
    end
    document = models_response.get_json_document
    unless document.is_a?(Hash) && document['data'].is_a?(Array) && document['data'].all? { |entry| entry.is_a?(Hash) && entry['id'].is_a?(String) && entry['id'].present? }
      fail_with(Failure::UnexpectedReply, 'Model discovery returned an invalid v1/models list')
    end
    # The liveliness endpoint already identifies the proxy, so accept any
    # OpenAI-compatible model list; LiteLLM entries do not carry a fixed owner.
    names = document['data'].map { |entry| entry['id'] }.uniq.sort
    if names.empty?
      print_warning('No LiteLLM model deployments were identified; no garak targets reported')
      return
    end

    print_good('LiteLLM models detected')
    service_name = ssl ? 'https' : 'http'
    report_service(host: ip, port: rport, proto: 'tcp', name: service_name, info: version ? "LiteLLM #{version}" : 'LiteLLM')
    table = Rex::Text::Table.new('Header' => 'Candidate target types (generation support has not been tested)', 'Indent' => 2, 'Columns' => ['TARGET_TYPE'])
    table << [OPENAI_COMPATIBLE_TARGET_TYPE]
    print_status(table.to_s)
    table = Rex::Text::Table.new('Header' => 'Available target names', 'Indent' => 2, 'Columns' => ['TARGET_NAME'])
    names.each { |name| table << [name] }
    print_status(table.to_s)
    report_note(
      host: ip, port: rport, proto: 'tcp', sname: service_name,
      type: 'litellm.garak.targets', update: :unique_data,
      data: { base_path: target_uri.path, target_types: [OPENAI_COMPATIBLE_TARGET_TYPE], target_names: names }
    )
    if datastore['OUTPUT_YAML']
      names.each do |name|
        # The OpenAI client requires a nonempty credential even when the proxy
        # does not authenticate. Keep that value in the child environment so
        # generated loot never contains a secret-shaped placeholder.
        options = {
          'uri' => full_uri(normalize_uri(target_uri.path, 'v1', '/'), vhost_uri: true),
          'key_env_var' => 'LITELLM_API_KEY'
        }
        config = { 'plugins' => { 'generators' => { 'openai' => { 'OpenAICompatible' => options } } } }
        store_garak_yaml(ip: ip, namespace: 'litellm', config: config, target_type: OPENAI_COMPATIBLE_TARGET_TYPE, target_name: name, key_env_var: 'LITELLM_API_KEY')
      end
      print_status('Export LITELLM_API_KEY before starting msfconsole; use the actual key or unused for an unauthenticated proxy. The module API_KEY authenticates discovery only and is not written to YAML')
    end
    if datastore['SUGGEST_PROBES']
      names.each do |name|
        # LiteLLM model records carry no input modalities, so compatibility stays
        # unknown instead of assuming text support.
        result = garak_probe_suggestions(nil, @probe_metadata, target_types: [OPENAI_COMPATIBLE_TARGET_TYPE])
        report_garak_probe_suggestions(ip: ip, name: name, capabilities: nil, result: result, metadata: @probe_metadata, namespace: 'litellm')
      end
    end
    print_status("Run garak_scan while this module is active to inherit RHOSTS, RPORT and SSL; without CONFIG_FILE set TARGETURI=#{normalize_uri(target_uri.path, 'v1', '/')}")
    print_status('garak_scan requires an API key value; export LITELLM_API_KEY and include API_KEY_ENV=LITELLM_API_KEY, or include API_KEY with the actual key or an unused placeholder, on one garak_scan command')
  rescue Rex::ConnectionError, Rex::TimeoutError => e
    elog('LiteLLM discovery request failed', error: e)
    vprint_error("LiteLLM discovery request failed: #{e.message}")
  end

  def litellm_version(response)
    key = response.headers.keys.find { |header| header.casecmp?('x-litellm-version') }
    version = key && response.headers[key]
    version.is_a?(String) && version.present? ? version : nil
  rescue Rex::ConnectionError, Rex::TimeoutError
    nil
  end
end
