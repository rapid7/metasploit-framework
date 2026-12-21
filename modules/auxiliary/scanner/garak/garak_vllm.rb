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
        'Name' => 'Garak vLLM Target Discovery',
        'Description' => %q{
          Identifies vLLM using its OpenAI-compatible model list and reports
          candidate garak TARGET_TYPE adapters and served model IDs for use with
          the garak integration module. vLLM model records do not declare input
          modalities, so probe compatibility stays unknown rather than assuming
          text support. No prompts are submitted and generation support is not
          verified. Set SUGGEST_PROBES false to discover targets without a local
          garak installation.
        },
        'Author' => ['Christiaan Beek'], # Metasploit module
        'License' => MSF_LICENSE,
        'References' => [
          ['URL', 'https://docs.vllm.ai/en/latest/serving/openai_compatible_server.html'],
          ['URL', 'https://github.com/NVIDIA/garak/blob/main/garak/generators/openai.py']
        ],
        'DefaultOptions' => { 'RPORT' => 8000 },
        'Notes' => {
          'Stability' => [CRASH_SAFE],
          'SideEffects' => [IOC_IN_LOGS],
          'Reliability' => []
        }
      )
    )
    register_options([
      OptString.new('TARGETURI', [true, 'Base path to the vLLM service (without /v1)', '/']),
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

  def vllm_request(*path)
    headers = {}
    headers['Authorization'] = "Bearer #{datastore['API_KEY']}" if datastore['API_KEY'].present?
    send_request_cgi('method' => 'GET', 'uri' => normalize_uri(target_uri.path, *path), 'headers' => headers)
  end

  def run_host(ip)
    response = vllm_request('v1', 'models')
    fail_with(Failure::Unreachable, 'Model discovery failed: v1/models did not respond') unless response
    if [401, 403].include?(response.code)
      fail_with(Failure::NoAccess, 'Model discovery was denied; check API_KEY')
    end
    unless response.code == 200
      vprint_status("Model discovery returned HTTP #{response.code}; check TARGETURI")
      return
    end
    document = response.get_json_document
    unless document.is_a?(Hash) && document['data'].is_a?(Array) && document['data'].all? { |entry| entry.is_a?(Hash) && entry['id'].is_a?(String) && entry['id'].present? }
      fail_with(Failure::UnexpectedReply, 'Model discovery returned an invalid v1/models list')
    end
    # vLLM identifies served models with owned_by=vllm, the ModelCard default in
    # vllm/entrypoints/serve/engine/protocol.py. Do not fingerprint unrelated
    # OpenAI-compatible services from the generic model-list schema.
    models = document['data'].select { |entry| entry['owned_by'] == 'vllm' }
    if models.empty?
      vprint_status('No vLLM models were identified; no garak targets reported')
      return
    end

    names = models.map { |entry| entry['id'] }.uniq.sort
    print_good('vLLM models detected')
    service_name = ssl ? 'https' : 'http'
    version = vllm_version
    report_service(host: ip, port: rport, proto: 'tcp', name: service_name, info: version ? "vLLM #{version}" : 'vLLM')
    table = Rex::Text::Table.new('Header' => 'Candidate target types (generation support has not been tested)', 'Indent' => 2, 'Columns' => ['TARGET_TYPE'])
    table << [OPENAI_COMPATIBLE_TARGET_TYPE]
    print_status(table.to_s)
    table = Rex::Text::Table.new('Header' => 'Available target names', 'Indent' => 2, 'Columns' => ['TARGET_NAME'])
    names.each { |name| table << [name] }
    print_status(table.to_s)
    report_note(
      host: ip, port: rport, proto: 'tcp', sname: service_name,
      type: 'vllm.garak.targets', update: :unique_data,
      data: { base_path: target_uri.path, target_types: [OPENAI_COMPATIBLE_TARGET_TYPE], target_names: names }
    )
    if datastore['OUTPUT_YAML']
      names.each do |name|
        # The OpenAI client requires a nonempty credential even when vLLM does
        # not authenticate. Keep that value in the child environment so generated
        # loot never contains a secret-shaped placeholder.
        options = {
          'uri' => full_uri(normalize_uri(target_uri.path, 'v1', '/'), vhost_uri: true),
          'key_env_var' => 'VLLM_API_KEY'
        }
        config = { 'plugins' => { 'generators' => { 'openai' => { 'OpenAICompatible' => options } } } }
        store_garak_yaml(ip: ip, namespace: 'vllm', config: config, target_type: OPENAI_COMPATIBLE_TARGET_TYPE, target_name: name, key_env_var: 'VLLM_API_KEY')
      end
      print_status('Export VLLM_API_KEY before starting msfconsole; use the actual key or unused for an unauthenticated server. The module API_KEY authenticates discovery only and is not written to YAML')
    end
    if datastore['SUGGEST_PROBES']
      names.each do |name|
        # vLLM model records carry no input modalities, so compatibility stays
        # unknown instead of assuming text support.
        result = garak_probe_suggestions(nil, @probe_metadata, target_types: [OPENAI_COMPATIBLE_TARGET_TYPE])
        report_garak_probe_suggestions(ip: ip, name: name, capabilities: nil, result: result, metadata: @probe_metadata, namespace: 'vllm')
      end
    end
    print_status("Run garak_scan while this module is active to inherit RHOSTS, RPORT and SSL; without CONFIG_FILE set TARGETURI=#{normalize_uri(target_uri.path, 'v1', '/')}")
    print_status('garak_scan requires an API key value; export VLLM_API_KEY and include API_KEY_ENV=VLLM_API_KEY, or include API_KEY with the actual key or an unused placeholder, on one garak_scan command')
  rescue Rex::ConnectionError, Rex::TimeoutError => e
    elog('vLLM discovery request failed', error: e)
    vprint_error("vLLM discovery request failed: #{e.message}")
  end

  def vllm_version
    response = vllm_request('version')
    return nil unless response && response.code == 200

    document = response.get_json_document
    version = document['version'] if document.is_a?(Hash)
    version.is_a?(String) && version.present? ? version : nil
  rescue Rex::ConnectionError, Rex::TimeoutError => e
    elog('vLLM version request failed', error: e)
    nil
  end
end
