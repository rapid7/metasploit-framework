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
          Queries a vLLM OpenAI-compatible server for its served models and
          reports candidate garak TARGET_TYPE and TARGET_NAME values for use
          with the garak integration plugin. The server is identified by the
          owner recorded in each model entry of its model list. No prompts
          are submitted and generation support is not verified. vLLM does not
          report model input types, so this scanner does not suggest probes.
        },
        'Author' => ['Vyankatesh Rohokale'], # Metasploit module
        'License' => MSF_LICENSE,
        'References' => [
          ['URL', 'https://docs.vllm.ai/en/latest/serving/openai_compatible_server/'],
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
      OptString.new('PYTHON', [false, 'Python executable with garak installed, used only in the scan commands this module prints', 'python3'])
    ])
    register_garak_yaml_option
  end

  def vllm_request(*path)
    headers = {}
    headers['Authorization'] = "Bearer #{datastore['API_KEY']}" if datastore['API_KEY'].present?
    send_request_cgi('method' => 'GET', 'uri' => normalize_uri(target_uri.path, *path), 'headers' => headers)
  end

  # vLLM serves /version without authentication, even when --api-key is set.
  # The value is only used for display, so ignore anything that is not a plain version string.
  def vllm_version
    response = send_request_cgi('method' => 'GET', 'uri' => normalize_uri(target_uri.path, 'version'))
    return nil unless response && response.code == 200

    document = response.get_json_document
    version = document['version'] if document.is_a?(Hash)
    version if version.is_a?(String) && version.match?(/\A[0-9A-Za-z.+-]{1,64}\z/)
  rescue Rex::ConnectionError, Rex::TimeoutError => e
    elog('vLLM version request failed', error: e)
    nil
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
    # vLLM records owned_by=vllm on every model card, including LoRA adapters,
    # and the Rust frontend in current development builds uses vllm-frontend-rs.
    # Do not fingerprint unrelated OpenAI-compatible services from the generic
    # model-list schema.
    models = document['data'].select { |entry| entry['owned_by'].to_s.match?(/\Avllm(?:-|\z)/) }
    if models.empty?
      vprint_status('No vLLM models were identified; no garak targets reported')
      return
    end

    # Model ids come from the server. Do not print or save ids that contain
    # control characters, such as terminal escape sequences or newlines.
    names, rejected = models.map { |entry| entry['id'] }.uniq.sort.partition { |name| name.match?(/\A[[:print:]]{1,256}\z/) }
    print_warning("Skipped #{rejected.length} model id(s) containing control characters or longer than 256 characters") unless rejected.empty?
    if names.empty?
      vprint_status('No usable vLLM model names were found; no garak targets reported')
      return
    end

    version = vllm_version
    print_good(version ? "vLLM #{version} models detected" : 'vLLM models detected')
    if datastore['VHOST'].present? && datastore['VHOST'] != ip
      print_warning("VHOST #{datastore['VHOST']} is not carried into the garak configuration or scan command, which contact #{ip} directly and may reach a different service")
    end
    service_name = ssl ? 'https' : 'http'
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
        # not authenticate. Keep that value in the child environment so
        # generated loot never contains a secret-shaped placeholder.
        options = {
          'uri' => full_uri(normalize_uri(target_uri.path, 'v1', '/')),
          'key_env_var' => 'OPENAICOMPATIBLE_API_KEY'
        }
        config = { 'plugins' => { 'generators' => { 'openai' => { 'OpenAICompatible' => options } } } }
        store_garak_yaml(ip: ip, namespace: 'vllm', config: config, target_type: OPENAI_COMPATIBLE_TARGET_TYPE, target_name: name, key_env_var: 'OPENAICOMPATIBLE_API_KEY')
      end
      print_status('Export OPENAICOMPATIBLE_API_KEY before starting msfconsole; use the actual key or unused for an unauthenticated server. The module API_KEY authenticates discovery only and is not written to YAML')
    end
    print_status("Run garak_scan while this module is active to inherit RHOSTS and RPORT; without CONFIG_FILE set SSL=#{ssl} TARGETURI=#{normalize_uri(target_uri.path, 'v1', '/')}")
    print_status('garak_scan requires an API key value; export OPENAICOMPATIBLE_API_KEY before starting msfconsole, or include API_KEY with the actual key or an unused placeholder on one garak_scan command')
  rescue Rex::ConnectionError, Rex::TimeoutError => e
    elog('vLLM discovery request failed', error: e)
    vprint_error("vLLM discovery request failed: #{e.message}")
  end
end
