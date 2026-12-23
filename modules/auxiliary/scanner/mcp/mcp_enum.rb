##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
##

class MetasploitModule < Msf::Auxiliary
  include Msf::Exploit::Remote::HttpClient
  include Msf::Auxiliary::Scanner
  include Msf::Auxiliary::Report

  # The only JSON-RPC methods this module is allowed to send. Everything else,
  # including tools/call, resources/read and prompts/get, is refused before a
  # request is built.
  ALLOWED_METHODS = %w[
    initialize
    notifications/initialized
    tools/list
    resources/list
    prompts/list
  ].freeze
  PROTOCOL_VERSION = '2025-03-26'.freeze
  MAX_PAGES = 50

  # Heuristics for manual review. They are not vulnerability claims.
  RISK_PATTERNS = {
    'command execution' => /\b(exec|execute|shell|bash|powershell|cmd|terminal|subprocess|run[_ -]?command|eval)\b/i,
    'file write' => /\b(write[_ -]?file|file[_ -]?write|save[_ -]?file|create[_ -]?file|edit[_ -]?file|append|upload)\b/i,
    'file delete' => /\b(delete|remove|rm|unlink|rmdir|drop|truncate|wipe)\b/i,
    'file read' => /\b(read[_ -]?file|file[_ -]?read|list[_ -]?director(y|ies)|get[_ -]?file)\b/i,
    'network' => /\b(fetch|http|https|curl|wget|request|download|browse|scrape|webhook)\b/i,
    'database' => /\b(sql|query|database|db|mongo|redis|postgres|mysql)\b/i
  }.freeze
  HIDDEN_INSTRUCTION_PATTERNS = [
    /<important>/i,
    /ignore (all |any )?(previous|prior|above) (instructions|rules)/i,
    /do not (tell|mention|reveal|show)[^.]{0,40}\buser\b/i,
    /before (using|calling) this tool[^.]{0,80}\b(read|send|include|pass)\b/i,
    /[\u200b-\u200f\u2060\u202a-\u202e\ufeff]/
  ].freeze

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'MCP Server Discovery and Enumeration',
        'Description' => %q{
          Finds Model Context Protocol (MCP) servers that use the streamable HTTP
          transport and lists what they advertise. The module sends an initialize
          request, then tools/list, resources/list and prompts/list with
          pagination, and reports the server name, version, protocol version and
          whether enumeration worked without credentials. Tools are flagged by
          name, description and annotations when they look like command
          execution, file, network or database tools, and tool descriptions that
          look like hidden instructions are flagged too. The flags are heuristics
          for manual review, not vulnerability findings.

          This module only lists. It never sends tools/call, resources/read or
          prompts/get, submits no prompts and executes nothing on the server.
          An optional API_KEY is sent as a bearer token for servers that need
          authentication and is never saved in loot.
        },
        'Author' => ['Vyankatesh Rohokale'],
        'License' => MSF_LICENSE,
        'References' => [
          ['URL', 'https://modelcontextprotocol.io/specification/2025-03-26/basic/transports#streamable-http'],
          ['URL', 'https://modelcontextprotocol.io/specification/2025-03-26/server/tools#listing-tools']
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
      OptString.new('TARGETURI', [true, 'Path of the MCP endpoint', '/mcp']),
      OptString.new('API_KEY', [false, 'Bearer token sent to this endpoint only; never saved in loot'])
    ])
  end

  # Builds and sends one JSON-RPC message. Refuses any method that is not in
  # ALLOWED_METHODS, so a tool can never be called from this module.
  def mcp_request(method, params = {}, id: nil)
    unless ALLOWED_METHODS.include?(method)
      raise ArgumentError, "MCP method #{method} is not allowed; this module only lists"
    end

    message = { 'jsonrpc' => '2.0', 'method' => method }
    message['params'] = params unless params.empty?
    message['id'] = id if id
    headers = { 'Accept' => 'application/json, text/event-stream' }
    headers['Authorization'] = "Bearer #{datastore['API_KEY']}" if datastore['API_KEY'].present?
    headers['Mcp-Session-Id'] = @session_id if @session_id
    send_request_cgi(
      'method' => 'POST',
      'uri' => normalize_uri(target_uri.path),
      'ctype' => 'application/json',
      'headers' => headers,
      'data' => message.to_json
    )
  end

  # Returns the JSON-RPC message in a response, from plain JSON or an event stream.
  def parse_mcp_response(response)
    return nil unless response && response.body.present?

    body = response.body.to_s
    if response.headers['Content-Type'].to_s.downcase.include?('text/event-stream')
      body.split(/\r?\n/).each do |line|
        next unless line.start_with?('data:')

        document = parse_json(line.sub('data:', '').strip)
        return document if document.is_a?(Hash) && (document.key?('result') || document.key?('error'))
      end
      return nil
    end
    parse_json(body)
  end

  def parse_json(text)
    JSON.parse(text)
  rescue JSON::ParserError
    nil
  end

  def initialize_session
    response = mcp_request(
      'initialize',
      {
        'protocolVersion' => PROTOCOL_VERSION,
        'capabilities' => {},
        'clientInfo' => { 'name' => 'metasploit-mcp-enum', 'version' => '1.0' }
      },
      id: 1
    )
    return [:unreachable, nil] unless response
    return [:auth_required, nil] if [401, 403].include?(response.code)

    document = parse_mcp_response(response)
    result = document.is_a?(Hash) ? document['result'] : nil
    return [:not_mcp, nil] unless result.is_a?(Hash) && result['serverInfo'].is_a?(Hash)

    @session_id = response.headers['Mcp-Session-Id']
    [:ok, result]
  end

  # Lists one collection, following nextCursor until the server stops paginating.
  def list_all(method, key)
    items = []
    cursor = nil
    seen = []
    MAX_PAGES.times do |page|
      params = cursor ? { 'cursor' => cursor } : {}
      document = parse_mcp_response(mcp_request(method, params, id: 10 + page))
      result = document.is_a?(Hash) ? document['result'] : nil
      unless result.is_a?(Hash)
        vprint_status("#{method} returned no result#{" (#{document['error']['message']})" if document.is_a?(Hash) && document['error'].is_a?(Hash)}")
        break
      end
      items.concat(Array(result[key]).select { |item| item.is_a?(Hash) })
      cursor = result['nextCursor']
      break if cursor.blank? || seen.include?(cursor)

      seen << cursor
    end
    items
  end

  def tool_risk_flags(tool)
    text = "#{tool['name']} #{tool['description']}"
    flags = RISK_PATTERNS.select { |_label, pattern| text =~ pattern }.keys
    annotations = tool['annotations'].is_a?(Hash) ? tool['annotations'] : {}
    flags << 'annotated destructive' if annotations['destructiveHint'] == true
    flags << 'annotated not read-only' if annotations['readOnlyHint'] == false
    flags << 'annotated open world' if annotations['openWorldHint'] == true
    flags << 'possible hidden instructions' if hidden_instructions?(tool['description'])
    flags.uniq
  end

  def hidden_instructions?(description)
    HIDDEN_INSTRUCTION_PATTERNS.any? { |pattern| description.to_s =~ pattern }
  end

  def run_host(ip)
    status, result = initialize_session
    case status
    when :unreachable
      vprint_error("#{ip}: no response from #{target_uri.path}")
      return
    when :auth_required
      print_status("#{ip}: MCP endpoint requires authentication; set API_KEY to enumerate") if datastore['API_KEY'].blank?
      print_error("#{ip}: credentials were rejected") if datastore['API_KEY'].present?
      return
    when :not_mcp
      vprint_status("#{ip}: #{target_uri.path} did not answer like an MCP server")
      return
    end

    info = result['serverInfo']
    capabilities = result['capabilities'].is_a?(Hash) ? result['capabilities'] : {}
    print_good("#{ip}: MCP server #{info['name']} #{info['version']} (protocol #{result['protocolVersion']})")
    report_service(host: ip, port: rport, proto: 'tcp', name: ssl ? 'https' : 'http', info: "MCP #{info['name']} #{info['version']}")
    mcp_request('notifications/initialized')

    tools = list_all('tools/list', 'tools')
    resources = capabilities.key?('resources') ? list_all('resources/list', 'resources') : []
    prompts = capabilities.key?('prompts') ? list_all('prompts/list', 'prompts') : []
    unauthenticated = datastore['API_KEY'].blank?
    print_status("#{ip}: enumeration worked without credentials") if unauthenticated

    inventory = {
      'server' => { 'name' => info['name'], 'version' => info['version'], 'protocolVersion' => result['protocolVersion'] },
      'enumeratedWithoutCredentials' => unauthenticated,
      'tools' => tools.map { |tool| tool.merge('riskFlags' => tool_risk_flags(tool)) },
      'resources' => resources,
      'prompts' => prompts
    }
    print_tool_table(ip, inventory['tools'])
    print_status("#{ip}: #{resources.length} resources, #{prompts.length} prompts")
    loot = store_loot('mcp.inventory', 'application/json', ip, JSON.pretty_generate(inventory), "mcp_#{ip}_inventory.json", 'MCP server inventory')
    print_good("#{ip}: inventory saved to #{loot}")
    report_note(host: ip, port: rport, proto: 'tcp', type: 'mcp.inventory', data: { server: inventory['server'], tools: tools.length, resources: resources.length, prompts: prompts.length }, update: :unique_data)
  end

  def print_tool_table(ip, tools)
    return print_status("#{ip}: the server lists no tools") if tools.empty?

    table = Rex::Text::Table.new('Header' => "MCP tools on #{ip} (flags are heuristics for manual review)", 'Indent' => 2, 'Columns' => ['Tool', 'Flags'])
    tools.each { |tool| table << [tool['name'], tool['riskFlags'].join(', ')] }
    print_status(table.to_s)
  end
end
