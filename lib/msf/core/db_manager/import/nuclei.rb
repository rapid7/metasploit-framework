require 'ipaddr'
require 'json'
require 'uri'

# Imports Nuclei JSON and JSONL scan results into the Metasploit database.
module Msf::DBManager::Import::Nuclei
  # Imports Nuclei scan results in JSON format.
  #
  # @param args [Hash] Import options including :data, :workspace, :blacklist, and :task.
  # @yieldparam type [Symbol] Event type (for example :address).
  # @yieldparam data [Object] Event payload.
  # @raise [Msf::DBImportError] When the input is not valid Nuclei JSON.
  # @return [void]
  def import_nuclei_json(args = {}, &block)
    wspace = Msf::Util::DBManager.process_opts_workspace(args, framework).name
    bl = validate_ips(args[:blacklist]) ? args[:blacklist].split : []

    begin
      entries = JSON.parse(args[:data].to_s)
    rescue JSON::ParserError => e
      raise Msf::DBImportError, "Invalid Nuclei JSON: #{e.message}"
    end

    unless entries.is_a?(Array)
      raise Msf::DBImportError, 'Invalid Nuclei JSON: expected a JSON array'
    end

    entries.each do |data|
      import_nuclei_entry(data, wspace, bl, args, &block)
    end
  end

  # Imports Nuclei scan results in JSON Lines (JSONL) format.
  #
  # @param args [Hash] Import options including :data, :workspace, :blacklist, and :task.
  # @yieldparam type [Symbol] Event type (for example :address).
  # @yieldparam data [Object] Event payload.
  # @raise [Msf::DBImportError] When a line is not valid JSON.
  # @return [void]
  def import_nuclei_jsonl(args = {}, &block)
    wspace = Msf::Util::DBManager.process_opts_workspace(args, framework).name
    bl = validate_ips(args[:blacklist]) ? args[:blacklist].split : []

    entries = args[:data].to_s.each_line.filter_map do |line|
      next if line.strip.blank?

      begin
        JSON.parse(line)
      rescue JSON::ParserError => e
        raise Msf::DBImportError, "Invalid Nuclei JSONL: #{e.message}"
      end
    end

    entries.each do |data|
      import_nuclei_entry(data, wspace, bl, args, &block)
    end
  end

  private

  def import_nuclei_entry(data, wspace, blacklist, args, &block)
    return unless data.is_a?(Hash) && data.present?

    ip = data['ip']
    return if ip.blank? || blacklist.include?(ip)

    yield(:address, ip) if block

    vhost, port, service = parse_nuclei_target(data['matched-at'].presence || data['host'], entry_ip: ip)

    template_id = data['template-id']
    matcher_name = data['matcher-name']

    info = data['info'].is_a?(Hash) ? data['info'] : {}
    name = info['name']
    description = info['description'].to_s.strip
    severity = info['severity']

    desc_text = [template_id, name, matcher_name, description].join("\n").strip

    note = {
      workspace: wspace,
      host: ip,
      vhost: vhost,
      port: port,
      proto: 'tcp',
      sname: service,
      type: 'host.nuclei.scan',
      data: desc_text,
      update: :unique_data,
      task: args[:task]
    }

    msf_import_note(note)

    return unless %w[low medium high critical].include?(severity)

    references = Array(info['reference']).compact
    curl_command = data['curl-command']
    extracted_results = data['extracted-results']
    proof = [curl_command, extracted_results].join("\n\n")

    vuln = {
      workspace: wspace,
      host: ip,
      vhost: vhost,
      port: port,
      proto: 'tcp',
      sname: service,
      name: name,
      info: desc_text,
      proof: proof,
      refs: references,
      task: args[:task]
    }

    msf_import_vuln(vuln)
  end

  def parse_nuclei_target(target, entry_ip: nil)
    return [nil, 0, nil] if target.blank?

    raw = target.to_s.strip
    unless raw.include?('://')
      raw = bracket_ipv6_target(raw, entry_ip)
      raw = "tcp://#{raw}"
    end

    uri = URI.parse(raw)
    vhost = uri.host&.delete_prefix('[')&.delete_suffix(']')
    [vhost, uri.port.to_i, uri.scheme]
  rescue URI::InvalidURIError
    [nil, 0, nil]
  end

  def bracket_ipv6_target(raw, entry_ip = nil)
    return raw if raw.start_with?('[')

    if raw.count(':') > 1
      host_part, _sep, port_part = raw.rpartition(':')
      if port_part.match?(/\A\d+\z/) && valid_ip?(host_part) && (entry_ip == host_part || !valid_ip?(raw))
        return "[#{host_part}]:#{port_part}"
      end
    end

    valid_ip?(raw) && raw.include?(':') ? "[#{raw}]" : raw
  end

  def valid_ip?(value)
    IPAddr.new(value)
    true
  rescue IPAddr::InvalidAddressError
    false
  end
end
