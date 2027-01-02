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
  # @raise [Msf::DBImportError] When the input is not valid Nuclei JSON or contains invalid entries.
  # @return [void]
  def import_nuclei_json(args = {}, &)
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

    persist_nuclei_entries(entries, wspace, bl, args, &)
  end

  # Imports Nuclei scan results in JSON Lines (JSONL) format.
  #
  # @param args [Hash] Import options including :data, :workspace, :blacklist, and :task.
  # @yieldparam type [Symbol] Event type (for example :address).
  # @yieldparam data [Object] Event payload.
  # @raise [Msf::DBImportError] When a line is not valid JSON or contains invalid entries.
  # @return [void]
  def import_nuclei_jsonl(args = {}, &)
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

    persist_nuclei_entries(entries, wspace, bl, args, &)
  end

  private

  def persist_nuclei_entries(entries, wspace, blacklist, args, &block)
    records = entries.filter_map { |data| build_nuclei_record(data, wspace, blacklist, args) }

    records.each do |record|
      yield(:address, record[:ip]) if block
      msf_import_note(record[:note])
      msf_import_vuln(record[:vuln]) if record[:vuln]
    end
  end

  def build_nuclei_record(data, wspace, blacklist, args)
    return nil unless data.is_a?(Hash) && data.present?

    ip = data['ip']
    return nil if ip.blank? || blacklist.include?(ip)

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

    vuln = nil
    if %w[low medium high critical].include?(severity)
      raise Msf::DBImportError, 'Invalid Nuclei entry: reportable vulnerability is missing a name' if name.blank?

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
    end

    { ip: ip, note: note, vuln: vuln }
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
  rescue URI::InvalidURIError, URI::InvalidComponentError => e
    raise Msf::DBImportError, "Invalid Nuclei target URI '#{target}': #{e.message}"
  end

  def bracket_ipv6_target(raw, entry_ip = nil)
    return raw if raw.start_with?('[')

    if raw.count(':') > 1
      host_part, _sep, port_part = raw.rpartition(':')
      parsed_host = parse_ip(host_part)
      if port_part.match?(/\A\d+\z/) && parsed_host && (parse_ip(entry_ip) == parsed_host || parse_ip(raw).nil?)
        return "[#{host_part}]:#{port_part}"
      end
    end

    parse_ip(raw) && raw.include?(':') ? "[#{raw}]" : raw
  end

  def parse_ip(value)
    return nil if value.blank?

    IPAddr.new(value.to_s.strip)
  rescue IPAddr::InvalidAddressError
    nil
  end
end
