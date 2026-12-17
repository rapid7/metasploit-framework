##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
##

class MetasploitModule < Msf::Auxiliary
  include Msf::Auxiliary::Report
  include Msf::Auxiliary::UDPScanner

  FIELD_LABELS = {
    0x01 => 'MAC',
    0x02 => 'MAC and IP',
    0x03 => 'Firmware',
    0x06 => 'Username or device name',
    0x0a => 'Uptime in seconds',
    0x0b => 'Name',
    0x0c => 'Short model',
    0x0d => 'ESSID',
    0x0e => 'Wireless mode',
    0x0f => 'Management port',
    0x14 => 'Long model',
    0x15 => 'Short model',
    0x16 => 'App version',
    0x17 => 'Default configuration',
    0x20 => 'Device ID',
    0x2f => 'Primary MAC and IP',
    0x30 => 'Remote access hostname',
    0x32 => 'Interface',
    0x33 => 'UUID'
  }.freeze

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'Ubiquiti Discovery Scanner',
        'Description' => 'Detects Ubiquiti devices using a UDP discovery service',
        'Author' => [
          'Jon Hart <jon_hart[at]rapid7.com>', # original module
          'kx7m2qd', # improvements to modern ubiquiti devices
        ],
        'License' => MSF_LICENSE,
        'References' => [
          ['URL', 'https://www.cisa.gov/uscert/ncas/alerts/TA14-017A'],
          ['URL', 'https://community.ubnt.com/t5/airMAX-General-Discussion/airOS-airMAX-and-management-access/td-p/2654023'],
          ['URL', 'https://www.rapid7.com/blog/post/2019/02/01/ubiquiti-discovery-service-exposures/'],
          ['URL', 'https://github.com/nmap/nmap/blob/master/scripts/ubiquiti-discovery.nse']
        ],
        'Notes' => {
          'Reliability' => UNKNOWN_RELIABILITY,
          'Stability' => UNKNOWN_STABILITY,
          'SideEffects' => UNKNOWN_SIDE_EFFECTS
        }
      )
    )

    register_options([
      Opt::RPORT(10001)
    ])
  end

  def build_probe
    @probe = "\x01\x00\x00\x00"
  end

  def scanner_process(data, shost, sport)
    offset = 0
    if data.length < 4
      return
    end

    type, length = data.unpack("vn")
    offset += 4
    if type != 1 || length != data.length - offset
      return
    end

    remaining = data.length - offset
    info = { 'ips' => [], 'macs' => [], 'macs_by_ip' => {} }
    while remaining >= 3
      type, length = data.slice(offset, 3).unpack("Cn")
      offset += 3
      remaining -= 3
      # a field claiming more data than the reply has left is truncated
      break if length > remaining

      field_data = data.slice(offset, length)
      offset += length
      remaining -= length
      if field_data.empty?
        next
      end

      value = parse_field(info, type, field_data)
      if value.nil?
        vprint_warning("#{shost}:#{sport} skipping unhandled #{length}-byte field type '#{type}': '#{field_data.unpack("H*")}'")
      else
        # the device controls this text, so escape anything that could affect the terminal
        printable = value.to_s.gsub(/[[:cntrl:]]/) { |char| char.dump[1..-2] }
        vprint_status("#{shost}:#{sport} #{FIELD_LABELS[type]} (type #{type}): #{printable}")
      end
    end

    # the device can have many MACs, only report the one for the scanned address
    host_mac = info.delete('macs_by_ip')[shost]

    info['macs'] = info['macs'].sort.uniq
    info.delete('macs') if info['macs'].empty?

    info['ips'] = info['ips'].sort.uniq
    info.delete('ips') if info['ips'].empty?

    info.delete('username') if info['username'] == info['name']

    if info.empty?
      return
    end

    print_good("#{shost}:#{sport} Ubiquiti Discovery metadata: #{info}")
    report_service(
      host: shost,
      proto: 'udp',
      port: rport,
      info: info,
      name: 'ubiquiti_discovery'
    )
    report_host(host_details(info, host_mac).merge(host: shost))
  end

  # Store one field in info. Returns the value to show the user, or nil when the
  # field is unknown or malformed.
  def parse_field(info, type, field_data)
    text = field_data.dup.force_encoding('UTF-8').scrub

    case type
    when 0x01
      add_mac(info, field_data) if field_data.length == 6
    when 0x02, 0x2f
      add_mac_and_ip(info, field_data)&.values&.join(', ')
    when 0x03
      info['firmware'] = text
    # username on older airOS devices, the device name on newer ones
    when 0x06
      info['username'] = text
    when 0x0a
      info['uptime'] = field_data.unpack1('N') if field_data.length == 4
    when 0x0b
      info['name'] = text
    when 0x0c
      info['model_short'] = text
    # essid in some situations
    when 0x0d
      info['essid'] = text
    when 0x0e
      info['wireless_mode'] = field_data.unpack1('C') if field_data.length == 1
    when 0x0f
      info['management_port'] = field_data.unpack1('N') & 0xffff if field_data.length == 4
    when 0x14
      info['model_long'] = text
    when 0x15
      info['model_short'] ||= text
      text
    # not always the same as the firmware version
    when 0x16
      info['version'] = text
    when 0x17
      info['default_config'] = field_data.unpack1('C') == 1 if field_data.length == 1
    when 0x20
      info['device_id'] = text
    when 0x30
      info['remote_hostname'] = text
    when 0x32
      add_interface(info, field_data)
    when 0x33
      info['uuid'] = text
    end
  end

  # All zero MACs are kept out of info, they don't identify the device.
  def add_mac(info, mac_data)
    mac = mac_data.each_byte.map { |b| '%02x' % b }.join(':')
    info['macs'] << mac unless mac == '00:00:00:00:00:00'
    mac
  end

  # Returns the addresses in the field, without the ones that are all zeros.
  def add_mac_and_ip(info, field_data)
    return if field_data.length < 10

    mac = add_mac(info, field_data[0, 6])
    ip = field_data[6, 4].each_byte.to_a.join('.')
    info['ips'] << ip unless ip == '0.0.0.0'
    address = { 'mac' => mac, 'ip' => ip }.reject { |_, value| ['00:00:00:00:00:00', '0.0.0.0'].include?(value) }
    info['macs_by_ip'][ip] ||= mac if address.length == 2
    address
  end

  # An interface is a MAC and IP followed by JSON with its type, name and state.
  def add_interface(info, field_data)
    address = add_mac_and_ip(info, field_data)
    return unless address

    # the description is flat, and JSON close to the default nesting limit of 100
    # would parse here but fail when a remote data service sends it on as JSON
    details = JSON.parse(field_data[10..].force_encoding('UTF-8').scrub, max_nesting: 10)
    return unless details.is_a?(Hash)

    interface = details.merge(address)
    (info['interfaces'] ||= []) << interface
  rescue JSON::ParserError
    nil
  end

  # Map the discovery fields onto the host attributes. Missing fields are left
  # out so they don't overwrite what is already known about the host.
  def host_details(info, host_mac)
    {
      name: info['name'],
      mac: host_mac,
      # Edge firmware starts with the product name. A v in the version is not enough to
      # tell them apart, UniFi has it too, e.g. UCK.mtk7623.v0.12.0.29a26c9.181001.1444
      # 'Ubiquiti Unifi' is the same value as Msf::Auxiliary::Ubiquiti
      os_name: info['firmware'].to_s.start_with?('Edge') ? 'Ubiquiti Edge' : 'Ubiquiti Unifi',
      # e.g. v1.10.7 from EdgeRouter.ER-e50.v1.10.7.5127989.181001.1227, or just 1.1.11
      os_sp: info['firmware'].to_s[/(?<![a-z\d])v?\d+\.\d+\.\d+/i],
      info: info['version'] && "App version: #{info['version']}"
    }.compact
  end
end
