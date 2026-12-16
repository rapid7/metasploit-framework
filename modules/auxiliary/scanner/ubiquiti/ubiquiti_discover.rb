##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
##

class MetasploitModule < Msf::Auxiliary
  include Msf::Auxiliary::Report
  include Msf::Auxiliary::UDPScanner

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'Ubiquiti Discovery Scanner',
        'Description' => 'Detects Ubiquiti devices using a UDP discovery service',
        'Author' => 'Jon Hart <jon_hart[at]rapid7.com>',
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
    info = { 'ips' => [], 'macs' => [] }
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

      # name
      case type
      when 0x0b
        info['name'] = field_data
      # MAC
      when 0x01
        info['macs'] << field_data.each_byte.map { |b| '%02x' % b }.join(':') if field_data.length == 6
      # MAC and IP
      when 0x02
        info['macs'] << field_data.slice(0, 6).each_byte.map { |b| '%02x' % b }.join(':')
        info['ips'] << field_data.slice(6, 4).each_byte.map { |b| b.to_i }.join('.')
      # long model
      when 0x14
        info['model_long'] = field_data
      # short model
      when 0x0c
        info['model_short'] = field_data
      # firmware version
      when 0x03
        info['firmware'] = field_data
      # essid in some situations
      when 0x0d
        info['essid'] = field_data
      # username on older airOS devices, the device name on newer ones
      when 0x06
        info['username'] = field_data
      # uptime in seconds
      when 0x0a
        info['uptime'] = field_data.unpack1('N') if length == 4
      # short model, newer devices
      when 0x15
        info['model_short'] ||= field_data
      # software version, not always the same as the firmware version
      when 0x16
        info['version'] = field_data
      # whether the device still has its default configuration
      when 0x17
        info['default_config'] = field_data.unpack1('C') == 1 if length == 1
      # controller device ID
      when 0x20
        info['device_id'] = field_data
      # MAC and IP of the primary interface
      when 0x2f
        add_mac_and_ip(info, field_data)
      # remote access hostname
      when 0x30
        info['remote_hostname'] = field_data
      # MAC, IP and a JSON description of one interface
      when 0x32
        add_mac_and_ip(info, field_data)
        (info['interfaces'] ||= []) << field_data[10..] if length > 10
      # console UUID
      when 0x33
        info['uuid'] = field_data
      else
        vprint_warning("#{shost}:#{sport} skipping unhandled #{length}-byte field type '#{type}': '#{field_data.unpack("H*")}'")
      end
    end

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
    report_host(host_details(info).merge(host: shost))
  end

  def add_mac_and_ip(info, field_data)
    return if field_data.length < 10

    info['macs'] << field_data[0, 6].each_byte.map { |b| '%02x' % b }.join(':')
    ip = field_data[6, 4].each_byte.to_a.join('.')
    info['ips'] << ip unless ip == '0.0.0.0'
  end

  # Map the discovery fields onto the host attributes. Missing fields are left
  # out so they don't overwrite what is already known about the host.
  def host_details(info)
    {
      name: info['name'],
      mac: info['macs']&.first,
      os_name: 'Ubiquiti',
      os_flavor: info['model_long'] || info['model_short'],
      # e.g. v1.10.7 from EdgeRouter.ER-e50.v1.10.7.5127989.181001.1227
      os_sp: info['firmware'].to_s[/\.(v\d+\.\d+\.\d+)/, 1]
    }.compact.transform_values { |value| value.dup.force_encoding('UTF-8').scrub }
  end
end
