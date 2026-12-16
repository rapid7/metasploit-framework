##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
##

class MetasploitModule < Msf::Auxiliary
  include Msf::Auxiliary::Report
  include Msf::Auxiliary::UDPScanner
  include Rex::Proto::Steam

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'Gather Steam Server Information',
        'Description' => %q{
          This module uses the A2S_INFO request to obtain information from a Steam server.
        },
        'Author' => 'Jon Hart <jon_hart[at]rapid7.com>',
        'References' => [
          # TODO: add more from https://developer.valvesoftware.com/wiki/Server_queries,
          # perhaps in different modules
          ['URL', 'https://developer.valvesoftware.com/wiki/Server_queries#A2S_INFO']
        ],
        'License' => MSF_LICENSE,
        'Notes' => {
          'Reliability' => UNKNOWN_RELIABILITY,
          'Stability' => UNKNOWN_STABILITY,
          'SideEffects' => UNKNOWN_SIDE_EFFECTS
        }
      )
    )

    register_options(
      [
        Opt::RPORT(27015)
      ]
    )
  end

  def build_probe
    @probe ||= a2s_info
  end

  def scanner_process(response, src_host, src_port)
    # Servers patched since Dec 2020 answer a bare A2S_INFO with S2C_CHALLENGE ('A' + 4-byte challenge).
    # Answered in scanner_postscan, scanner_send can't be called while a receive is running
    if response.length == 9 && decode_message(response)&.first == 0x41
      (@challenges ||= []) << [a2s_info + response[5, 4], src_host, src_port]
      return
    end
    info = a2s_info_decode(response)
    return unless info

    @results[src_host] ||= []
    if datastore['VERBOSE']
      print_good("#{src_host}:#{src_port} found '#{info.inspect}'")
    else
      print_good("#{src_host}:#{src_port} found '#{info[:name]}'")
    end
    @results[src_host] << info
  end

  def scanner_postscan(_batch)
    challenges = @challenges || []
    @challenges = nil
    unless challenges.empty?
      challenges.each { |probe, host, port| scanner_send(probe, host, port) }
      stime = Time.now.to_f
      scanner_recv(1.0) while Time.now.to_f < stime + datastore['ScannerRecvWindow']
      @challenges = nil
    end

    @results.each_pair do |host, info|
      report_host(host: host)
      report_service(
        host: host,
        proto: 'udp',
        port: rport,
        name: 'Steam',
        info: info
      )
    end
  end
end
