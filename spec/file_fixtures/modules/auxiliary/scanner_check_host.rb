##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
##

class MetasploitModule < Msf::Auxiliary
  include Msf::Auxiliary::Scanner

  def initialize(info = {})
    super(update_info(info,
      'Name'        => 'Scanner Module With check_host for RSpec',
      'Description' => 'Test!',
      'Author'      => 'Unknown',
      'License'     => MSF_LICENSE
    ))
  end

  def check_host(_ip)
    Exploit::CheckCode::Unknown('Test')
  end

  def run_host(_ip); end
end
