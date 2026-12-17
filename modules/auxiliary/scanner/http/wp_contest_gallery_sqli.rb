##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
##

class MetasploitModule < Msf::Auxiliary
  include Msf::Exploit::Remote::HTTP::Wordpress
  include Msf::Auxiliary::Scanner
  include Msf::Auxiliary::Report

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'WordPress Contest Gallery CVE-2026-3180 SQL Injection Scanner',
        'Description' => %q{
          Contest Gallery versions 28.1.4 and earlier contain an unauthenticated
          SQL injection in the cgl_mail parameter of the
          post_cg1l_resend_unconfirmed_mail_frontend AJAX action. The plugin
          inserts sanitize_email() output directly into a SQL query instead of
          using $wpdb->prepare().

          This module performs a version-based detection using the plugin's
          public readme.txt file. It does not attempt blind data extraction
          because the endpoint's wp_mail() response does not provide a reliable
          boolean oracle.
        },
        'Author' => [
          '4ravind-b', # vulnerability analysis and issue report
          'Wordfence', # vulnerability discovery
          'arnavarya001' # module implementation
        ],
        'License' => MSF_LICENSE,
        'References' => [
          ['CVE', '2026-3180'],
          ['GHSA', 'rp64-3g3h-gwwv'],
          ['URL', 'https://github.com/rapid7/metasploit-framework/issues/21972'],
          ['URL', 'https://www.wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/contest-gallery/contest-gallery-2814-and-older-unauthenticated-blind-sql-injection/']
        ],
        'DisclosureDate' => '2026-10-04',
        'Notes' => {
          'Stability' => [CRASH_SAFE],
          'Reliability' => [],
          'SideEffects' => [IOC_IN_LOGS]
        }
      )
    )
  end

  def check_host(_ip)
    unless wordpress_and_online?
      return Exploit::CheckCode::Unknown('WordPress was not detected')
    end

    checkcode = check_plugin_version_from_readme('contest-gallery', '28.1.5')
    version = checkcode.details[:version]

    if checkcode == Exploit::CheckCode::Appears
      Exploit::CheckCode::Appears(
        "Contest Gallery #{version} is in the vulnerable range (before 28.1.5)"
      )
    elsif checkcode == Exploit::CheckCode::Safe
      Exploit::CheckCode::Safe(
        "Contest Gallery #{version} is not vulnerable (fixed in 28.1.5)"
      )
    else
      checkcode
    end
  rescue Rex::ConnectionError => e
    Exploit::CheckCode::Unknown(e.message)
  end

  def run_host(ip)
    checkcode = check_host(ip)

    case checkcode
    when Exploit::CheckCode::Appears, Exploit::CheckCode::Vulnerable
      print_good(checkcode.message)

      report_vuln(
        host: ip,
        port: rport,
        proto: 'tcp',
        name: name,
        info: checkcode.message,
        refs: references
      )
    when Exploit::CheckCode::Detected
      print_status(checkcode.message)
    when Exploit::CheckCode::Safe
      print_status(checkcode.message)
    else
      vprint_status(checkcode.message)
    end
  end
end
