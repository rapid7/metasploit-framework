##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
##

require 'metasploit/framework/credential_collection'
require 'metasploit/framework/login_scanner/couchdb'

class MetasploitModule < Msf::Auxiliary
  include Msf::Exploit::Remote::HttpClient
  include Msf::Auxiliary::Report
  include Msf::Auxiliary::AuthBrute
  include Msf::Auxiliary::Scanner

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'CouchDB Login Utility',
        'Description' => %q{
          This module tests CouchDB logins on a range of machines and reports
          successful logins. It authenticates against the CouchDB /_session
          endpoint, which correctly identifies valid credentials for both
          administrators and ordinary (non-admin) users.
        },
        'Author' => [
          'espreto <robertoespreto[at]gmail.com>'
        ],
        'License' => MSF_LICENSE,
        'Notes' => {
          'Stability' => [CRASH_SAFE],
          'SideEffects' => [IOC_IN_LOGS, ACCOUNT_LOCKOUTS],
          'Reliability' => []
        },
        'DefaultOptions' => { 'RPORT' => 5984 }
      )
    )

    register_options(
      [
        OptString.new('TARGETURI', [true, 'TARGETURI for CouchDB.', '/']),
        OptPath.new('USERPASS_FILE', [
          false, 'File containing users and passwords separated by space, one pair per line',
          File.join(Msf::Config.data_directory, 'wordlists', 'http_default_userpass.txt')
        ]),
        OptPath.new('USER_FILE', [
          false, 'File containing users, one per line',
          File.join(Msf::Config.data_directory, 'wordlists', 'http_default_users.txt')
        ]),
        OptPath.new('PASS_FILE', [
          false, 'File containing passwords, one per line',
          File.join(Msf::Config.data_directory, 'wordlists', 'http_default_pass.txt')
        ]),
        OptBool.new('USER_AS_PASS', [ false, 'Try the username as the password for all users', false]),
      ]
    )
  end

  def run_host(ip)
    cred_collection = build_credential_collection(
      username: datastore['USERNAME'],
      password: datastore['PASSWORD']
    )

    scanner = Metasploit::Framework::LoginScanner::CouchDB.new(
      configure_http_login_scanner(
        cred_details: cred_collection,
        stop_on_success: datastore['STOP_ON_SUCCESS'],
        bruteforce_speed: datastore['BRUTEFORCE_SPEED'],
        connection_timeout: 10,
        http_username: datastore['HttpUsername'],
        http_password: datastore['HttpPassword'],
        uri: datastore['TARGETURI']
      )
    )

    msg = scanner.check_setup
    if msg
      print_brute(level: :verror, ip: ip, msg: "Target is not CouchDB or is unreachable: #{msg}")
      return
    end

    scanner.scan! do |result|
      credential_data = result.to_h
      credential_data.merge!(
        module_fullname: fullname,
        workspace_id: myworkspace_id
      )
      if result.success?
        credential_core = create_credential(credential_data)
        credential_data[:core] = credential_core
        create_credential_login(credential_data)

        print_brute(level: :good, ip: ip, msg: "Login Successful: #{result.credential}")
      else
        invalidate_login(credential_data)
        print_brute(level: :verror, ip: ip, msg: "LOGIN FAILED: #{result.credential} (#{result.status})")
      end
    end
  end
end
