##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
##

require 'ruby_smb'
require 'ruby_smb/gss/provider/ntlm'

class MetasploitModule < Msf::Auxiliary
  include ::Msf::Exploit::Remote::SMB::Server

  def initialize
    super(
      'Name' => 'SMB File Server',
      'Description' => %q{
        This module starts a read-only SMB file server that shares a local directory.
        It is the module equivalent of tools/smb_file_server.rb and runs as a background
        job, so it can be listed and stopped with the `jobs` command.

        By default the share can be accessed anonymously. When SMBUser is set, clients
        must authenticate with SMBUser and SMBPass instead, unless ALLOW_ANONYMOUS is
        explicitly enabled. SMBv1, SMBv2 and SMBv3 clients are supported.
      },
      'Author' => [
        'Spencer McIntyre', # RubySMB::Server and tools/smb_file_server.rb
        'Arya Mirani' # Metasploit module
      ],
      'License' => MSF_LICENSE,
      'References' => [
        ['URL', 'https://github.com/rapid7/metasploit-framework/issues/17431'],
        ['URL', 'https://github.com/rapid7/metasploit-framework/pull/16620']
      ],
      'Actions' => [
        ['Serve', { 'Description' => 'Serve a local directory over SMB' }]
      ],
      'PassiveActions' => ['Serve'],
      'DefaultAction' => 'Serve',
      'Notes' => {
        'Stability' => [CRASH_SAFE],
        'Reliability' => [],
        'SideEffects' => []
      }
    )

    register_options(
      [
        OptAddressLocal.new('SRVHOST', [true, 'The local host to listen on.', '0.0.0.0']),
        OptPort.new('SRVPORT', [true, 'The local port to listen on.', 445]),
        OptString.new('SHARE', [true, 'The name of the share; cannot contain spaces or slashes', 'share'], regex: %r{\A[^\s/\\]+\z}),
        OptPath.new('SHARE_PATH', [true, 'The local directory to share']),
        OptString.new('SMBUser', [false, 'The username clients must authenticate with (anonymous access only when unset)']),
        OptString.new('SMBPass', [false, 'The password for SMBUser']),
        OptBool.new('ALLOW_ANONYMOUS', [false, 'Allow anonymous access even when SMBUser is set', false])
      ]
    )

    register_advanced_options(
      [
        OptString.new('SMBDomain', [true, 'The domain name used during the SMB exchange and for SMBUser', 'WORKGROUP']),
        OptBool.new('SMB1', [true, 'Enable the SMBv1 dialects (currently broken in RubySMB, see docs)', false]),
        OptBool.new('SMB2', [true, 'Enable the SMBv2 dialects', true]),
        OptBool.new('SMB3', [true, 'Enable the SMBv3 dialects', true])
      ]
    )

    deregister_options('SRVSSL')
  end

  def share
    datastore['SHARE']
  end

  def share_path
    datastore['SHARE_PATH']
  end

  def setup
    super

    unless File.directory?(share_path)
      fail_with(Msf::Module::Failure::BadConfig, "SHARE_PATH must be an existing directory: #{share_path}")
    end

    if dialect_families.empty?
      fail_with(Msf::Module::Failure::BadConfig, 'At least one of SMB1, SMB2 or SMB3 must be enabled')
    end

    if share.match?(/\A(?:IPC|ADMIN|PRINT|[A-Z])\$\z/i)
      fail_with(Msf::Module::Failure::BadConfig, "The share name '#{share}' is reserved")
    end
  end

  def dialect_families
    %w[SMB1 SMB2 SMB3].select { |option| datastore[option] }
  end

  # The settings that decide who can reach the shares and how. Rex::ServiceManager hands every job that listens on the
  # same address with the same anonymous policy and domain the same RubySMB server, so a job may only join an existing
  # server when all of these match.
  def server_settings
    {
      domain: datastore['SMBDomain'].to_s.downcase,
      allow_anonymous: datastore['SMBUser'].blank? || datastore['ALLOW_ANONYMOUS'] == true,
      account: datastore['SMBUser'].present? ? [datastore['SMBUser'].downcase, datastore['SMBPass'].to_s] : nil,
      dialect_families: dialect_families
    }
  end

  def build_gss_provider
    settings = server_settings
    provider = RubySMB::Gss::Provider::NTLM.new(
      allow_anonymous: settings[:allow_anonymous],
      allow_guests: false,
      default_domain: datastore['SMBDomain']
    )
    if datastore['SMBUser'].present?
      provider.put_account(datastore['SMBUser'], datastore['SMBPass'].to_s)
    end

    provider.dns_domain = provider.netbios_domain = datastore['SMBDomain']
    provider.dns_hostname = provider.netbios_hostname = datastore['SMBDomain']
    provider.define_singleton_method(:smb_file_server_settings) { settings }
    provider
  end

  def start_service(opts = {})
    provider = opts[:gss_provider] ||= build_gss_provider
    # the mixin points a reused server's connect callback at this job, so keep the old ones in case this job is rejected
    callbacks = Rex::ServiceManager.instance.values.grep(Rex::Proto::SMB::Server).to_h { |svc| [svc, svc.on_client_connect_proc] }.compare_by_identity

    super(opts)

    if service.gss_provider.equal?(provider)
      filter_dialects
    else
      # an existing server was reused, only join it when it was configured exactly like this job
      existing = service.gss_provider
      unless existing.respond_to?(:smb_file_server_settings) && existing.smb_file_server_settings == server_settings
        msg = "An SMB server with different settings (accounts or dialects) is already running on #{bindhost}:#{bindport}"
        reject_join(callbacks, "#{msg}, stop it or use a different SRVPORT")
      end
    end

    # RubySMB looks shares up case-insensitively, so a name differing only in case would shadow the existing share
    if service.shares.keys.any? { |name| name.casecmp?(share) }
      reject_join(callbacks, "The SMB share '#{share}' already exists on this server")
    end

    # set this first so stopping the job right after the share is added still removes it
    @share_provider = RubySMB::Server::Share::Provider::Disk.new(share, share_path)
    service.add_share(@share_provider)

    print_status("Sharing #{share_path} as #{unc}")
    print_status("Non-default port, clients must connect to port #{srvport} (e.g. smbclient //#{srvhost_addr}/#{share} -p #{srvport})") if srvport.to_i != 445
    if datastore['SMBUser'].present?
      print_status("Authentication required as #{datastore['SMBDomain']}\\#{datastore['SMBUser']}#{' (anonymous access also allowed)' if datastore['ALLOW_ANONYMOUS']}")
    else
      print_status('Anonymous access is allowed')
    end
  end

  def reject_join(callbacks, msg)
    service.on_client_connect_proc = callbacks[service] if callbacks.key?(service)
    fail_with(Msf::Module::Failure::BadConfig, msg)
  end

  # Remove the dialect families that were turned off. Only called on a server this job created.
  def filter_dialects
    {
      'SMB1' => RubySMB::Dialect::FAMILY_SMB1,
      'SMB2' => RubySMB::Dialect::FAMILY_SMB2,
      'SMB3' => RubySMB::Dialect::FAMILY_SMB3
    }.each do |option, family|
      next if datastore[option]

      service.dialects.filter! { |dialect| RubySMB::Dialect[dialect].family != family }
    end
  end

  def unc
    "\\\\#{srvhost_addr}\\#{share}"
  end

  def on_client_connect(client)
    print_status("Received SMB connection from #{client.peerhost}")
  end

  def cleanup
    # only remove the share this job added, not one another job added under the same name
    service.remove_share(@share_provider) if @share_provider && service.present? && service.shares[@share_provider.name].equal?(@share_provider)
    @share_provider = nil

    super
  end

  alias run exploit
end
