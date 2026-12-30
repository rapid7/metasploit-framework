##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
##

class MetasploitModule < Msf::Auxiliary

  # Exploit mixins should be called first
  include Msf::Exploit::Remote::SMB::Client
  include Msf::Exploit::Remote::SMB::Client::Authenticated
  include Msf::Exploit::Remote::DCERPC

  # Scanner mixin should be near last
  include Msf::Auxiliary::Report
  include Msf::Auxiliary::Scanner

  include Msf::OptionalSession::SMB

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'SMB Share Enumeration',
        'Description' => %q{
          This module determines what shares are provided by the SMB service and which ones
          are readable/writable. It also collects additional information such as share types,
          directories, files, time stamps, etc.

          By default, a RubySMB net_share_enum_all request is done in order to retrieve share information,
          which uses SRVSVC.
        },
        'Author' => [
          'hdm',
          'nebulus',
          'sinn3r',
          'r3dy',
          'altonjx',
          'sjanusz-r7'
        ],
        'License' => MSF_LICENSE,
        'DefaultOptions' => {
          'DCERPC::fake_bind_multi' => false
        },
        'Notes' => {
          'Reliability' => UNKNOWN_RELIABILITY,
          'Stability' => UNKNOWN_STABILITY,
          'SideEffects' => UNKNOWN_SIDE_EFFECTS
        }
      )
    )

    register_options(
      [
        OptBool.new('SpiderShares', [false, 'Spider shares recursively', false]),
        OptBool.new('ShowFiles', [true, 'Show detailed information when spidering', false]),
        OptString.new('Share', [ false, 'Show only the specified share']),
        OptRegexp.new('HIGHLIGHT_NAME_PATTERN', [true, 'PCRE regex of resource names to highlight', 'username|password|user|pass|Groups.xml']),
        OptBool.new('SpiderProfiles', [false, 'Spider only user profiles when share is a disk share', true]),
        OptEnum.new('LogSpider', [false, '0 = disabled, 1 = CSV, 2 = table (txt), 3 = one liner (txt)', 3, [0, 1, 2, 3]]),
        OptInt.new('MaxDepth', [true, 'Max number of subdirectories to spider', 999]),
      ]
    )

    deregister_options('RPORT')
  end

  # Updated types for RubySMB. These are all the types we can ever receive from calling net_share_enum_all
  ENUMERABLE_SHARE_TYPES = ['DISK', 'TEMPORARY'].freeze
  SKIPPABLE_SHARE_TYPES = ['PRINTER', 'IPC', 'DEVICE', 'SPECIAL'].freeze
  SKIPPABLE_SHARES = ['ADMIN$', 'IPC$'].freeze

  # By default all of the drives connected to the server can be seen
  DEFAULT_SHARES = [
    'C$', 'D$', 'E$', 'F$', 'G$', 'H$', 'I$', 'J$', 'K$', 'L$', 'M$', 'N$',
    'O$', 'P$', 'Q$', 'R$', 'S$', 'T$', 'U$', 'V$', 'W$', 'X$', 'Y$', 'Z$'
  ].freeze

  USERS_SHARE = 'Users'.freeze # Where the users are stored in Windows 7
  USERS_DIR = '\Users'.freeze # Windows 7 & Windows 10 user directory
  DOCUMENTS_DIR = '\Documents and Settings'.freeze # Windows XP user directory

  SMB1_PORT = 139
  SMB2_3_PORT = 445

  # SMB_INFO_STANDARD is the only find information level understood by
  # legacy (Windows 9x/ME) servers, which do not support NT LM 0.12 SMBs.
  FIND_INFO_STANDARD = RubySMB::SMB1::Packet::Trans2::FindInformationLevel::FindInfoStandard
  FILE_ATTRIBUTE_DIRECTORY = 0x10
  # SMB_INFO_STANDARD names are sent in the server's OEM code page. IBM437 maps every byte, so the
  # original bytes are kept for protocol paths while still converting to UTF-8 for display.
  LEGACY_CODEPAGE = ::Encoding::IBM437

  def rport
    @rport || datastore['RPORT']
  end

  # SMB1 DOS errors returned by legacy servers (e.g. Windows 9x/ME) in the Status field, which
  # WindowsError::NTStatus does not know or misnames (0x00010002 is DBG_CONTINUE as an NTSTATUS).
  # The value is ErrorClass | (ErrorCode << 16). See [MS-CIFS] 2.2.2.4 SMB Error Classes and Codes.
  SMB_DOS_ERRERROR = 0x00010002
  SMB_DOS_ERRBADPW = 0x00020002
  SMB_DOS_ERRACCESS = 0x00040002
  SMB_DOS_ERRORS = {
    SMB_DOS_ERRERROR => 'ERRSRV/ERRerror (unspecified server error)',
    SMB_DOS_ERRBADPW => 'ERRSRV/ERRbadpw (share password required or invalid)',
    SMB_DOS_ERRACCESS => 'ERRSRV/ERRaccess (access denied)'
  }.freeze

  # Builds a printable reason from a RubySMB error, which may not carry a status code. SMB errors carry a
  # WindowsError::ErrorCode, while DCE/RPC faults (Dcerpc::Error::FaultError) carry a plain Integer.
  def smb_error_reason(error)
    status_code = error.respond_to?(:status_code) ? error.status_code : nil
    return error.message unless status_code
    return SMB_DOS_ERRORS.fetch(status_code.value, status_code.name) if status_code.respond_to?(:value)
    return error.message unless error.respond_to?(:status_name)

    "#{error.message}: #{error.status_name}"
  end

  # Connects to a share. Servers using share-level security (Windows 9x/ME) check the share password at
  # Tree Connect rather than at Session Setup, so on ERRbadpw the connection is retried with SMBPass.
  # The retry is skipped on an existing session, since SMBPass is not tied to that session's peer.
  def connect_share(ip, share_name)
    simple.client.tree_connect("\\\\#{ip}\\#{share_name}")
  rescue RubySMB::Error::UnexpectedStatusCode => e
    raise unless e.status_code.value == SMB_DOS_ERRBADPW && legacy_smb1? && !session && datastore['SMBPass'].present?

    vprint_status("Share #{display_path(share_name)} requires a share-level password, retrying with SMBPass")
    simple.client.tree_connect("\\\\#{ip}\\#{share_name}", password: datastore['SMBPass'])
  end

  # RAP returns share names as raw OEM bytes. Keep them in :path_name for Tree Connect and
  # decode :name to UTF-8 for matching against the Share option, display and reporting.
  def normalize_rap_share(share)
    path_name = share[:name].dup.force_encoding(LEGACY_CODEPAGE)
    share.merge(name: path_name.encode('UTF-8'), path_name: path_name)
  end

  # Legacy servers (e.g. Windows 9x/ME) only speak SMB1 without NT SMB support.
  def legacy_smb1?
    simple.client.negotiated_smb_version == 1 && !simple.client.server_supports_nt_smbs
  end

  # Converts an SMB_DATE / SMB_TIME pair into a DateTime.
  # See [MS-CIFS] 2.2.1.4.1 SMB_DATE and 2.2.1.4.2 SMB_TIME.
  def smb_date_time(date, time)
    return nil if date.zero?

    DateTime.new(
      1980 + (date >> 9), (date >> 5) & 0x0F, date & 0x1F,
      time >> 11, (time >> 5) & 0x3F, (time & 0x1F) * 2
    )
  rescue ArgumentError
    nil
  end

  # Converts a share path, which may hold legacy OEM code page bytes, to UTF-8 for display.
  def display_path(path)
    path.encode('UTF-8')
  end

  # Normalizes a directory listing entry into a common hash, whatever the
  # information level it was retrieved with. `file_name` is for display and
  # `path_name` keeps the bytes the server expects in later requests.
  def normalize_file_entry(file)
    if file.is_a?(FIND_INFO_STANDARD)
      directory = (file.file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0
      path_name = file.file_name.to_s.sub(/\0+\z/, '').force_encoding(LEGACY_CODEPAGE)
      return {
        file_name: path_name.encode('UTF-8'),
        path_name: path_name,
        created: smb_date_time(file.creation_date, file.creation_time),
        accessed: smb_date_time(file.last_access_date, file.last_access_time),
        written: smb_date_time(file.last_write_date, file.last_write_time),
        changed: nil,
        size: directory ? nil : file.data_size.to_i,
        directory: directory
      }
    end

    directory = (file[:file_attributes]&.directory == 1) || (file[:ext_file_attributes]&.directory == 1)
    file_name = file.file_name.encode('UTF-8')
    {
      file_name: file_name,
      path_name: file_name,
      created: file.create_time.to_datetime,
      accessed: file.last_access.to_datetime,
      written: file.last_write.to_datetime,
      changed: file.last_change.to_datetime,
      size: directory ? nil : file.end_of_file.to_i,
      directory: directory
    }
  end

  def enum_tree(tree, share, subdir = '')
    subdir = subdir[1..subdir.length] if subdir.starts_with?('\\')
    read = tree.permissions.read_ea == 1
    write = tree.permissions.write_ea == 1
    skip = false

    if ENUMERABLE_SHARE_TYPES.include?(share[:type])
      msg = share[:type]
    elsif SKIPPABLE_SHARE_TYPES.include?(share[:type])
      msg = share[:type]
      skip = true
    else
      msg = "Unhandled Device Type (#{share[:type]})"
      skip = true
    end

    print_status("Skipping share #{share[:name].strip} as it is of type #{share[:type]}") if skip
    return read, write, msg, nil if skip

    # Create list after possibly skipping a share we wouldn't be able to access.
    begin
      if legacy_smb1?
        list = tree.list(directory: subdir, unicode: false, type: FIND_INFO_STANDARD)
        # Legacy Tree Connect responses carry no access mask, so a successful listing is the proof of read access
        read = true
      else
        list = tree.list(directory: subdir)
      end
    rescue RubySMB::Error::UnexpectedStatusCode, RubySMB::Error::InvalidPacket => e
      vprint_error("Error when trying to list tree contents in #{share[:name]}\\#{subdir} - #{smb_error_reason(e)}")
      return read, write, msg, nil
    end

    rfd = []
    unless list.nil? || list.empty?
      list.each do |file|
        entry = normalize_file_entry(file)
        file_name = entry[:file_name].strip
        next if file_name == '.' || file_name == '..'

        rfd.push(entry)
      end
    end

    return read, write, msg, rfd
  end

  def get_os_info(ip)
    os = smb_fingerprint
    if os['os'] != 'Unknown'
      os_info = "#{os['os']} #{os['sp']} (#{os['lang']})"
    end
    if os_info
      report_service(
        host: ip,
        port: rport,
        proto: 'tcp',
        name: 'smb',
        info: os_info
      )
    end

    os_info
  end

  def get_user_dirs(tree, share, base)
    dirs = []

    read, _write, _type, files = enum_tree(tree, share, base)

    return dirs if files.nil? || !read

    files.each do |f|
      dirs.push("\\#{base}\\#{f[:path_name]}")
    end

    dirs
  end

  def profile_options(tree, share)
    dirs = get_user_dirs(tree, share, 'Documents and Settings')
    if dirs.blank?
      dirs = get_user_dirs(tree, share, 'Users')
    end

    dirs
  end

  def get_files_info(ip, shares)
    # Creating a separate file for each IP address's results.
    detailed_tbl = Rex::Text::Table.new(
      'Header' => "Spidered results for #{ip}.",
      'Indent' => 1,
      'Columns' => [ 'IP Address', 'Type', 'Share', 'Path', 'Name', 'Created', 'Accessed', 'Written', 'Changed', 'Size' ]
    )

    logdata = ''

    shares.each do |share|
      share_name = share[:name].strip
      if SKIPPABLE_SHARES.include?(share_name) || (share_name == USERS_SHARE && !datastore['SpiderProfiles'])
        print_status("Skipping #{share_name}")
        next
      end

      if !datastore['ShowFiles']
        print_status("Spidering #{share_name}")
      end

      begin
        tree = connect_share(ip, share[:path_name] || share_name)
      rescue RubySMB::Error::UnexpectedStatusCode, RubySMB::Error::InvalidPacket => e
        if datastore['Share'].nil?
          vprint_error("Error when trying to connect to share #{share_name} - #{smb_error_reason(e)}")
        else
          print_error("Error when trying to connect to share #{share_name} - #{smb_error_reason(e)}")
        end
        print_status("Spidering #{share_name} complete") unless datastore['ShowFiles']
        next
      end

      subdirs = ['']
      if DEFAULT_SHARES.include?(share_name) && datastore['SpiderProfiles']
        subdirs = profile_options(tree, share)
      end
      until subdirs.empty?
        # Skip user directories if we do not want to spider them
        if (subdirs.first == USERS_DIR || subdirs.first == DOCUMENTS_DIR) && !datastore['SpiderProfiles']
          subdirs.shift
          next
        end
        depth = subdirs.first.count('\\')

        if datastore['SpiderProfiles'] && DEFAULT_SHARES.include?(share_name)
          if (depth - 2) > datastore['MaxDepth']
            subdirs.shift
            next
          end
        elsif depth > datastore['MaxDepth']
          subdirs.shift
          next
        end

        read, _write, _type, files = enum_tree(tree, share, subdirs.first)

        if files.nil? || files.empty? || !read
          subdirs.shift
          next
        end

        header = ''
        if simple.client.default_domain && simple.client.default_name
          header << " \\\\#{simple.client.default_domain}"
        end
        header << "\\#{share_name}" if simple.client.default_name
        header << display_path(subdirs.first)
        pretty_tbl = Rex::Text::Table.new(
          'Header' => header,
          'Indent' => 1,
          'Columns' => [ 'Type', 'Name', 'Created', 'Accessed', 'Written', 'Changed', 'Size' ],
          'ColProps' => {
            'Name' => {
              'Stylers' => [Msf::Ui::Console::TablePrint::HighlightSubstringStyler.new([datastore['HIGHLIGHT_NAME_PATTERN']])]
            }
          }
        )

        files.each do |file|
          fname = file[:file_name]
          tcr = file[:created]
          tac = file[:accessed]
          twr = file[:written]
          tch = file[:changed]
          sz = file[:size]

          # Add subdirectories to list to use if SpiderShare is enabled.
          if file[:directory]
            fa = 'DIR'
            subdirs.push(subdirs.first + '\\' + file[:path_name])
          else
            fa = 'FILE'
          end

          # Logging of the obtained data.
          logdata << "#{ip}\\#{share_name}#{display_path(subdirs.first)}\\#{fname}\n"
          detailed_tbl << [ip.to_s, fa || 'Unknown', share_name, display_path(subdirs.first) + '\\', fname, tcr, tac, twr, tch, sz]

          # Filename is too long for the UI table, cut it.
          fname = "#{fname[0, 35]}..." if fname.length > 35

          pretty_tbl << [fa || 'Unknown', fname, tcr, tac, twr, tch, sz]
        end
        print_good(pretty_tbl.to_s) if datastore['ShowFiles']
        subdirs.shift
      end
      print_status("Spidering #{share_name} complete") unless datastore['ShowFiles']
    end

    unless detailed_tbl.rows.empty?
      if datastore['LogSpider'] == '1'
        p = store_loot('smb.enumshares', 'text/csv', ip, detailed_tbl.to_csv)
        print_good("info saved in: #{p}")
      elsif datastore['LogSpider'] == '2'
        p = store_loot('smb.enumshares', 'text/plain', ip, detailed_tbl)
        print_good("info saved in: #{p}")
      elsif datastore['LogSpider'] == '3'
        p = store_loot('smb.enumshares', 'text/plain', ip, logdata)
        print_good("info saved in: #{p}")
      end
    end
  end

  def run_host(ip)
    if session
      print_status("Using existing session #{session.sid}")
      session.verify_connectivity
      self.simple = session.simple_client
      # Report against the session's actual endpoint rather than RPORT
      @rport = session.port
      enum_shares(session.address)
    else
      [
        { port: SMB1_PORT, versions: [1], backend: :ruby_smb, label: 'SMB over NetBIOS', direct: false },
        { port: SMB2_3_PORT, versions: [1, 2, 3], backend: :ruby_smb, label: 'SMB' }
      ].each do |info|
        # Update line prefix, as port changes
        remove_instance_variable(:@print_prefix) if instance_variable_defined?(:@print_prefix)
        # Assign @rport so that it is accessible via the rport method in this module,
        # as well as making it accessible to the module mixins
        @rport = info[:port]
        vprint_status("Connecting using #{info[:label]} via #{info[:backend]}")
        # This module always targets port 139 as NetBIOS, so the session request must be sent explicitly:
        # the mixin's `SMBDirect` port 139 auto-detection relies on `datastore.default?('SMBDirect')`, which
        # is always false here because option validation writes normalized values back into the datastore.
        # Legacy hosts (Windows 9x/ME) only listen on port 139 and reject raw SMB there.
        connect(versions: info[:versions], backend: info[:backend], direct: info[:direct])
        smb_login
        shares = enum_shares(ip)
        next if shares.nil? || shares.empty?

        break
      rescue ::Interrupt
        raise $ERROR_INFO
      rescue Errno::ECONNRESET => e
        vprint_error(e.message)
      rescue Errno::ENOPROTOOPT
        print_status('Wait 5 seconds before retrying...')
        select(nil, nil, nil, 5)
        retry
      rescue Rex::ConnectionTimeout => e
        print_error(e.to_s)
      rescue Rex::Proto::SMB::Exceptions::LoginError => e
        print_error(e.to_s)
      rescue RubySMB::Error::RubySMBError => e
        print_error("RubySMB encountered an error: #{e}")
      rescue RuntimeError => e
        print_error e.to_s
      rescue StandardError => e
        vprint_error("Error: '#{ip}' '#{e.class}' '#{e}'")
      ensure
        disconnect
      end
    end
  end

  def enum_shares(ip)
    shares = []

    begin
      all_shares = simple.client.net_share_enum_all(ip)
    rescue RubySMB::Error::UnexpectedStatusCode, RubySMB::Error::InvalidPacket,
           RubySMB::Dcerpc::Error::BindError, RubySMB::Dcerpc::Error::InvalidPacket => e
      vprint_status("SRVSVC failed (#{smb_error_reason(e)}), falling back to RAP")
      all_shares = nil
    end

    if all_shares.nil?
      begin
        tree = simple.client.tree_connect("\\\\#{ip}\\IPC$")
        begin
          all_shares = tree.net_share_enum
        ensure
          # Only stop tracking the tree once it is released, so the client can still clean it up otherwise
          begin
            status = tree.disconnect!
            if status == ::WindowsError::NTStatus::STATUS_SUCCESS
              simple.client.tree_connects.delete(tree)
            else
              vprint_error("RAP IPC$ disconnect failed - #{status.name}")
            end
          rescue RubySMB::Error::RubySMBError => e
            vprint_error("RAP IPC$ disconnect failed - #{e}")
          end
        end
      rescue RubySMB::Error::RubySMBError => e
        print_error("RAP share enumeration also failed - #{smb_error_reason(e)}")
        return []
      end
      all_shares = all_shares.map { |share| normalize_rap_share(share) }
    end

    # Return all shares if `Shares` option has not been set
    if datastore['Share'].nil?
      shares = all_shares
    # Return specific share if the `Share` option has been set
    else
      all_shares.each { |share| shares = [share] if share[:name] == datastore['Share'] }
    end
    # Return an error if `Share` option has been set but no matches were found
    print_error("No shares match #{datastore['Share']}") if datastore['Share'] && shares.empty?

    os_info = get_os_info(ip)
    print_status(os_info) if os_info

    if shares.empty?
      print_status('No shares available')
    else
      shares.each do |share|
        print_good("#{share[:name]} - (#{share[:type]}) #{share[:comment]}")
      end

      # Map RubySMB shares to the same data format as it was with Rex SMB
      report_shares = shares.map { |share| [share[:name], share[:type], share[:comment]] }
      report_note(
        host: ip,
        proto: 'tcp',
        port: rport,
        type: 'smb.shares',
        data: { shares: report_shares },
        update: :unique_data
      )

      get_files_info(ip, shares) if datastore['SpiderShares']
    end

    shares
  end
end
