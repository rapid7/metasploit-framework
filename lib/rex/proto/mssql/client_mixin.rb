require 'rex/proto/ms_tds'

module Rex
module Proto
module MSSQL
# A base mixin of useful mssql methods for parsing structures etc
module ClientMixin
  include Msf::Module::UI::Message
  include Rex::Proto::MsTds
  extend Forwardable
  def_delegators :@framework_module, :print_prefix, :print_status, :print_error, :print_good, :print_warning, :print_line
  # Encryption
  ENCRYPT_OFF     = 0x00 #Encryption is available but off.
  ENCRYPT_ON      = 0x01 #Encryption is available and on.
  ENCRYPT_NOT_SUP = 0x02 #Encryption is not available.
  ENCRYPT_REQ     = 0x03 #Encryption is required.

  # Packet Type
  TYPE_SQL_BATCH                   = 1  # (Client) SQL command
  TYPE_PRE_TDS7_LOGIN              = 2  # (Client) Pre-login with version < 7 (unused)
  TYPE_RPC                         = 3  # (Client) RPC
  TYPE_TABLE_RESPONSE              = 4  # (Server)  Pre-Login Response ,Login Response, Row Data, Return Status, Return Parameters,
  # Request Completion, Error and Info Messages, Attention Acknowledgement
  TYPE_ATTENTION_SIGNAL            = 6  # (Client) Attention
  TYPE_BULK_LOAD                   = 7  # (Client) SQL Command with binary data
  TYPE_TRANSACTION_MANAGER_REQUEST = 14 # (Client) Transaction request manager
  TYPE_TDS7_LOGIN                  = 16 # (Client) Login
  TYPE_SSPI_MESSAGE                = 17 # (Client) Login
  TYPE_PRE_LOGIN_MESSAGE           = 18 # (Client) pre-login with version > 7

  # Status
  STATUS_NORMAL                  = MsTdsStatus::NORMAL
  STATUS_END_OF_MESSAGE          = MsTdsStatus::END_OF_MESSAGE
  STATUS_IGNORE_EVENT            = MsTdsStatus::IGNORE_EVENT
  STATUS_RESETCONNECTION         = MsTdsStatus::RESETCONNECTION
  STATUS_RESETCONNECTIONSKIPTRAN = MsTdsStatus::RESECCONNECTIONTRAN

  # Mappings for ENVCHANGE types
  # See the TDS Specification here: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/2b3eb7e5-d43d-4d1b-bf4d-76b9e3afc791
  module ENVCHANGE
    DATABASE = 1
    LANGUAGE = 2
    CHARACTER_SET = 3
    PACKET_SIZE = 4
    UNICODE_LOCAL_ID = 5
    UNICODE_COMPARISON_FLAGS = 6
    SQL_COLLATION = 7
    BEGIN_TRANSACTION = 8
    COMMIT_TRANSACTION = 9
    ROLLBACK_TRANSACTION = 10
    ENLIST_DTC_TRANSACTION = 11
    DEFECT_TRANSACTION = 12
    REAL_TIME_LOG_SHIPPING = 13
    PROMOTE_TRANSACTION = 15
    TRANSACTION_MANAGER_ADDRESS = 16
    TRANSACTION_ENDED = 17
    COMPLETION_ACKNOWLEDGEMENT = 18
    NAME_OF_USER_INSTANCE = 19
    ROUTING_INFORMATION = 20
  end

  def mssql_print_reply(info)
    print_status("SQL Query: #{info[:sql]}")

    if info[:done] && info[:done][:rows].to_i > 0
      print_status("Row Count: #{info[:done][:rows]} (Status: #{info[:done][:status]} Command: #{info[:done][:cmd]})")
    end

    if info[:errors] && !info[:errors].empty?
      info[:errors].each do |err|
        print_error(err)
      end
    end

    if info[:rows] && !info[:rows].empty?

      tbl = Rex::Text::Table.new(
        'Indent'    => 1,
        'Header'    => "Response",
        'Columns'   => info[:colnames],
        'SortIndex' => -1
      )

      info[:rows].each do |row|
        tbl << row.map{ |x| x.nil? ? 'nil' : x }
      end

      print_line(tbl.to_s)
    end
  end

  def mssql_prelogin_packet
    pkt_data_token = ""
    pkt_data = ""

    pkt_hdr = MsTdsHeader.new(
      packet_type: MsTdsType::PRE_LOGIN_MESSAGE
    )

    version = [0x55010008, 0x0000].pack("Vv")

    # if manually set, we will honour
    if tdsencryption == true
      encryption = ENCRYPT_ON
    else
      encryption = ENCRYPT_NOT_SUP
    end

    instoptdata = "MSSQLServer\0"

    threadid = "\0\0" + Rex::Text.rand_text(2)

    idx = 21 # size of pkt_data_token
    pkt_data_token << [
        0x00, # Token 0 type Version
        idx , # VersionOffset
        version.length, # VersionLength

        0x01, # Token 1 type Encryption
        idx = idx + version.length, # EncryptionOffset
        0x01, # EncryptionLength

        0x02, # Token 2 type InstOpt
        idx = idx + 1, # InstOptOffset
        instoptdata.length, # InstOptLength

        0x03, # Token 3 type Threadid
        idx + instoptdata.length, # ThreadIdOffset
        0x04, # ThreadIdLength

        0xFF
    ].pack('CnnCnnCnnCnnC')

    pkt_data << pkt_data_token
    pkt_data << version
    pkt_data << encryption
    pkt_data << instoptdata
    pkt_data << threadid

    pkt_hdr.packet_length += pkt_data.length

    pkt = pkt_hdr.to_binary_s + pkt_data
    pkt
  end

  def parse_prelogin_response(resp)
    data = {}
    # Guard against a missing or truncated response (e.g. a non-MSSQL service):
    # to_s on each slice turns an out-of-range nil slice into "" so unpack
    # returns nil instead of raising, rather than over-reading the buffer.
    return data unless resp.is_a?(String) && resp.length > 5 # minimum size for response specification

    version_index = resp.slice(1, 2).unpack('n')[0]

    major = resp.slice(version_index, 1).to_s.unpack('C')[0]
    minor = resp.slice(version_index + 1, 1).to_s.unpack('C')[0]
    build = resp.slice(version_index + 2, 2).to_s.unpack('n')[0]

    # A 6- or 7-byte body clears the length guard above but has no usable
    # encryption offset, so slice(6, 2) returns no short and enc_index is nil;
    # skip the read rather than calling slice(nil, 1), which raises.
    enc_index = resp.slice(6, 2).to_s.unpack('n')[0]
    data[:encryption] = resp.slice(enc_index, 1).to_s.unpack('C')[0] if enc_index

    if major && minor && build
      data[:version] = "#{major}.#{minor}.#{build}"
    end

    data
  end

  def mssql_send_recv(req, timeout=15, check_status = true)
    sock.put(req)

    # Read the 8 byte header to get the length and status
    # Read the length to get the data
    # If the status is 0, read another header and more data

    done = false
    resp = ""

    while(not done)
      head = sock.get_once(8, timeout)
      if !(head && head.length == 8)
        return false
      end

      # A genuine MSSQL server replies with a Tabular Result packet (type 0x04).
      # Any other packet type means this is not an MSSQL server (or the reply is
      # malformed), so bail out instead of parsing arbitrary bytes as TDS tokens.
      if head[0, 1].unpack('C')[0] != TYPE_TABLE_RESPONSE
        return false
      end

      # Is this the last buffer?
      if head[1, 1] == "\x01" || !check_status
        done = true
      end

      # Grab this block's length
      rlen = head[2, 2].unpack('n')[0] - 8

      while(rlen > 0)
        buff = sock.get_once(rlen, timeout)
        # Bail out on EOF (nil) or a read that returns no bytes. Without the
        # empty? check, rlen would never decrease and the loop would spin at
        # 100% CPU on a half-closed or garbage connection.
        return false if buff.nil? || buff.empty?
        resp << buff
        rlen -= buff.length
      end
    end

    # a header without a body is not a reply either
    resp.empty? ? false : resp
  end

  def mssql_xpcmdshell(cmd, doprint=false, opts={})
    force_enable = false
    begin
      res = query("EXEC master..xp_cmdshell '#{cmd}'", false, opts)
      if res[:errors] && !res[:errors].empty?
        if res[:errors].join =~ /xp_cmdshell/
          if force_enable
            print_error("The xp_cmdshell procedure is not available and could not be enabled")
            raise RuntimeError, "Failed to execute command"
          else
            print_status("The server may have xp_cmdshell disabled, trying to enable it...")
            query(mssql_xpcmdshell_enable())
            raise RuntimeError, "xp_cmdshell disabled"
          end
        end
      end

      mssql_print_reply(res) if doprint

      return res

    rescue RuntimeError => e
      if e.to_s =~ /xp_cmdshell disabled/
        force_enable = true
        retry
      end
      raise e
    end
  end
  #
  # Parse a raw TDS reply from the server
  #
  def mssql_parse_tds_reply(data, info)
    info[:errors] ||= []
    info[:colinfos] ||= []
    info[:colnames] ||= []

    # Parse out the columns
    cols = data.slice!(0, 2).unpack('v')[0]
    0.upto(cols-1) do |col_idx|
      col = {}
      info[:colinfos][col_idx] = col

      col[:utype] = data.slice!(0, 2).unpack('v')[0]
      col[:flags] = data.slice!(0, 2).unpack('v')[0]
      col[:type]  = data.slice!(0, 1).unpack('C')[0]
      case col[:type]
      when 48
        col[:id] = :tinyint

      when 52
        col[:id] = :smallint

      when 56
        col[:id] = :rawint

      when 61
        col[:id] = :datetime

      when 34
        col[:id]            = :image
        col[:max_size]      = data.slice!(0, 4).unpack('V')[0]
        col[:value_length]  = data.slice!(0, 2).unpack('v')[0]
        col[:value]         = data.slice!(0, col[:value_length]  * 2).gsub("\x00", '')

      when 109
        col[:id] = :float
        col[:value_length] = data.slice!(0, 1).unpack('C')[0]

      when 108
        col[:id] = :numeric
        col[:value_length] = data.slice!(0, 1).unpack('C')[0]
        col[:precision] = data.slice!(0, 1).unpack('C')[0]
        col[:scale] = data.slice!(0, 1).unpack('C')[0]

      when 60
        col[:id] = :money

      when 110
        col[:value_length] = data.slice!(0, 1).unpack('C')[0]
        case col[:value_length]
        when 8
          col[:id] = :money
        when 4
          col[:id] = :smallmoney
        else
          col[:id] = :unknown
        end

      when 111
        col[:value_length] = data.slice!(0, 1).unpack('C')[0]
        case col[:value_length]
        when 4
          col[:id] = :smalldatetime
        when 8
          col[:id] = :datetime
        else
          col[:id] = :unknown
        end

      when 122
        col[:id] = :smallmoney

      when 59
        col[:id] = :float

      when 58
        col[:id] = :smalldatetime

      when 36
        col[:id] = :guid
        col[:value_length] = data.slice!(0, 1).unpack('C')[0]

      when 38
        col[:id] = :int
        col[:int_size] = data.slice!(0, 1).unpack('C')[0]

      when 50
        col[:id] = :bit

      when 99
        col[:id] = :ntext
        col[:max_size] = data.slice!(0, 4).unpack('V')[0]
        col[:codepage] = data.slice!(0, 2).unpack('v')[0]
        col[:cflags] = data.slice!(0, 2).unpack('v')[0]
        col[:charset_id] =  data.slice!(0, 1).unpack('C')[0]
        col[:namelen] = data.slice!(0, 1).unpack('C')[0]
        col[:table_name] = data.slice!(0, (col[:namelen] * 2) + 1).gsub("\x00", '')

      when 104
        col[:id] = :bitn
        col[:int_size] = data.slice!(0, 1).unpack('C')[0]

      when 127
        col[:id] = :bigint

      when 165
        col[:id] = :hex
        col[:max_size] = data.slice!(0, 2).unpack('v')[0]

      when 173
        col[:id] = :hex # binary(2)
        col[:max_size] = data.slice!(0, 2).unpack('v')[0]

      when 231, 175, 167, 239
        col[:id] = :string
        col[:max_size] = data.slice!(0, 2).unpack('v')[0]
        col[:codepage] = data.slice!(0, 2).unpack('v')[0]
        col[:cflags] = data.slice!(0, 2).unpack('v')[0]
        col[:charset_id] =  data.slice!(0, 1).unpack('C')[0]

      else
        col[:id] = :unknown

        # See https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/ce3183a6-9d89-47e8-a02f-de5a1a1303de for details about column types
        info[:errors] << "Unsupported column type: #{col[:type]}. "
        return info
      end

      col[:msg_len] = data.slice!(0, 1).unpack('C')[0]

      if col[:msg_len] && col[:msg_len] > 0
        col[:name] = data.slice!(0, col[:msg_len] * 2).gsub("\x00", '')
      end
      info[:colnames] << (col[:name] || 'NULL')
    end
  end

  #
  # Parse individual tokens from a TDS reply
  #
  def mssql_parse_reply(data, info=nil)
    info ||= {}
    info[:errors] = []
    # mssql_send_recv returns false for an empty or rejected (non-0x04) reply.
    # Hand callers an explicit failure hash rather than nil, which login and
    # query consumers would dereference and raise on.
    unless data
      info[:errors] << 'MSSQL reply was empty or not a Tabular Result packet'
      info[:no_reply] = true
      return info
    end
    states = []
    until data.empty? || info[:errors].any?
      token = data.slice!(0, 1).unpack('C')[0]
      case token
      when 0x81
        states << :mssql_parse_tds_reply
        mssql_parse_tds_reply(data, info)
      when 0xd1
        states << :mssql_parse_tds_row
        mssql_parse_tds_row(data, info)
      when 0xe3
        states << :mssql_parse_env
        mssql_parse_env(data, info)
      when 0x79
        states << :mssql_parse_ret
        mssql_parse_ret(data, info)
      when 0xfd, 0xfe, 0xff
        states << :mssql_parse_done
        mssql_parse_done(data, info)
      when 0xad
        states << :mssql_parse_login_ack
        mssql_parse_login_ack(data, info)
      when 0xab
        states << :mssql_parse_info
        mssql_parse_info(data, info)
      when 0xa9
        states << :mssql_parse_order
        mssql_parse_order(data, info)
      when 0xd2
        states << :mssql_parse_nbcrow
        mssql_parse_nbcrow(data, info)
      when 0xaa
        states << :mssql_parse_error
        mssql_parse_error(data, info)
      when nil
        break
      else
        info[:errors] << "unsupported token: #{token}. Previous states: #{states}"
        break
      end
    end
    info
  end

  #
  # Parse a single row of a TDS reply
  #
  def mssql_parse_tds_row(data, info)
    info[:rows] ||= []
    # A ROW token (0xD1) must be preceded by column metadata (COLMETADATA,
    # 0x81) to know the row layout. Without it we cannot size the row, so the
    # body would be left unconsumed and the dispatcher would read row bytes as
    # fresh tokens - a crafted reply could smuggle a fake LOGINACK that way.
    # Record an error and stop parsing instead (also avoids a nil.each crash).
    if info[:colinfos].nil? || info[:colinfos].empty?
      info[:errors] ||= []
      info[:errors] << 'MSSQL ROW token received before column metadata'
      return info
    end
    row = []

    info[:colinfos].each do |col|

      if(data.length == 0)
        row << "<EMPTY>"
        next
      end

      case col[:id]
      when :hex
        len = data.slice!(0, 2).unpack('v')[0]
        if len == 65535
          row << nil
        elsif len > 0
          row << data.slice!(0, len).unpack("H*")[0]
        else
          row << ''
        end

      when :guid
        read_length = data.slice!(0, 1).unpack1('C')
        if read_length == 0
          row << nil
        else
          row << Rex::Text.to_guid(data.slice!(0, read_length))
        end

      when :string
        len = data.slice!(0, 2).unpack('v')[0]
        if len == 65535
          row << nil
        elsif len > 0
          row << data.slice!(0, len).gsub("\x00", '')
        else
          row << ''
        end

      when :ntext
        str = nil
        ptrlen = data.slice!(0, 1).unpack("C")[0]
        ptr = data.slice!(0, ptrlen)
        unless ptrlen == 0
          timestamp = data.slice!(0, 8)
          datalen = data.slice!(0, 4).unpack("V")[0]
          if datalen > 0 && datalen < 65535
            str = data.slice!(0, datalen).gsub("\x00", '')
          else
            str = ''
          end
        end
        row << str

      when :float
        datalen = data.slice!(0, 1).unpack('C')[0]
        case datalen
        when 8
          row << data.slice!(0, datalen).unpack('E')[0]
        when 4
          row << data.slice!(0, datalen).unpack('e')[0]
        else
          row << nil
        end

      when :numeric
        varlen = data.slice!(0, 1).unpack('C')[0]
        if varlen == 0
          row << nil
        else
          sign = data.slice!(0, 1).unpack('C')[0]
          raw = data.slice!(0, varlen - 1)
          value = ''

          case varlen
          when 5
            value = raw.unpack('L')[0]/(10**col[:scale]).to_f
          when 9
            value = raw.unpack('Q')[0]/(10**col[:scale]).to_f
          when 13
            chunks = raw.unpack('L3')
            value = chunks[2] << 64 | chunks[1] << 32 | chunks[0]
            value /= (10**col[:scale]).to_f
          when 17
            chunks = raw.unpack('L4')
            value = chunks[3] << 96 | chunks[2] << 64 | chunks[1] << 32 | chunks[0]
            value /= (10**col[:scale]).to_f
          end
          case sign
          when 1
            row << value
          when 0
            row << value * -1
          end
        end

      when :money
        datalen = data.slice!(0, 1).unpack('C')[0]
        if datalen == 0
          row << nil
        else
          raw = data.slice!(0, datalen)
          rev = raw.slice(4, 4) << raw.slice(0, 4)
          row << rev.unpack('q')[0]/10000.0
        end

      when :smallmoney
        datalen = data.slice!(0, 1).unpack('C')[0]
        if datalen == 0
          row << nil
        else
          row << data.slice!(0, datalen).unpack('l')[0] / 10000.0
        end

      when :smalldatetime
        datalen = data.slice!(0, 1).unpack('C')[0]
        if datalen == 0
          row << nil
        else
          days = data.slice!(0, 2).unpack('S')[0]
          minutes = data.slice!(0, 2).unpack('S')[0] / 1440.0
          row << DateTime.new(1900, 1, 1) + days + minutes
        end

      when :datetime
        datalen = data.slice!(0, 1).unpack('C')[0]
        if datalen == 0
          row << nil
        else
          days = data.slice!(0, 4).unpack('l')[0]
          minutes = data.slice!(0, 4).unpack('l')[0] / 1440.0
          row << DateTime.new(1900, 1, 1) + days + minutes
        end

      when :rawint
        row << data.slice!(0, 4).unpack('V')[0]

      when :bigint
        row << data.slice!(0, 8).unpack("H*")[0]

      when :smallint
        row << data.slice!(0, 2).unpack("v")[0]

      when :smallint3
        row << [data.slice!(0, 3)].pack("Z4").unpack("V")[0]

      when :tinyint
        row << data.slice!(0, 1).unpack("C")[0]

      when :bitn
        has_value = data.slice!(0, 1).unpack("C")[0]
        if has_value == 0
          row << nil
        else
          row << data.slice!(0, 1).unpack("C")[0]
        end

      when :bit
        row << data.slice!(0, 1).unpack("C")[0]

      when :image
        str = ''
        len = data.slice!(0, 1).unpack('C')[0]
        str = data.slice!(0, len) if len && len > 0
        row << str.unpack("H*")[0]

      when :int
        len = data.slice!(0, 1).unpack("C")[0]

        case len
        when 0, 255
          row << nil
        when 1
          row << data.slice!(0, 1).unpack("C")[0]
        when 2
          row << data.slice!(0, 2).unpack('v')[0]
        when 4
          row << data.slice!(0, 4).unpack('V')[0]
        when 5
          row << data.slice!(0, 5).unpack('V')[0] # XXX: missing high byte
        when 8
          row << data.slice!(0, 8).unpack('VV')[0] # XXX: missing high dword
        else
          info[:errors] << "invalid integer size: #{len} #{data[0, 16].unpack("H*")[0]}"
          data.slice!(0, len)
        end
      else
        info[:errors] << "unknown column type: #{col.inspect}"
      end
    end

    info[:rows] << row
    info
  end

  #
  # Parse a "ret" TDS token
  #
  def mssql_parse_ret(data, info)
    ret = data.slice!(0, 4).unpack('N')[0]
    info[:ret] = ret
    info
  end

  #
  # Parse a "done" TDS token
  #
  def mssql_parse_done(data, info)
    status, cmd, rows = data.slice!(0, 8).unpack('vvV')
    info[:done] = { :status => status, :cmd => cmd, :rows => rows }
    info
  end

  #
  # Parse an "error" TDS token
  #
  def mssql_parse_error(data, info)
    len  = data.slice!(0, 2).unpack('v')[0]
    buff = data.slice!(0, len)

    errno, state, sev, elen = buff.slice!(0, 8).unpack('VCCv')
    emsg = buff.slice!(0, elen * 2)
    emsg.gsub!("\x00", '')

    info[:errors] << "SQL Server Error ##{errno} (State:#{state} Severity:#{sev}): #{emsg}"
    info
  end

  #
  # Parse an "environment change" TDS token
  #
  def mssql_parse_env(data, info)
    len  = data.slice!(0, 2).unpack('v')[0]
    buff = data.slice!(0, len)
    type = buff.slice!(0, 1).unpack('C')[0]

    nval = ''
    nlen = buff.slice!(0, 1).unpack('C')[0] || 0
    nval = buff.slice!(0, nlen * 2).gsub("\x00", '') if nlen > 0

    oval = ''
    olen = buff.slice!(0, 1).unpack('C')[0] || 0
    oval = buff.slice!(0, olen * 2).gsub("\x00", '') if olen > 0

    info[:envs] ||= []
    info[:envs] << { :type => type, :old => oval, :new => nval }

    self.current_database = nval if type == ENVCHANGE::DATABASE

    info
  end

  #
  # Parse an "information" TDS token
  #
  def mssql_parse_info(data, info)
    len  = data.slice!(0, 2).unpack('v')[0]
    buff = data.slice!(0, len)

    errno, state, sev, elen = buff.slice!(0, 8).unpack('VCCv')
    emsg = buff.slice!(0, elen * 2)
    emsg.gsub!("\x00", '')

    info[:infos] ||= []
    info[:infos] << "SQL Server Info ##{errno} (State:#{state} Severity:#{sev}): #{emsg}"
    info
  end

  #
  # Parse a "login ack" TDS token
  #
  # A LOGINACK token (0xAD) is only honoured when it is structurally valid, so
  # that a non-MSSQL service (or random bytes) that happens to contain a 0xAD
  # byte is not mistaken for a successful login. See the token definition at
  # https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/490e563d-cc6e-4c86-bb95-ef0186b98032
  def mssql_parse_login_ack(data, info)
    info[:errors] ||= []
    len = data.slice!(0, 2).unpack('v')[0]

    # Token body: Interface (1) + TDSVersion (4) + ProgName B_VARCHAR
    # (1 length byte + N*2) + ProgVersion (4) => at least 10 bytes, and the
    # advertised length must actually be present in the buffer.
    if len.nil? || len < 10 || data.length < len
      info[:errors] << 'Invalid MSSQL LOGINACK token: bad length'
      return info
    end

    buff = data.slice!(0, len)
    interface = buff.slice!(0, 1).unpack('C')[0]
    _tds_version = buff.slice!(0, 4)
    prog_name_len = buff.slice!(0, 1).unpack('C')[0]

    # Interface must be SQL_DFLT (0) or SQL_TSQL (1); the program name
    # (B_VARCHAR, UCS-2) plus the 4-byte ProgVersion must fit in the token.
    if interface.nil? || interface > 1 || prog_name_len.nil? || buff.length < (prog_name_len * 2) + 4
      info[:errors] << 'Invalid MSSQL LOGINACK token: malformed structure'
      return info
    end

    info[:login_ack] = true
    info
  end

  #
  # Parse an ORDER token (0xA9)
  # Sent when an ORDER BY clause is executed. Contains column ordinals.
  # See: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/252759be-9d74-4435-809d-d55dd860ea78
  #
  def mssql_parse_order(data, info)
    # Length is a USHORT indicating the byte length of the ColNum list
    len = data.slice!(0, 2).unpack('v')[0]
    # Skip the column ordinal data (each is a USHORT)
    data.slice!(0, len) if len && len > 0
    info
  end

  #
  # Parse a "NBCROW" (Null Bitmap Compressed Row) TDS token
  # This token is used in SQL Server 2019+ for compressed row data
  # See: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/7e12206c-0e1b-4c8c-b2e5-2ad8b0e3b9b0
  #
  def mssql_parse_nbcrow(data, info)
    # Attempt to parse NBCROW token with fallback to TDS row parsing
    # This fixes the "unsupported token: 169" error with SQL Server 2022
    begin
      return mssql_parse_nbcrow_internal(data, info)
    rescue StandardError => e
      info[:errors] ||= []
      info[:errors] << "NBCROW parsing failed, using TDS fallback: #{e.message}"
      return mssql_parse_tds_row(data, info)
    end
  end

  #
  # Internal NBCROW parsing implementation
  # Separated to allow fallback mechanism in main method
  #
  def mssql_parse_nbcrow_internal(data, info)
    info[:rows] ||= []

    return info if info[:colinfos].nil? || info[:colinfos].empty?
    return info if data.length == 0

    # Read the null bitmap length
    null_bitmap_len = (info[:colinfos].length + 7) / 8

    # Check if we have enough data for the null bitmap
    if data.length < null_bitmap_len
      # Fallback to regular TDS row parsing
      return mssql_parse_tds_row(data, info)
    end

    null_bitmap = data.slice!(0, null_bitmap_len).unpack('C*')

    row = []
    info[:colinfos].each_with_index do |col, col_idx|
      # Check if this column is null using the null bitmap
      byte_idx = col_idx / 8
      bit_idx = col_idx % 8

      # Ensure we don't access beyond the bitmap array
      if byte_idx >= null_bitmap.length
        info[:errors] ||= []
        info[:errors] << "NBCROW null bitmap index out of bounds: #{byte_idx} >= #{null_bitmap.length}"
        return info
      end

      is_null = (null_bitmap[byte_idx] & (1 << bit_idx)) != 0

      if is_null
        row << nil
        next
      end

      # Check if we have enough data remaining for column parsing
      if data.length == 0
        info[:errors] ||= []
        info[:errors] << "Insufficient data remaining for NBCROW column #{col_idx} (#{col[:id]})"
        return info
      end

      # Parse the column data based on type (similar to mssql_parse_tds_row)
      case col[:id]
      when :hex
        return info if data.length < 2
        str = ""
        len = data.slice!(0, 2).unpack('v')[0]
        if len > 0 && len < 65535 && data.length >= len
          str << data.slice!(0, len)
        end
        row << str.unpack("H*")[0]

      when :guid
        return info if data.length < 1
        read_length = data.slice!(0, 1).unpack1('C')
        if read_length == 0
          row << nil
        elsif data.length >= read_length
          row << Rex::Text.to_guid(data.slice!(0, read_length))
        else
          return info
        end

      when :string
        return info if data.length < 2
        str = ""
        len = data.slice!(0, 2).unpack('v')[0]
        if len > 0 && len < 65535 && data.length >= len
          str << data.slice!(0, len)
        end
        row << str.gsub("\x00", '')

      when :ntext
        str = nil
        ptrlen = data.slice!(0, 1).unpack("C")[0]
        ptr = data.slice!(0, ptrlen)
        unless ptrlen == 0
          timestamp = data.slice!(0, 8)
          datalen = data.slice!(0, 4).unpack("V")[0]
          if datalen > 0 && datalen < 65535
            str = data.slice!(0, datalen).gsub("\x00", '')
          else
            str = ''
          end
        end
        row << str

      when :float
        datalen = data.slice!(0, 1).unpack('C')[0]
        case datalen
        when 8
          row << data.slice!(0, datalen).unpack('E')[0]
        when 4
          row << data.slice!(0, datalen).unpack('e')[0]
        else
          row << nil
        end

      when :numeric
        varlen = data.slice!(0, 1).unpack('C')[0]
        if varlen == 0
          row << nil
        else
          sign = data.slice!(0, 1).unpack('C')[0]
          raw = data.slice!(0, varlen - 1)
          value = ''

          case varlen
          when 5
            value = raw.unpack('L')[0]/(10**col[:scale]).to_f
          when 9
            value = raw.unpack('Q')[0]/(10**col[:scale]).to_f
          when 13
            chunks = raw.unpack('L3')
            value = chunks[2] << 64 | chunks[1] << 32 | chunks[0]
            value /= (10**col[:scale]).to_f
          when 17
            chunks = raw.unpack('L4')
            value = chunks[3] << 96 | chunks[2] << 64 | chunks[1] << 32 | chunks[0]
            value /= (10**col[:scale]).to_f
          end
          case sign
          when 1
            row << value
          when 0
            row << value * -1
          end
        end

      when :money
        datalen = data.slice!(0, 1).unpack('C')[0]
        if datalen == 0
          row << nil
        else
          raw = data.slice!(0, datalen)
          rev = raw.slice(4, 4) << raw.slice(0, 4)
          row << rev.unpack('q')[0]/10000.0
        end

      when :smallmoney
        datalen = data.slice!(0, 1).unpack('C')[0]
        if datalen == 0
          row << nil
        else
          row << data.slice!(0, datalen).unpack('l')[0] / 10000.0
        end

      when :smalldatetime
        datalen = data.slice!(0, 1).unpack('C')[0]
        if datalen == 0
          row << nil
        else
          days = data.slice!(0, 2).unpack('S')[0]
          minutes = data.slice!(0, 2).unpack('S')[0] / 1440.0
          row << DateTime.new(1900, 1, 1) + days + minutes
        end

      when :datetime
        datalen = data.slice!(0, 1).unpack('C')[0]
        if datalen == 0
          row << nil
        else
          days = data.slice!(0, 4).unpack('l')[0]
          minutes = data.slice!(0, 4).unpack('l')[0] / 1440.0
          row << DateTime.new(1900, 1, 1) + days + minutes
        end

      when :rawint
        row << data.slice!(0, 4).unpack('V')[0]

      when :bigint
        row << data.slice!(0, 8).unpack("H*")[0]

      when :smallint
        row << data.slice!(0, 2).unpack("v")[0]

      when :smallint3
        row << [data.slice!(0, 3)].pack("Z4").unpack("V")[0]

      when :tinyint
        row << data.slice!(0, 1).unpack("C")[0]

      when :bitn
        has_value = data.slice!(0, 1).unpack("C")[0]
        if has_value == 0
          row << nil
        else
          row << data.slice!(0, 1).unpack("C")[0]
        end

      when :bit
        row << data.slice!(0, 1).unpack("C")[0]

      when :image
        str = ''
        len = data.slice!(0, 1).unpack('C')[0]
        str = data.slice!(0, len) if len && len > 0
        row << str.unpack("H*")[0]

      when :int
        len = data.slice!(0, 1).unpack("C")[0]

        case len
        when 0, 255
          row << nil
        when 1
          row << data.slice!(0, 1).unpack("C")[0]
        when 2
          row << data.slice!(0, 2).unpack('v')[0]
        when 4
          row << data.slice!(0, 4).unpack('V')[0]
        when 5
          row << data.slice!(0, 5).unpack('V')[0] # XXX: missing high byte
        when 8
          row << data.slice!(0, 8).unpack('VV')[0] # XXX: missing high dword
        else
          info[:errors] << "invalid integer size: #{len} #{data[0, 16].unpack("H*")[0]}"
          data.slice!(0, len)
        end
      else
        info[:errors] << "unknown column type: #{col.inspect}"
      end
    end

    info[:rows] << row
    info
  end

end
end
end
end
