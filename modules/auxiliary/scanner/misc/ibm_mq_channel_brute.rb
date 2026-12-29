##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
##

class MetasploitModule < Msf::Auxiliary

  include Msf::Exploit::Remote::Tcp
  include Msf::Auxiliary::Scanner
  include Msf::Auxiliary::Report

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'IBM WebSphere MQ Channel Name Bruteforce',
        'Description' => 'This module uses a dictionary to bruteforce MQ channel names. For all identified channels it also returns if SSL is used and whether it is a server-connection channel.',
        'Author' => [
          'Petros Koutroumpis' # Original module implementation
        ],
        'License' => MSF_LICENSE,
        'DefaultOptions' => { 'RPORT' => 1414 },
        'Notes' => {
          'Stability' => [CRASH_SAFE],
          'SideEffects' => [IOC_IN_LOGS],
          'Reliability' => []
        }
      )
    )
    register_options([
      OptInt.new('TIMEOUT', [true, 'The socket connect timeout in seconds', 10]),
      OptInt.new('CONCURRENCY', [true, 'The number of concurrent channel names to check', 10]),
      OptPath.new('CHANNELS_FILE', [true, 'The file that contains a list of channel names'])
    ])
  end

  def create_packet(chan)
    packet = "\x54\x53\x48\x20"+	# StructID
             "\x00\x00\x01\x0c"+	# MQSegmLen
             "\x02" +			 	# Byte Order
             "\x01" +			 	# SegmType
             "\x01" +				# CtlFlag1
             "\x00" +				# CtlFlag2
             "\x00\x00\x00\x00\x00\x00\x00\x00"+	# LUWIdent
             "\x22\x02\x00\x00"+	# Encoding
             "\xb5\x01" +			# CCSID
             "\x00\x00" +			# Reserved
             "\x49\x44\x20\x20" +	# StructID
             "\x0d" +				# FAP Level
             "\x26" +				# CapFlag1 - Channel Type
             "\x00" +				# ECapFlag1
             "\x00" +				# IniErrFlg1
             "\x00\x00" +			# Reserved
             "\x32\x00" +			# MaxMsgBtch
             "\xec\x7f\x00\x00" +		# MaxTrSize
             "\x00\x00\x40\x00" +		# MaxMsgSize
             "\xff\xc9\x9a\x3b" + # SegWrapVal
             chan + # Channel name
             "\x20" +				# CapFlag2
             "\x20" +				# ECapFlag2
             "\x20\x20" +	# ccsid
             "QM1" + "\x20" * 45 +	# Queue Manager Name
             "\x20\x20\x20\x20" +	# HBInterval
             "\x20\x20" +	# EFLLength
             "\x20" +				# IniErrFlg2
             "\x20" +				# Reserved1
             "\x20\x20" +	# HdrCprLst
             "\x20\x20\x20\x20\x2c\x01\x00\x00"+ # MSGCprLst1
             "\x8a\x00\x00\x55\x00\xff\x00\xff"+ # MsgCprLst2
             "\xff\xff" +	# Reserved2
             "\xff\xff\xff\xff" +		# SSLKeyRst
             "\xff\xff\xff\xff" +		# ConvBySKt
             "\xff" +				# CapFlag3
             "\xff" +				# ECapFlag3
             "\xff\xff" +	# Reserved3
             "\x00\x00\x00\x00" +		# ProcessId
             "\x00\x00\x00\x00" +		# ThreadId
             "\x00\x00\x05\x00" +		# TraceId
             "\x00\x00\x10\x13\x00\x00" + 	# ProdId
             "\x01\x00\x00\x00\x01\x00" + 	# ProdId
             "MQMID" + "\x20" * 43 +	# MQM Id
             "\x20\x20\x20\x20\x20\x20\x20\x20"+ # Unknown
             "\x20\x20\x20\x20\x20\x20\x00\x00"+ # Unknown
             "\xff\xff\xff\xff\xff\xff\xff\xff"+ # Unknown
             "\xff\xff\xff\xff\xff\xff\xff\xff"+ # Unknown
             "\xff\xff\x00\x00\x00\x00\x00\x00"+ # Unknown
             "\x00\x00\x00\x00\x00\x00"	# Unknown
  end

  def run_host(_ip)
    @channels = []
    @unencrypted_mqi_channels = []
    begin
      channel_list
    rescue ::Msf::Auxiliary::Failed, ::Msf::Auxiliary::Scanner::AttemptFailed
      raise
    rescue ::Rex::ConnectionRefused => e
      print_error("Connection failed (#{e.message}): TCP port #{rport} is closed or not listening.")
      fail_with(Failure::Unreachable, 'TCP Port closed.')
    rescue ::Rex::ConnectionError, ::IOError, ::Timeout::Error, Errno::ECONNRESET => e
      print_error("Connection failed (#{e.message}): Check target reachability and TIMEOUT (#{datastore['TIMEOUT']}s).")
      fail_with(Failure::Unreachable, 'Connection Failed.')
    rescue StandardError => e
      elog('Error running IBM MQ channel bruteforce', error: e)
      fail_with(Failure::Unknown, e.message)
    end
    if @channels.empty?
      print_status('No channels found.')
    else
      print_good("Channels found: #{@channels}")
      print_good("Unencrypted MQI Channels found: #{@unencrypted_mqi_channels}")
      report_service(host: rhost, port: rport, proto: 'tcp', name: 'ibm-mq')
      report_note(
        host: rhost,
        port: rport,
        type: 'mq.channels',
        data: {
          channels: @channels,
          unencrypted_mqi_channels: @unencrypted_mqi_channels
        }
      )
      print_line
    end
  end

  def channel_list
    channel_data = get_channel_names
    mutex = Mutex.new
    until channel_data.empty?
      threads = []
      1.upto(datastore['CONCURRENCY']) do
        this_channel = channel_data.shift
        next if this_channel.nil?

        if this_channel.length > 20
          print_error("Channel name '#{this_channel}' exceeds 20 characters. Skipping.")
          next
        end

        threads << framework.threads.spawn("Module(#{refname})-#{rhost}:#{rport}", false, this_channel) do |channel|
          s = nil
          begin
            vprint_status("Sending request for #{channel}...")
            chan = channel.ljust(20, "\x20")
            timeout = datastore['TIMEOUT'].to_i
            s = connect(false, { 'RPORT' => rport, 'RHOST' => rhost })
            s.put(create_packet(chan))
            data = read_tsh_segment(s, timeout)
            if data.nil?
              vprint_status("Incomplete or no TSH response received for #{channel}. Try increasing timeout.")
              next
            end

            status_code = data[-4..]
            next if status_code == "\x01\x00\x00\x00" # NO_CHANNEL code

            mutex.synchronize do
              if status_code == "\x18\x00\x00\x00" # CIPHER_SPEC code
                print_status("Found channel: #{channel}, IsEncrypted: True, IsMQI: N/A")
              elsif status_code == "\x02\x00\x00\x00" # CHANNEL_WRONG_TYPE code
                print_status("Found channel: #{channel}, IsEncrypted: False, IsMQI: False")
              else
                print_status("Found channel: #{channel}, IsEncrypted: False, IsMQI: True")
                @unencrypted_mqi_channels << channel
              end
              @channels << channel
            end
          ensure
            disconnect(s) if s
          end
        end
      end
      join_threads(threads)
    end
  end

  def read_tsh_segment(sock, timeout)
    return nil if timeout <= 0

    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
    return nil if remaining <= 0

    initial = sock.get_once(-1, remaining)
    return nil if initial.nil? || initial.empty?

    data = initial.dup
    return nil unless read_until_bytes(sock, data, 8, deadline)
    return nil unless data.start_with?('TSH')

    # MQ TSH header: 4-byte StructID ('TSH ') + 4-byte big-endian MQSegmLen (>= 28-byte header + 4-byte status/body)
    segm_len = data[4, 4].unpack1('N')
    return nil if segm_len < 32 || segm_len > 65_536
    return nil unless read_until_bytes(sock, data, segm_len, deadline)

    data[0, segm_len]
  rescue EOFError
    nil
  end

  def read_until_bytes(sock, data, target_len, deadline)
    while data.bytesize < target_len
      remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      return false if remaining <= 0

      chunk = sock.get_once(target_len - data.bytesize, remaining)
      return false if chunk.nil? || chunk.empty?

      data << chunk
    end
    true
  end

  def join_threads(threads)
    first_error = nil
    threads.each do |thr|
      thr.join
    rescue StandardError => e
      first_error ||= e
    end
    raise first_error if first_error
  end

  def get_channel_names
    path = datastore['CHANNELS_FILE']
    if @common.nil? || @common_file != path
      data = File.binread(path)
      @common = data.split(/\r?\n/).reject(&:empty?).uniq
      @common_file = path
    end
    @common.dup
  rescue Errno::ENOENT, Errno::EACCES => e
    fail_with(Failure::BadConfig, "Unable to read CHANNELS_FILE '#{path}': #{e.message}", abort: true)
  end

end
