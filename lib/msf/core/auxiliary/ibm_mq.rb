# frozen_string_literal: true

module Msf
  ###
  #
  # Shared helpers for IBM MQ auxiliary scanner modules.
  #
  ###
  module Auxiliary::IbmMq
    # Minimum MQ Transmission Segment Header (28 bytes) plus 4-byte status/body.
    MIN_TSH_SEGMENT_LENGTH = 32
    # Maximum accepted TSH segment length to bound per-probe memory usage.
    MAX_TSH_SEGMENT_LENGTH = 65_536

    # Read and assemble a single complete IBM MQ Transmission Segment Header (TSH) frame.
    # Wire layout (big-endian): 4-byte StructId ('TSH ' / 'TSHM'), 4-byte MQSegmLen.
    #
    # @param sock [#get_once] Connected stream socket supporting timed reads.
    # @param timeout [Numeric] Overall deadline in seconds for the complete segment read.
    # @return [String, nil] Complete TSH segment bytes, or nil on timeout, EOF, or invalid header/length.
    def read_tsh_segment(sock, timeout)
      return nil if timeout <= 0

      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      return nil if remaining <= 0

      initial = sock.get_once(-1, remaining)
      return nil if initial.nil? || initial.empty?

      data = initial.dup.b
      return nil unless read_until_bytes(sock, data, 8, deadline)
      return nil unless data.start_with?('TSH')

      segm_len = data[4, 4].unpack1('N')
      return nil if segm_len < MIN_TSH_SEGMENT_LENGTH || segm_len > MAX_TSH_SEGMENT_LENGTH
      return nil unless read_until_bytes(sock, data, segm_len, deadline)

      data[0, segm_len]
    rescue EOFError
      nil
    end

    private

    def read_until_bytes(sock, data, target_len, deadline)
      while data.bytesize < target_len
        remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        return false if remaining <= 0

        chunk = sock.get_once(target_len - data.bytesize, remaining)
        return false if chunk.nil? || chunk.empty?

        data << chunk.b
      end
      true
    end
  end
end
