# frozen_string_literal: true

require 'openssl'
require 'timeout'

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

      deadline = monotonic_now + timeout
      initial = read_fragment(sock, MAX_TSH_SEGMENT_LENGTH, deadline)
      return nil if initial.nil? || initial.empty?

      data = initial.dup.b
      return nil unless read_until_bytes(sock, data, 8, deadline)
      return nil unless data.start_with?('TSH')

      segm_len = data[4, 4].unpack1('N')
      return nil if segm_len < MIN_TSH_SEGMENT_LENGTH || segm_len > MAX_TSH_SEGMENT_LENGTH
      return nil unless read_until_bytes(sock, data, segm_len, deadline)

      data[0, segm_len]
    rescue EOFError, ::Timeout::Error
      nil
    end

    private

    def monotonic_now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    def read_until_bytes(sock, data, target_len, deadline)
      while data.bytesize < target_len
        chunk = read_fragment(sock, MAX_TSH_SEGMENT_LENGTH - data.bytesize, deadline)
        return false if chunk.nil? || chunk.empty?

        data << chunk.b
      end
      true
    end

    def read_fragment(sock, max_bytes, deadline)
      return nil if max_bytes <= 0

      buffered = read_ssl_pending(sock, max_bytes)
      return buffered if buffered

      remaining = deadline - monotonic_now
      return nil if remaining <= 0

      ::Timeout.timeout(remaining) { sock.get_once(-1, remaining) }
    end

    def read_ssl_pending(sock, max_bytes)
      ssl = sock.respond_to?(:sslsock) ? sock.sslsock : sock
      return nil unless ssl.respond_to?(:pending)

      pending = ssl.pending
      return nil unless pending.is_a?(Integer) && pending > 0

      ssl.read_nonblock([pending, max_bytes].min)
    rescue IO::WaitReadable, OpenSSL::SSL::SSLError
      nil
    end
  end
end
