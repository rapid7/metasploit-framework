# frozen_string_literal: true

require 'rex/proto/ms_nrtp/ms_nrtp_message'

# Bounded framing for MS-NRTP streams before decoding them with BinData.
# Callers own the connection, body-size policy and operation deadline.
# @see https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nrtp/750a0ae4-b3e7-4c0e-97b1-8b95cffd04c5
module Rex::Proto::MsNrtp::Stream
  MAX_NRTP_HEADER_LENGTH = 64 * 1024
  MAX_NRTP_HEADER_COUNT = 256

  # Read one header, leaving the body unread. Bound counted strings before
  # BinData allocates their declared lengths. Both fixed and chunked headers
  # can be framed; this method does not consume or decode a chunked body.
  # @param io [#read] a blocking byte stream; the caller must enforce a deadline
  # @return [Rex::Proto::MsNrtp::MsNrtpMessage] the decoded header
  # @raise [EOFError] if the header is truncated
  # @raise [RangeError] if the header size or entry count exceeds the limit
  # @raise [ArgumentError] if the signature or a header data type is invalid
  def read_nrtp_message(io)
    header = ''.b
    read_header = lambda do |length|
      if length > MAX_NRTP_HEADER_LENGTH - header.bytesize
        raise RangeError, "MS-NRTP header exceeds #{MAX_NRTP_HEADER_LENGTH} bytes"
      end

      bytes = read_exact(io, length)
      header << bytes
      bytes
    end

    prefix = read_header.call(10)
    raise ArgumentError, 'Invalid MS-NRTP protocol identifier' unless prefix.unpack1('V') == 0x54454e2e

    content_distribution = prefix.unpack('VCCvv').last
    read_header.call(4) if content_distribution.zero?

    header_count = 0
    loop do
      token = read_header.call(2).unpack1('v')
      break if token.zero?

      header_count += 1
      if header_count > MAX_NRTP_HEADER_COUNT
        raise RangeError, "MS-NRTP header count exceeds #{MAX_NRTP_HEADER_COUNT}"
      end

      case token
      when 1
        2.times { read_nrtp_counted_string(read_header) }
      when 2
        read_header.call(3)
      when 3, 4, 6
        read_header.call(1)
        read_nrtp_counted_string(read_header)
      when 5
        read_header.call(1)
      else
        data_type = read_header.call(1).unpack1('C')
        case data_type
        when 0
          nil
        when 1
          read_nrtp_counted_string(read_header)
        when 2, 3, 4
          read_header.call(1 << (data_type - 2))
        else
          raise ArgumentError, "Unsupported MS-NRTP header data type #{data_type}"
        end
      end
    end

    Rex::Proto::MsNrtp::MsNrtpMessage.read(header)
  end

  # Consume an encoded counted string through a bounded reader.
  # @param read_header [#call] a callable accepting the next byte count
  # @return [String] the counted string's encoded bytes
  # @raise [EOFError, RangeError] as reported by the reader
  def read_nrtp_counted_string(read_header)
    read_header.call(1)
    length = read_header.call(4).unpack1('V')
    read_header.call(length)
  end

  # Read the requested byte count, allowing short reads from the stream.
  # @param io [#read] a blocking byte stream
  # @param length [Integer] the nonnegative number of bytes to read
  # @return [String] exactly length bytes
  # @raise [EOFError] if the stream ends before all bytes arrive
  def read_exact(io, length)
    data = ''.b
    while data.bytesize < length
      chunk = io.read(length - data.bytesize)
      raise EOFError if chunk.nil? || chunk.empty?

      data << chunk
    end
    data
  end

  # Write through Rex's buffered socket API and reject incomplete writes.
  # @param io [#put] a Rex-compatible stream returning the byte count written
  # @param data [String] the bytes to send
  # @return [nil] when all bytes were written
  # @raise [IOError] if put reports a short write or no byte count
  def write_exact(io, data)
    written = io.put(data)
    return if written == data.bytesize

    raise IOError, "Short MS-NRTP write (#{written || 0} of #{data.bytesize} bytes)"
  end
end
