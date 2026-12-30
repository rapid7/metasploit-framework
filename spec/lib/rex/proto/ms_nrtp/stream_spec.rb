require 'spec_helper'
require 'stringio'
require 'rex/proto/ms_nrtp/stream'

RSpec.describe Rex::Proto::MsNrtp::Stream do
  subject(:stream) { Object.new.extend(described_class) }

  # Fixed-length Reply framing from MS-NRTP, with a three-byte body.
  let(:prefix) { '.NET'.b + [1, 0, 2, 0, 3].pack('CCvvV') }
  let(:terminator) { [0].pack('v') }

  describe '#read_nrtp_message' do
    it 'decodes the header without consuming the body' do
      io = StringIO.new(prefix + terminator + 'abc')
      stream.read_nrtp_message(io)
      expect(io.read).to eq('abc')
    end

    it 'round trips a reply header through the Framework serializer' do
      bytes = prefix + terminator
      expect(stream.read_nrtp_message(StringIO.new(bytes)).to_binary_s).to eq(bytes)
    end

    it 'accepts partial reads from a stream' do
      io = StringIO.new(prefix + terminator)
      allow(io).to(receive(:read).and_wrap_original { |original, length| original.call([length, 2].min) })
      expect(stream.read_nrtp_message(io).content_length.to_i).to eq(3)
    end

    it 'frames a chunked header without reading its body' do
      bytes = '.NET'.b + [1, 0, 2, 1].pack('CCvv') + terminator
      expect(stream.read_nrtp_message(StringIO.new(bytes)).content_length?).to be(false)
    end

    it 'rejects an invalid protocol signature' do
      bytes = 'BAD!' + prefix.byteslice(4..) + terminator
      expect { stream.read_nrtp_message(StringIO.new(bytes)) }.to raise_error(ArgumentError, /protocol identifier/)
    end

    it 'rejects an incomplete header' do
      expect { stream.read_nrtp_message(StringIO.new(prefix + "\x00")) }.to raise_error(EOFError)
    end

    it 'bounds a counted string before trying to read its declared bytes' do
      io = StringIO.new(prefix + [6, 1, 1, 0xffffffff].pack('vCCV'))
      expect { stream.read_nrtp_message(io) }.to raise_error(RangeError, /header exceeds/)
    end

    it 'accepts exactly 256 nonterminating headers' do
      bytes = prefix + ([5, 0].pack('vC') * 256) + terminator
      expect(stream.read_nrtp_message(StringIO.new(bytes)).headers.length).to eq(257)
    end

    it 'rejects a 257th nonterminating header' do
      bytes = prefix + ([5, 0].pack('vC') * 257) + terminator
      expect { stream.read_nrtp_message(StringIO.new(bytes)) }.to raise_error(RangeError, /header count/)
    end

    it 'accepts a complete header of exactly 64 KiB' do
      value = 'a' * 65_508
      custom = [1, 1, 0, 1, value.bytesize].pack('vCVCV') + value
      bytes = prefix + custom + terminator
      expect(stream.read_nrtp_message(StringIO.new(bytes)).to_binary_s).to eq(bytes)
    end

    it 'rejects a header whose terminator would exceed 64 KiB' do
      value = 'a' * 65_509
      custom = [1, 1, 0, 1, value.bytesize].pack('vCVCV') + value
      expect { stream.read_nrtp_message(StringIO.new(prefix + custom + terminator)) }.to raise_error(RangeError, /header exceeds/)
    end

    it 'handles a typed status code and content-type header' do
      status = [2, 2, 0].pack('vCv')
      content_type = 'application/octet-stream'
      content_header = [6, 1, 1, content_type.bytesize].pack('vCCV') + content_type
      bytes = prefix + status + content_header + terminator
      expect(stream.read_nrtp_message(StringIO.new(bytes)).to_binary_s).to eq(bytes)
    end

    it 'handles an unknown header with a 32-bit integer value' do
      bytes = prefix + [40, 4, 123].pack('vCl<') + terminator
      expect(stream.read_nrtp_message(StringIO.new(bytes)).to_binary_s).to eq(bytes)
    end

    it 'rejects an unsupported unknown-header data type' do
      bytes = prefix + [40, 5].pack('vC')
      expect { stream.read_nrtp_message(StringIO.new(bytes)) }.to raise_error(ArgumentError, /data type 5/)
    end
  end

  describe '#read_exact' do
    it 'returns binary bytes without changing their encoding' do
      expect(stream.read_exact(StringIO.new("\x00\xff".b), 2)).to eq("\x00\xff".b)
    end

    it 'does not consume the stream when zero bytes are requested' do
      io = StringIO.new('abc')
      stream.read_exact(io, 0)
      expect(io.pos).to eq(0)
    end

    it 'rejects a short stream instead of returning incomplete data' do
      expect { stream.read_exact(StringIO.new('ab'), 3) }.to raise_error(EOFError)
    end
  end

  describe '#write_exact' do
    let(:io) { double('Rex stream') }

    it 'accepts a complete write' do
      allow(io).to receive(:put).with('abc').and_return(3)
      expect(stream.write_exact(io, 'abc')).to be_nil
    end

    it 'rejects a short write' do
      allow(io).to receive(:put).with('abc').and_return(2)
      expect { stream.write_exact(io, 'abc') }.to raise_error(IOError, /2 of 3/)
    end

    it 'rejects a write that returns no byte count' do
      allow(io).to receive(:put).with('abc').and_return(nil)
      expect { stream.write_exact(io, 'abc') }.to raise_error(IOError, /0 of 3/)
    end
  end
end
