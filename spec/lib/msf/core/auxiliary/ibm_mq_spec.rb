require 'spec_helper'

RSpec.describe Msf::Auxiliary::IbmMq do
  subject(:reader) do
    klass = Class.new do
      include Msf::Auxiliary::IbmMq
    end
    klass.new
  end

  let(:sock) { double('Rex::Socket::Tcp') }

  describe '#read_tsh_segment' do
    it 'returns nil when timeout is non-positive' do
      expect(reader.read_tsh_segment(sock, 0)).to be_nil
    end

    it 'returns nil when initial read returns nil' do
      allow(sock).to receive(:get_once).with(-1, anything).and_return(nil)
      expect(reader.read_tsh_segment(sock, 5)).to be_nil
    end

    it 'returns nil when header is shorter than 8 bytes before stream ends' do
      allow(sock).to receive(:get_once).and_return('TSH ', nil)
      expect(reader.read_tsh_segment(sock, 5)).to be_nil
    end

    it 'returns nil when StructId does not start with TSH' do
      bad_header = +"HTTP\x00\x00\x00\x24" + ("\x00" * 28)
      allow(sock).to receive(:get_once).and_return(bad_header)
      expect(reader.read_tsh_segment(sock, 5)).to be_nil
    end

    it 'returns nil when declared MQSegmLen is smaller than 32 bytes' do
      short_len = +"TSH \x00\x00\x00\x1c" + ("\x00" * 20)
      allow(sock).to receive(:get_once).and_return(short_len)
      expect(reader.read_tsh_segment(sock, 5)).to be_nil
    end

    it 'returns nil when declared MQSegmLen exceeds 65536 bytes' do
      oversized = +"TSH \x00\x01\x00\x01" + ("\x00" * 32)
      allow(sock).to receive(:get_once).and_return(oversized)
      expect(reader.read_tsh_segment(sock, 5)).to be_nil
    end

    it 'returns nil when sock raises EOFError during a partial segment' do
      partial = +"TSH \x00\x00\x00\x24" + ("\x00" * 8)
      calls = 0
      allow(sock).to receive(:get_once) do
        calls += 1
        raise EOFError, 'EOF' if calls > 1

        partial
      end

      expect(reader.read_tsh_segment(sock, 5)).to be_nil
    end

    it 'returns nil when fragmented reads exhaust the single monotonic deadline' do
      clock_values = [100.0, 100.0, 100.06, 100.12, 100.18]
      allow(reader).to receive(:monotonic_now) { clock_values.shift || 100.25 }

      chunks = [+'TSH ', +"\x00\x00\x00\x24", +"\x00" * 10, +"\x00" * 18]
      allow(sock).to receive(:get_once) { chunks.shift }

      expect(reader.read_tsh_segment(sock, 0.15)).to be_nil
    end

    it 'passes remaining monotonic deadline to consecutive fragment reads' do
      clock_values = [100.0, 100.0, 100.06, 100.12]
      allow(reader).to receive(:monotonic_now) { clock_values.shift || 100.18 }

      timeouts_seen = []
      chunks = [+'TSH ', +"\x00\x00\x00\x24", +"\x00" * 10, +"\x00" * 18]
      allow(sock).to receive(:get_once) do |_len, wait|
        timeouts_seen << wait
        chunks.shift
      end

      reader.read_tsh_segment(sock, 0.15)
      expect(timeouts_seen.map { |wait| wait.round(2) }).to eq([0.15, 0.09, 0.03])
    end

    it 'consumes OpenSSL-pending buffered plaintext across fragmented TLS records without waiting on socket readiness' do
      segment = +"TSH \x00\x00\x00\x24" + ("\x00" * 24) + "\x01\x02\x03\x04"
      sslsock = instance_double('OpenSSL::SSL::SSLSocket')
      ssl_wrapper = double('SslTcp', sslsock: sslsock)

      pending_bytes = 28
      initial_done = false
      allow(sslsock).to receive(:pending) { initial_done ? pending_bytes : 0 }
      allow(ssl_wrapper).to receive(:get_once).with(-1, anything) do
        raise 'Called get_once while buffered TLS plaintext was still pending' if initial_done

        initial_done = true
        segment[0, 8]
      end
      allow(sslsock).to receive(:read_nonblock) do |len|
        take = [len, pending_bytes].min
        offset = segment.bytesize - pending_bytes
        pending_bytes -= take
        segment.byteslice(offset, take)
      end

      expect(reader.read_tsh_segment(ssl_wrapper, 0.1)).to eq(segment)
    end

    it 'assembles fragmented TSH and TSHM segments up to MQSegmLen' do
      segment = +"TSHM\x00\x00\x00\x24" + ("\x00" * 24) + "\x01\x02\x03\x04"
      trailing = +'EXTRA'
      chunks = [segment[0, 5], segment[5, 11], segment[16..] + trailing]
      allow(sock).to receive(:get_once) { chunks.shift }

      expect(reader.read_tsh_segment(sock, 5)).to eq(segment)
    end
  end
end
