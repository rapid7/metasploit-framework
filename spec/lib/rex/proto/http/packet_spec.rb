
require 'spec_helper'
require 'rex/proto/http/packet'
require 'rex/proto/http/packet/header'
require 'rex/proto/http/request'
require 'rex/proto/http/response'
require 'support/shared/examples/hash_with_insensitive_access'

RSpec.describe Rex::Proto::Http::Packet do
  describe '#parse with max_body_size' do
    subject(:request) { Rex::Proto::Http::Request.new }

    it 'rejects a declared body larger than the configured maximum before buffering it' do
      result = request.parse("POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\n", max_body_size: 4)

      expect(result).to eq(Rex::Proto::Http::Packet::ParseCode::Error)
      expect(request.error).to be_a(ArgumentError)
    end

    it 'rejects chunked bodies when their decoded size exceeds the configured maximum' do
      result = request.parse("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", max_body_size: 4)

      expect(result).to eq(Rex::Proto::Http::Packet::ParseCode::Error)
      expect(request.error).to be_a(ArgumentError)
    end

    it 'rejects an unterminated chunk-length line once buffered framing exceeds the configured maximum' do
      headers = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
      unterminated_chunk_length_line = '1' * (described_class::MAX_CHUNK_FRAMING_OVERHEAD + 10)

      result = request.parse(headers + unterminated_chunk_length_line, max_body_size: 4)

      expect(result).to eq(Rex::Proto::Http::Packet::ParseCode::Error)
      expect(request.error).to be_a(ArgumentError)
    end

    it 'keeps buffering a short, still-incomplete chunk-length line' do
      result = request.parse("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5", max_body_size: 4)

      expect(result).to eq(Rex::Proto::Http::Packet::ParseCode::Partial)
    end

    it 'accepts many small chunks within the limit even when their encoded framing overhead is larger' do
      # 2048 one-byte chunks decode to a 2048-byte body, well within a 2048 max_body_size,
      # but their "1\r\nX\r\n" framing occupies far more than that on the wire.
      chunked_body = (['1'] * 2048).map { |c| "1\r\n#{c}\r\n" }.join + "0\r\n\r\n"
      result = request.parse("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n#{chunked_body}", max_body_size: 2048)

      expect(result).to eq(Rex::Proto::Http::Packet::ParseCode::Completed)
    end

    it 'does not count query/post params substituted into Request#body against the limit' do
      result = request.parse("POST /?q=12345678901234567890 HTTP/1.1\r\nContent-Length: 14\r\n\r\n", max_body_size: 16)

      expect(result).to eq(Rex::Proto::Http::Packet::ParseCode::Partial)
    end

    it 'completes a small response and retains a larger pipelined response that follows it' do
      small_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"
      following_body = 'X' * 20_000
      following_response = "HTTP/1.1 200 OK\r\nContent-Length: #{following_body.bytesize}\r\n\r\n#{following_body}"

      response = Rex::Proto::Http::Response.new
      result = response.parse(small_response + following_response, max_body_size: 10)

      expect([result, response.body, response.bufq]).to eq([
        Rex::Proto::Http::Packet::ParseCode::Completed,
        'hi',
        following_response
      ])
    end
  end

  it_behaves_like "hash with insensitive keys"

  describe "#parse" do
    let :body do
      "Super body"
    end
    subject do
      s = described_class.new
      s.parse packet_str

      s
    end
    context "with a request packet" do
      let :packet_str do
        "GET / HTTP/1.0\r\n" \
        "Foo: Bar\r\n" \
        "Content-Length: #{body.length}\r\n" \
        "\r\n" \
        "#{body}"
      end

      it "should have correct headers" do
        expect(subject["foo"]).to eq "Bar"
        expect(subject["Content-Length"]).to eq body.length.to_s
        expect(subject.cmd_string).to eq "GET / HTTP/1.0\r\n"
        expect(subject.body).to eq body
      end
    end

    context "with a response packet" do
      let :packet_str do
        "HTTP/1.0 200 OK\r\n" \
        "Foo: Bar\r\n" \
        "Content-Length: #{body.length}\r\n" \
        "\r\n" \
        "#{body}"
      end

      it "should have correct headers" do
        expect(subject["foo"]).to eq "Bar"
        expect(subject["Content-Length"]).to eq body.length.to_s
        expect(subject.cmd_string).to eq "HTTP/1.0 200 OK\r\n"
        expect(subject.body).to eq body
      end
    end

  end

  context 'body byte length' do
    let(:body) { '雪😀' }
    let(:response) do
      Rex::Proto::Http::Response.new(200).tap { |packet| packet.body = body }
    end

    it 'advertises seven octets for the two-character UTF-8 body' do
      expect(response.to_s).to include("Content-Length: 7\r\n")
    end

    it 'round trips the complete UTF-8 body through the binary network parser' do
      parsed = Rex::Proto::Http::Response.new
      parsed.parse(response.to_s.b)
      expect(parsed.body.b).to eq(body.b)
    end

    it 'completes a UTF-8 round trip without a caller-side binary conversion' do
      parsed = Rex::Proto::Http::Response.new

      expect(parsed.from_s(response.to_s)).to eq(described_class::ParseCode::Completed)
    end

    it 'parses frozen UTF-8 input without changing the caller encoding' do
      serialized = response.to_s.freeze
      parsed = Rex::Proto::Http::Response.new
      parsed.parse(serialized)

      expect([parsed.body.b, serialized.encoding]).to eq([body.b, ::Encoding::UTF_8])
    end

    it 'parses fragments split within a multibyte character' do
      serialized = response.to_s
      # Split after the first byte of the three-byte CJK character.
      split_at = serialized.index("\r\n\r\n") + "\r\n\r\n".bytesize + 1
      parsed = Rex::Proto::Http::Response.new

      first = parsed.parse(serialized.byteslice(0, split_at))
      second = parsed.parse(serialized.byteslice(split_at..))

      expect([first, second, parsed.body.b]).to eq([
        described_class::ParseCode::Partial,
        described_class::ParseCode::Completed,
        body.b
      ])
    end

    it 'keeps bytes after a UTF-8 body queued for the next response' do
      following = Rex::Proto::Http::Response.new(200).tap { |packet| packet.body = 'next' }.to_s
      parsed = Rex::Proto::Http::Response.new
      parsed.parse(response.to_s + following)

      expect([parsed.body.b, parsed.bufq.b]).to eq([body.b, following.b])
    end

    context 'with a two-byte accented letter' do
      let(:body) { 'café' }

      it 'advertises five bytes for four characters' do
        expect(response.to_s).to include("Content-Length: 5\r\n")
      end
    end

    context 'with a three-byte CJK character' do
      let(:body) { '雪' }

      it 'advertises three bytes for one character' do
        expect(response.to_s).to include("Content-Length: 3\r\n")
      end
    end

    context 'with a four-byte emoji' do
      let(:body) { '😀' }

      it 'advertises four bytes for one character' do
        expect(response.to_s).to include("Content-Length: 4\r\n")
      end
    end

    context 'with binary data' do
      let(:body) { [0, 255].pack('C*') }

      it 'preserves the existing byte length' do
        expect(response.to_s).to include("Content-Length: 2\r\n")
      end
    end

    context 'with gzip compression' do
      before { response.compress = 'gzip' }

      it 'counts the compressed bytes actually emitted' do
        _, content = response.to_s.split("\r\n\r\n", 2)
        expect(response.headers['Content-Length'].to_i).to eq(content.bytesize)
      end
    end

    context 'with automatic length disabled' do
      before do
        response.auto_cl = false
        response['Content-Length'] = 27
      end

      it 'preserves the explicit header' do
        expect(response.to_s).to include("Content-Length: 27\r\n")
      end
    end
  end

  describe '#parse with bodyless responses (204 and 304)' do
    it 'completes a 204 No Content response without Connection or Content-Length headers' do
      response = Rex::Proto::Http::Response.new
      result = response.parse("HTTP/1.1 204 No Content\r\n\r\n")

      expect([result, response.completed?, response.code, response.body, response.bufq]).to eq([
        described_class::ParseCode::Completed,
        true,
        204,
        '',
        ''
      ])
    end

    it 'completes a 304 Not Modified response without Connection or Content-Length headers' do
      response = Rex::Proto::Http::Response.new
      result = response.parse("HTTP/1.1 304 Not Modified\r\n\r\n")

      expect([result, response.completed?, response.code, response.body, response.bufq]).to eq([
        described_class::ParseCode::Completed,
        true,
        304,
        '',
        ''
      ])
    end

    it 'leaves a pipelined response queued in bufq after a 204 response' do
      next_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
      response = Rex::Proto::Http::Response.new
      result = response.parse("HTTP/1.1 204 No Content\r\n\r\n#{next_response}")

      expect([result, response.body, response.bufq]).to eq([
        described_class::ParseCode::Completed,
        '',
        next_response
      ])
    end

    it 'leaves a pipelined response queued in bufq after a 304 keep-alive response' do
      next_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
      response = Rex::Proto::Http::Response.new
      result = response.parse("HTTP/1.1 304 Not Modified\r\nConnection: keep-alive\r\n\r\n#{next_response}")

      expect([result, response.body, response.bufq]).to eq([
        described_class::ParseCode::Completed,
        '',
        next_response
      ])
    end

    it 'ignores Content-Length on a 304 Not Modified response' do
      response = Rex::Proto::Http::Response.new
      result = response.parse("HTTP/1.1 304 Not Modified\r\nContent-Length: 100\r\n\r\n", max_body_size: 10)

      expect([result, response.body, response.bufq]).to eq([
        described_class::ParseCode::Completed,
        '',
        ''
      ])
    end

    it 'ignores chunked transfer-encoding on a 204 No Content response' do
      response = Rex::Proto::Http::Response.new
      result = response.parse("HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n")

      expect([result, response.transfer_chunked, response.body]).to eq([
        described_class::ParseCode::Completed,
        false,
        ''
      ])
    end

    it 'keeps read-until-EOF behavior for 200 responses without length or keep-alive headers' do
      response = Rex::Proto::Http::Response.new
      result = response.parse("HTTP/1.1 200 OK\r\n\r\n")

      expect(result).to eq(described_class::ParseCode::Partial)
    end
  end
end
