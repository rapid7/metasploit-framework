require 'spec_helper'
require 'rex/proto/http/packet'
require 'rex/proto/http/packet/header'
require 'rex/proto/http/request'
require 'rex/proto/http/response'
require 'rex/proto/http/handler'
require 'rex/proto/http/handler/proc'
require 'rex/proto/http/server'

RSpec.describe 'HTTP request body limits' do
  let(:request) { Rex::Proto::Http::Request.new }
  let(:partial) { Rex::Proto::Http::Packet::ParseCode::Partial }
  let(:completed) { Rex::Proto::Http::Packet::ParseCode::Completed }
  let(:error) { Rex::Proto::Http::Packet::ParseCode::Error }

  it 'rejects an oversized Content-Length before retaining body bytes' do
    expect(request.parse("POST /limited HTTP/1.1\r\nContent-Length: 1000000\r\n\r\n", max_body_size: 4)).to eq(error)
    expect(request.error).to be_a(Rex::Proto::Http::Packet::BodyTooLarge)
    expect(request.body).to be_empty
  end

  it 'accepts the exact byte boundary across reads' do
    expect(request.parse("POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nab", max_body_size: 4)).to eq(partial)
    expect(request.parse('cd', max_body_size: 4)).to eq(completed)
    expect(request.body).to eq('abcd')
  end

  it 'rejects a chunk before accumulating beyond the decoded limit' do
    expect(request.parse("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n", max_body_size: 4)).to eq(partial)
    expect(request.parse("3\r\ncde\r\n0\r\n\r\n", max_body_size: 4)).to eq(error)
    expect(request.body).to eq('ab')
  end

  it 'bounds incomplete chunk framing' do
    request.parse("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", max_body_size: 4)
    expect(request.parse('f' * (Rex::Proto::Http::Packet::MAX_CHUNK_FRAMING_OVERHEAD + 5), max_body_size: 4)).to eq(error)
    expect(request.error).to be_a(Rex::Proto::Http::Packet::BodyTooLarge)
    expect(request.body).to be_empty
  end

  it 'resets the limit between keep-alive requests' do
    request.parse("POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n", max_body_size: 0)
    request.reset
    expect(request.parse("POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nabcde")).to eq(completed)
  end

  it 'resolves the policy after parsing the request target' do
    policy = proc { |packet| packet.resource == '/limited' ? 2 : nil }
    expect(request.parse("POST /limited HTTP/1.1\r\nContent-Length: 3\r\n\r\n", max_body_size: policy)).to eq(error)
  end

  it 'rechecks a tightened policy between body reads' do
    limit = 8
    policy = proc { limit }
    expect(request.parse("POST / HTTP/1.1\r\nContent-Length: 8\r\n\r\nab", max_body_size: policy)).to eq(partial)
    limit = 4

    expect(request.parse('cdefgh', max_body_size: policy)).to eq(error)
    expect(request.body).to eq('ab')
  end

  it 'applies the mounted limit through the server parser without dispatching' do
    server = Rex::Proto::Http::Server.new(0, '127.0.0.1', false, nil)
    client = double('client', request: request)
    server.add_resource('/limited', 'Proc' => proc { raise 'Oversized request dispatched' }, 'MaxRequestBodySize' => 4)
    expect(client).to receive(:read).with(65_535).and_return("POST /limited HTTP/1.1\r\nContent-Length: 1000000\r\n\r\n")
    expect(client).to receive(:send_response) { |response| expect(response.code).to eq(413) }
    expect(server).to receive(:close_client).with(client)
    server.send(:on_client_data, client)
    expect(request.body).to be_empty
  end

  it 'leaves unrelated routes unlimited and honors the longest mounted match' do
    server = Rex::Proto::Http::Server.new
    server.add_resource('/', 'Proc' => proc {}, 'MaxRequestBodySize' => 1)
    server.add_resource('/limited', 'Proc' => proc {}, 'MaxRequestBodySize' => 4)
    server.add_resource('/unlimited', 'Proc' => proc {})
    expect(server.send(:request_body_limit, nil, Rex::Proto::Http::Request.new('POST', '/limited/subpath'))).to eq(4)
    expect(server.send(:request_body_limit, nil, Rex::Proto::Http::Request.new('POST', '/unlimited'))).to be_nil
  end

  it 'does not buffer bodies for an unmatched route on a bounded listener' do
    server = Rex::Proto::Http::Server.new
    server.add_resource('/limited', 'Proc' => proc {}, 'MaxRequestBodySize' => 4)
    expect(server.send(:request_body_limit, nil, Rex::Proto::Http::Request.new('POST', '/unknown'))).to eq(0)
  end

  it 'does not buffer a body before the first handler is mounted' do
    server = Rex::Proto::Http::Server.new
    expect(server.send(:request_body_limit, nil, Rex::Proto::Http::Request.new('POST', '/starting'))).to eq(0)
  end

  context 'with a request-dependent route limit' do
    let(:server) { Rex::Proto::Http::Server.new(max_request_body_size: 8) }
    let(:policy) { proc { |packet| packet.method == 'POST' && packet.raw_uri == '/limited?token=secret' ? 16 : 0 } }

    before do
      server.add_resource('/limited', 'Proc' => proc {}, 'MaxRequestBodySize' => policy)
    end

    it 'checks the original method and request target before buffering' do
      ['POST /limited', 'POST /limited?token=wrong', 'GET /limited?token=secret', 'POST /limited/child?token=secret'].each do |target|
        packet = Rex::Proto::Http::Request.new
        limit = proc { |parsed| server.send(:request_body_limit, nil, parsed) }
        expect(packet.parse("#{target} HTTP/1.1\r\nContent-Length: 4\r\n\r\n", max_body_size: limit)).to eq(error)
        expect(packet.error).to be_a(Rex::Proto::Http::Packet::BodyTooLarge)
        # Request#body falls back to the query string when the body is empty.
        expect(Rex::Proto::Http::Packet.instance_method(:body).bind_call(packet)).to be_empty
      end
    end

    it 'allows an admitted request subject to the server-wide cap' do
      limit = proc { |parsed| server.send(:request_body_limit, nil, parsed) }
      expect(request.parse("POST /limited?token=secret HTTP/1.1\r\nContent-Length: 8\r\n\r\n12345678", max_body_size: limit)).to eq(completed)
      expect(request.body).to eq('12345678')
    end

    it 'rechecks admission between reads' do
      admitted = true
      server.add_resource('/changing', 'Proc' => proc {}, 'MaxRequestBodySize' => proc { admitted ? 8 : 0 })
      limit = proc { |parsed| server.send(:request_body_limit, nil, parsed) }
      expect(request.parse("POST /changing HTTP/1.1\r\nContent-Length: 8\r\n\r\nab", max_body_size: limit)).to eq(partial)
      admitted = false
      expect(request.parse('cdefgh', max_body_size: limit)).to eq(error)
      expect(request.body).to eq('ab')
    end

    it 'rejects invalid configuration and callable results' do
      [false, -1, '8'].each do |invalid|
        expect { server.add_resource('/invalid', 'Proc' => proc {}, 'MaxRequestBodySize' => invalid) }.to raise_error(ArgumentError)
        server.add_resource('/invalid', 'Proc' => proc {}, 'MaxRequestBodySize' => proc { invalid })
        expect { server.send(:request_body_limit, nil, Rex::Proto::Http::Request.new('POST', '/invalid')) }.to raise_error(ArgumentError)
        server.remove_resource('/invalid')
      end
    end
  end

  context 'with a server-wide body limit' do
    let(:server) { Rex::Proto::Http::Server.new(max_request_body_size: 4) }

    it 'uses the global limit when no routes configure a limit' do
      server.add_resource('/unlimited', 'Proc' => proc {})

      expect(server.send(:request_body_limit, nil, Rex::Proto::Http::Request.new('POST', '/unlimited'))).to eq(4)
    end

    it 'honors a stricter route limit' do
      server.add_resource('/smaller', 'Proc' => proc {}, 'MaxRequestBodySize' => 2)

      expect(server.send(:request_body_limit, nil, Rex::Proto::Http::Request.new('POST', '/smaller'))).to eq(2)
    end

    it 'does not allow a route to raise the global limit' do
      server.add_resource('/larger', 'Proc' => proc {}, 'MaxRequestBodySize' => 8)

      expect(server.send(:request_body_limit, nil, Rex::Proto::Http::Request.new('POST', '/larger'))).to eq(4)
    end

    it 'keeps unlimited routes bounded when another route has a limit' do
      server.add_resource('/limited', 'Proc' => proc {}, 'MaxRequestBodySize' => 2)
      server.add_resource('/unlimited', 'Proc' => proc {})

      expect(server.send(:request_body_limit, nil, Rex::Proto::Http::Request.new('POST', '/unlimited'))).to eq(4)
    end

    it 'returns 413 before dispatch when the global limit is exceeded' do
      server.add_resource('/larger', 'Proc' => proc { raise 'Oversized request dispatched' }, 'MaxRequestBodySize' => 8)
      client = double('client', request: request)
      expect(client).to receive(:read).with(65_535).and_return("POST /larger HTTP/1.1\r\nContent-Length: 5\r\n\r\n")
      expect(client).to receive(:send_response) { |response| expect(response.code).to eq(413) }
      expect(server).to receive(:close_client).with(client)

      server.send(:on_client_data, client)
      expect(request.body).to be_empty
    end
  end
end
