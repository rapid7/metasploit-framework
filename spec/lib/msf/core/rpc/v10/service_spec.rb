require 'spec_helper'
require 'timeout'
require 'msf/core/rpc/v10/service'

RSpec.describe Msf::RPC::Service do
  let(:request_class) do
    Struct.new(:request_method, :headers, :body) do
      def method
        request_method
      end
    end
  end

  subject(:service) do
    described_class.allocate.tap do |instance|
      instance.handlers = { 'health' => health_handler }
      instance.str_encoding = Encoding::UTF_8
      instance.dispatcher_timeout = 1
      instance.max_request_size = described_class::DEFAULT_MAX_REQUEST_SIZE
    end
  end

  let(:health_handler) do
    Class.new do
      def rpc_check_noauth
        { 'status' => 'UP' }
      end
    end.new
  end

  it 'rejects an oversized body before MessagePack deserialization' do
    request = request_class.new('POST', { 'Content-Type' => 'binary/message-pack' }, 'A' * (service.max_request_size + 1))
    allow(MessagePack).to receive(:unpack).and_call_original

    expect { service.process(request) }.to raise_error(ArgumentError, /request body is too large/i)
    expect(MessagePack).not_to have_received(:unpack)
  end

  it 'honors a custom max_request_size' do
    service.max_request_size = 16
    request = request_class.new('POST', { 'Content-Type' => 'binary/message-pack' }, 'A' * 17)

    expect { service.process(request) }.to raise_error(ArgumentError, /request body is too large/i)
  end

  it 'continues to process a valid request within the limit' do
    body = MessagePack.pack(['health.check'])
    request = request_class.new('POST', { 'Content-Type' => 'binary/message-pack' }, body)

    expect(service.process(request)).to eq('status' => 'UP')
  end

  context 'when sharing an HTTP listener' do
    let(:http_server) { Rex::Proto::Http::Server.new(max_request_body_size: 256).extend(Rex::Service) }

    def rpc_owner(path, limit)
      described_class.allocate.tap do |rpc|
        rpc.instance_variable_set(:@service_mutex, Mutex.new)
        rpc.options = { ssl: false }
        rpc.srvhost = '127.0.0.1'
        rpc.srvport = 12_345
        rpc.uri = path
        rpc.max_request_size = limit
      end
    end

    before do
      allow(Rex::ServiceManager).to receive(:start).and_return(http_server)
      allow(http_server).to receive(:deref)
    end

    it 'releases only the departing RPC route, cap, and service reference' do
      first = rpc_owner('/one', 64)
      second = rpc_owner('/two', 128)
      first.start
      second.start
      expect(http_server.max_request_body_size).to eq(64)
      expect(http_server).not_to receive(:stop)
      first.uri = '/changed'
      first.stop
      first.stop
      expect(http_server.resources.keys).to eq(['/two'])
      expect(http_server.max_request_body_size).to eq(128)
      second.stop
      expect(http_server.resources).to be_empty
      expect(http_server.max_request_body_size).to eq(256)
      expect(http_server).to have_received(:deref).twice
    end

    it 'releases a failed registration without removing the existing owner' do
      first = rpc_owner('/rpc', 128)
      second = rpc_owner('/rpc', 64)
      first.start
      registration = http_server.resources.fetch('/rpc')
      expect { second.start }.to raise_error(RuntimeError, /already added/)
      expect(second.service).to be_nil
      expect(http_server.resources.fetch('/rpc')).to equal(registration)
      expect(http_server.max_request_body_size).to eq(128)
      expect(http_server).to have_received(:deref).once
    end

    it 'preserves a route that was replaced after RPC registration' do
      rpc = rpc_owner('/rpc', 64)
      rpc.start
      http_server.remove_resource('/rpc')
      replacement = http_server.add_resource('/rpc', 'Proc' => proc {})
      rpc.stop
      expect(http_server.resources.fetch('/rpc')).to equal(replacement)
      expect(http_server.max_request_body_size).to eq(256)
    end

    it 'can stop and restart the same RPC owner without retaining its old cap' do
      rpc = rpc_owner('/rpc', 64)
      rpc.start
      rpc.stop
      rpc.max_request_size = 128
      rpc.start
      expect(http_server.max_request_body_size).to eq(128)
      expect(http_server.resources.keys).to eq(['/rpc'])
      rpc.stop
      expect(http_server.max_request_body_size).to eq(256)
    end

    it 'releases its waiter while another owner keeps the listener alive' do
      rpc = rpc_owner('/rpc', 64)
      rpc.start
      waiter = Thread.new do
        rpc.wait
        :stopped
      end
      expect(http_server).not_to receive(:stop)
      rpc.stop
      expect(Timeout.timeout(1) { waiter.value }).to eq(:stopped)
    ensure
      waiter&.kill
    end
  end
end
