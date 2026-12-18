require 'spec_helper'

require 'rex/proto/http/packet'
require 'rex/proto/http/packet/header'
require 'rex/proto/http/request'
require 'rex/proto/http/response'
require 'rex/proto/http/handler'
require 'rex/proto/http/handler/proc'
require 'rex/proto/http/server'
require 'rex/service_manager'

RSpec.describe Rex::Proto::Http::Server do
  describe '.hardcore_alias' do
    it 'normalizes a nil comm to Rex::Socket::Comm::Local' do
      expect(
        described_class.hardcore_alias(8080, '127.0.0.1', false, {}, nil)
      ).to eq('8080-127.0.0.1-Rex::Socket::Comm::Local')
    end

    it 'produces the same alias for nil, omitted, and Rex::Socket::Comm::Local comms' do
      alias_omitted = described_class.hardcore_alias(8080, '127.0.0.1')
      alias_nil = described_class.hardcore_alias(8080, '127.0.0.1', false, {}, nil)
      alias_local = described_class.hardcore_alias(8080, '127.0.0.1', false, {}, Rex::Socket::Comm::Local)

      expect(alias_nil).to eq(alias_local)
      expect(alias_omitted).to eq(alias_local)
    end

    it 'preserves a custom comm in the alias' do
      custom_comm = double('CustomComm', to_s: 'CustomComm')
      expect(
        described_class.hardcore_alias(8080, '127.0.0.1', false, {}, custom_comm)
      ).to eq('8080-127.0.0.1-CustomComm')
    end

    it 'resolves a nil comm via SwitchBoard.best_comm when a route exists for the bind host' do
      routed_comm = double('RoutedComm', to_s: 'RoutedComm')
      allow(Rex::Socket::SwitchBoard).to receive(:best_comm).with('10.0.0.5').and_return(routed_comm)

      expect(
        described_class.hardcore_alias(8080, '10.0.0.5', false, {}, nil)
      ).to eq('8080-10.0.0.5-RoutedComm')
      expect(
        described_class.hardcore_alias(8080, '10.0.0.5', false, {}, nil)
      ).to eq(described_class.hardcore_alias(8080, '10.0.0.5', false, {}, routed_comm))
    end
  end

  describe '#initialize' do
    it 'defaults comm to Rex::Socket::Comm::Local when omitted or nil' do
      expect(described_class.new(8080, '127.0.0.1').comm).to eq(Rex::Socket::Comm::Local)
      expect(described_class.new(8080, '127.0.0.1', false, {}, nil).comm).to eq(Rex::Socket::Comm::Local)
    end

    it 'preserves an explicit comm' do
      custom_comm = double('CustomComm')
      expect(described_class.new(8080, '127.0.0.1', false, {}, custom_comm).comm).to eq(custom_comm)
    end

    it 'resolves a nil comm via SwitchBoard.best_comm when a route exists for the bind host' do
      routed_comm = double('RoutedComm')
      allow(Rex::Socket::SwitchBoard).to receive(:best_comm).with('10.0.0.5').and_return(routed_comm)

      expect(described_class.new(8080, '10.0.0.5', false, {}, nil).comm).to eq(routed_comm)
    end
  end

  describe 'Rex::ServiceManager integration' do
    it 'reuses the same server instance when started with nil and Rex::Socket::Comm::Local' do
      listener = instance_double('Rex::Socket::TcpServer', start: nil, stop: nil, close: nil)
      allow(listener).to receive(:on_client_connect_proc=)
      allow(listener).to receive(:on_client_data_proc=)
      expect(Rex::Socket::TcpServer).to receive(:create).once.and_return(listener)

      s1 = Rex::ServiceManager.start(described_class, 48082, '127.0.0.1', false, {}, nil)
      s2 = Rex::ServiceManager.start(described_class, 48082, '127.0.0.1', false, {}, Rex::Socket::Comm::Local)

      expect(s2).to equal(s1)
      expect(s1.comm).to eq(Rex::Socket::Comm::Local)
    ensure
      s2&.deref
      s1&.deref
    end
  end

  describe '#add_response_headers' do
    it 'adds default response headers when context is nil' do
      server = described_class.new(0, '127.0.0.1', false, nil)
      request = Rex::Proto::Http::Request.new
      response = Rex::Proto::Http::Response.new

      expect { server.add_response_headers(request, response) }.not_to raise_error
      expect(response['Server']).to eq('Rex')
    end
  end

  describe '#dispatch_request' do
    it 'dispatches mounted resources when context is nil' do
      server = described_class.new(0, '127.0.0.1', false, nil)
      client = instance_double('Rex::Proto::Http::ServerClient', keepalive: false)
      request = Rex::Proto::Http::Request.new('POST', '/api')
      handled_request = nil

      allow(client).to receive(:keepalive=)
      allow(server).to receive(:close_client)

      server.add_resource('/api', {
        'Proc' => proc { |_cli, req| handled_request = req }
      })

      expect { server.send(:dispatch_request, client, request) }.not_to raise_error
      expect(handled_request).to be(request)
    end
  end
end
