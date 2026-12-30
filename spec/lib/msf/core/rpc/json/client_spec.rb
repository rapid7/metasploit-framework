require 'spec_helper'

RSpec.describe Msf::RPC::JSON::Client do
  let(:uri) { 'http://127.0.0.1:55552/api/v1/json-rpc' }
  let(:request_double) { instance_double(Msf::RPC::JSON::Request, send: true) }

  subject(:client) do
    described_class.new(
      uri,
      api_token: 'secret-token',
      namespace: 'core',
      symbolize_names: false,
      private_key_file: '/tmp/key.pem',
      cert_chain_file: '/tmp/cert.pem',
      verify_peer: true
    )
  end

  describe '#initialize' do
    it 'parses the URI and stores configuration attributes' do
      expect(client.uri).to eq(URI.parse(uri))
      expect(client.api_token).to eq('secret-token')
      expect(client.namespace).to eq('core')
      expect(client.symbolize_names).to be(false)
    end
  end

  describe 'dynamic RPC method dispatch' do
    it 'sends nil params when called with no arguments' do
      expect(Msf::RPC::JSON::Request).to receive(:new).with(
        URI.parse(uri),
        api_token: 'secret-token',
        method: :version,
        params: nil,
        namespace: 'core',
        symbolize_names: false,
        private_key_file: '/tmp/key.pem',
        cert_chain_file: '/tmp/cert.pem',
        verify_peer: true
      ).and_return(request_double)

      expect(client.version).to eq(request_double)
    end

    it 'sends an Array when called with positional arguments' do
      expect(Msf::RPC::JSON::Request).to receive(:new).with(
        URI.parse(uri),
        hash_including(method: :execute, params: ['auxiliary', 'scanner/http/title'])
      ).and_return(request_double)

      client.execute('auxiliary', 'scanner/http/title')
    end

    it 'sends a Hash when called with keyword arguments' do
      expect(Msf::RPC::JSON::Request).to receive(:new).with(
        URI.parse(uri),
        hash_including(method: :login, params: { username: 'msf', password: 'secret' })
      ).and_return(request_double)

      client.login(username: 'msf', password: 'secret')
    end

    it 'appends keyword arguments to positional arguments when both are provided' do
      expect(Msf::RPC::JSON::Request).to receive(:new).with(
        URI.parse(uri),
        hash_including(method: :execute, params: ['payload', { LHOST: '127.0.0.1' }])
      ).and_return(request_double)

      client.execute('payload', LHOST: '127.0.0.1')
    end
  end
end
