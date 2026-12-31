require 'spec_helper'

RSpec.describe Msf::RPC::Client do
  subject(:client) { described_class.new(options) }

  let(:options) { { host: '192.0.2.10', port: 55553, uri: '/api/', ssl: false } }
  let(:http_client) { instance_double(Rex::Proto::Http::Client, set_config: nil, request_cgi: :req, close: nil, conn?: true) }

  def build_response(code, payload)
    instance_double(Rex::Proto::Http::Response, code: code, body: payload.to_msgpack)
  end

  before do
    allow(Rex::Proto::Http::Client).to receive(:new).and_return(http_client)
  end

  describe '#initialize' do
    it 'sets default connection settings' do
      default_client = described_class.new

      expect(default_client.info).to include(
        host: '127.0.0.1',
        port: 3790,
        uri: '/api/',
        ssl: true,
        ssl_version: 'TLS1.2',
        context: {}
      )
      expect(default_client.token).to be_nil
    end

    it 'overrides defaults and extracts :token' do
      custom = described_class.new(host: '192.0.2.20', token: 'TEMP123')

      expect(custom.info[:host]).to eq('192.0.2.20')
      expect(custom.token).to eq('TEMP123')
    end
  end

  describe '#login' do
    it 'stores the token and returns true on success' do
      allow(http_client).to receive(:send_recv).and_return(build_response(200, 'result' => 'success', 'token' => 'TOK1'))

      expect(client.login('msf', 'secret')).to be(true)
      expect(client.token).to eq('TOK1')
    end

    it 'raises RuntimeError on authentication failure' do
      allow(http_client).to receive(:send_recv).and_return(build_response(200, 'result' => 'failed'))

      expect { client.login('msf', 'wrong') }.to raise_error(RuntimeError, 'authentication failed')
    end
  end

  describe '#call' do
    it 'raises RuntimeError when unauthenticated for protected methods' do
      expect { client.call('core.version') }.to raise_error(RuntimeError, 'client not authenticated')
    end

    it 'allows health.check without an authentication token' do
      expect(http_client).to receive(:request_cgi).with(hash_including('data' => ['health.check'].to_msgpack)).and_return(:req)
      allow(http_client).to receive(:send_recv).and_return(build_response(200, 'status' => 'UP'))

      expect(client.call('health.check')).to eq('status' => 'UP')
    end

    it 'prepends the token for authenticated calls and closes the HTTP client' do
      client.token = 'TOK1'
      expect(http_client).to receive(:request_cgi).with(hash_including('data' => ['core.version', 'TOK1'].to_msgpack)).and_return(:req)
      allow(http_client).to receive(:send_recv).and_return(build_response(200, 'version' => '6.5'))
      expect(http_client).to receive(:close)

      expect(client.call('core.version')).to eq('version' => '6.5')
    end

    it 'raises ServerException when error is boolean true' do
      client.token = 'TOK1'
      allow(http_client).to receive(:send_recv).and_return(
        build_response(500, 'error' => true, 'error_code' => 500, 'error_message' => 'boom', 'error_class' => 'RuntimeError', 'error_backtrace' => ['a:1'])
      )

      expect { client.call('core.version') }.to raise_error(Msf::RPC::ServerException) do |err|
        expect(err.code).to eq(500)
        expect(err.error_message).to eq('boom')
        expect(err.error_class).to eq('RuntimeError')
        expect(err.error_backtrace).to eq(['a:1'])
      end
    end

    it 'returns the response when error is a non-boolean truthy value' do
      client.token = 'TOK1'
      allow(http_client).to receive(:send_recv).and_return(build_response(200, 'error' => 'Here I am'))

      expect(client.call('core.version')).to eq('error' => 'Here I am')
    end

    it 'raises RuntimeError on unexpected HTTP status' do
      client.token = 'TOK1'
      bad_res = instance_double(Rex::Proto::Http::Response, code: 502, body: '')
      allow(http_client).to receive(:send_recv).and_return(bad_res)

      expect { client.call('core.version') }.to raise_error(RuntimeError)
    end

    it 're-authenticates once and retries with the refreshed token on invalid authentication token' do
      sent_payloads = []
      allow(http_client).to receive(:request_cgi) do |opts|
        sent_payloads << MessagePack.unpack(opts['data'])
        :req
      end

      initial_login_res = build_response(200, 'result' => 'success', 'token' => 'TOK1')
      invalid_token_res = build_response(401, 'error' => true, 'error_code' => 401, 'error_message' => 'Invalid Authentication Token', 'error_class' => 'Msf::RPC::Exception', 'error_backtrace' => [])
      relogin_res = build_response(200, 'result' => 'success', 'token' => 'TOK2')
      ok_res = build_response(200, 'version' => '6.5')
      allow(http_client).to receive(:send_recv).and_return(initial_login_res, invalid_token_res, relogin_res, ok_res)

      expect(client.login('msf', 'secret')).to be(true)
      expect(client.call('core.version')).to eq('version' => '6.5')
      expect(client.token).to eq('TOK2')
      expect(sent_payloads).to eq([
        ['auth.login', 'msf', 'secret'],
        ['core.version', 'TOK1'],
        ['auth.login', 'msf', 'secret'],
        ['core.version', 'TOK2']
      ])
    end

    it 'clears cached credentials on auth.logout so subsequent invalid token does not re-login' do
      login_res = build_response(200, 'result' => 'success', 'token' => 'TOK1')
      logout_res = build_response(200, 'result' => 'success')
      invalid_token_res = build_response(401, 'error' => true, 'error_code' => 401, 'error_message' => 'Invalid Authentication Token', 'error_class' => 'Msf::RPC::Exception', 'error_backtrace' => [])
      allow(http_client).to receive(:send_recv).and_return(login_res, logout_res, invalid_token_res)

      client.login('msf', 'secret')
      client.call('auth.logout')
      expect(client).not_to receive(:re_login)

      expect { client.call('core.version') }.to raise_error(Msf::RPC::ServerException)
    end
  end

  describe '#close' do
    it 'closes an open HTTP client' do
      client.token = 'TOK1'
      allow(http_client).to receive(:send_recv).and_return(build_response(200, 'ok' => true))
      client.call('core.version')

      expect(http_client).to receive(:conn?).and_return(true)
      expect(http_client).to receive(:close)
      client.close
    end

    it 'is a no-op when no HTTP client exists' do
      expect { client.close }.not_to raise_error
    end
  end
end
