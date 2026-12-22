require 'spec_helper'
require 'metasploit/framework/login_scanner/couchdb'

RSpec.describe Metasploit::Framework::LoginScanner::CouchDB do
  it_behaves_like 'Metasploit::Framework::LoginScanner::Base', has_realm_key: true, has_default_realm: false
  it_behaves_like 'Metasploit::Framework::LoginScanner::RexSocket'
  it_behaves_like 'Metasploit::Framework::LoginScanner::HTTP'

  subject(:scanner) { described_class.new }

  let(:credential) do
    Metasploit::Framework::Credential.new(public: 'normaluser', private: 'letmein')
  end

  # Builds a stub Rex HTTP response.
  def response(code, body, server: 'CouchDB/3.3.1 (Erlang OTP/24)')
    res = Rex::Proto::Http::Response.new(code)
    res['Server'] = server if server
    res.body = body
    res
  end

  let(:valid_user_session) do
    response(200, '{"ok":true,"userCtx":{"name":"normaluser","roles":[]}}')
  end

  let(:anonymous_session) do
    response(200, '{"ok":true,"userCtx":{"name":null,"roles":[]}}')
  end

  let(:unauthorized_session) do
    response(401, '{"error":"unauthorized","reason":"Name or password is incorrect."}')
  end

  describe '#attempt_login' do
    context 'when a non-admin user supplies valid credentials' do
      it 'returns a successful result' do
        expect(scanner).to receive(:send_request).and_return(valid_user_session)
        result = scanner.attempt_login(credential)
        expect(result.status).to eq(Metasploit::Model::Login::Status::SUCCESSFUL)
      end
    end

    context 'when HttpUsername and HttpPassword are set' do
      it 'does not retry a rejected credential with them' do
        scanner.http_username = 'admin'
        scanner.http_password = 'adminpass'
        unauthorized_session['WWW-Authenticate'] = 'Basic realm="administrator"'
        retried_session = response(200, '{"ok":true,"userCtx":{"name":"normaluser","roles":[]}}')
        allow_any_instance_of(Rex::Proto::Http::Client).to receive(:connect)
        allow_any_instance_of(Rex::Proto::Http::Client).to receive(:_send_recv).and_return(unauthorized_session, retried_session)

        expect(scanner.attempt_login(credential).status).to eq(Metasploit::Model::Login::Status::INCORRECT)
      end
    end

    context 'when the session belongs to a different user' do
      it 'does not report a successful login' do
        other_session = response(200, '{"ok":true,"userCtx":{"name":"admin","roles":["_admin"]}}')
        expect(scanner).to receive(:send_request).and_return(other_session)
        expect(scanner.attempt_login(credential).status).to eq(Metasploit::Model::Login::Status::INCORRECT)
      end
    end

    context 'when the credentials are rejected with a 401' do
      it 'returns an incorrect result' do
        expect(scanner).to receive(:send_request).and_return(unauthorized_session)
        result = scanner.attempt_login(credential)
        expect(result.status).to eq(Metasploit::Model::Login::Status::INCORRECT)
      end
    end

    context 'when the account is temporarily locked' do
      it 'returns a locked out result' do
        locked = response(403, '{"error":"forbidden","reason":"Account is temporarily locked due to multiple authentication failures"}')
        expect(scanner).to receive(:send_request).and_return(locked)
        expect(scanner.attempt_login(credential).status).to eq(Metasploit::Model::Login::Status::LOCKED_OUT)
      end
    end

    context 'when the server returns an anonymous (null name) session' do
      it 'does not report a successful login' do
        expect(scanner).to receive(:send_request).and_return(anonymous_session)
        result = scanner.attempt_login(credential)
        expect(result.status).to eq(Metasploit::Model::Login::Status::INCORRECT)
      end
    end

    context 'when the target does not look like CouchDB' do
      it 'returns unable to connect rather than a false result' do
        not_couch = response(200, '{"hello":"world"}', server: 'nginx')
        expect(scanner).to receive(:send_request).and_return(not_couch)
        result = scanner.attempt_login(credential)
        expect(result.status).to eq(Metasploit::Model::Login::Status::UNABLE_TO_CONNECT)
      end
    end

    context 'when the server returns an error' do
      it 'does not report the credential as incorrect' do
        expect(scanner).to receive(:send_request).and_return(response(500, '{"error":"internal_server_error"}'))
        expect(scanner.attempt_login(credential).status).to eq(Metasploit::Model::Login::Status::UNABLE_TO_CONNECT)
      end
    end

    context 'when the connection fails' do
      it 'returns unable to connect' do
        expect(scanner).to receive(:send_request).and_raise(Rex::ConnectionError)
        result = scanner.attempt_login(credential)
        expect(result.status).to eq(Metasploit::Model::Login::Status::UNABLE_TO_CONNECT)
      end
    end
  end

  describe '#check_setup' do
    it 'returns false when the target is CouchDB' do
      expect(scanner).to receive(:send_request).and_return(anonymous_session)
      allow(scanner).to receive(:report_service)
      expect(scanner.check_setup).to eq(false)
    end

    it 'returns an error message when the connection fails' do
      expect(scanner).to receive(:send_request).and_raise(Rex::ConnectionError)
      expect(scanner.check_setup).to match(/Unable to connect/)
    end

    it 'returns an error message when the target is not CouchDB' do
      expect(scanner).to receive(:send_request).and_return(response(200, 'hi', server: 'Apache'))
      expect(scanner.check_setup).to be_a(String)
    end
  end
end
