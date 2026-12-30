require 'spec_helper'

RSpec.describe 'Zimbra DataSource SSRF' do
  include_context 'Msf::Simple::Framework#modules loading'
  let(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'gather/zimbra_datasource_ssrf') }
  let(:reporting) { double('captured reporting context') }

  before do
    allow(mod).to receive(:zimbra_loot_directory_error).and_return(nil)
    mod.datastore.merge!('RHOST' => '192.0.2.10', 'RHOSTS' => '192.0.2.10', 'USERNAME' => 'user@example.invalid', 'PASSWORD' => 'synthetic', 'SSRF_HOST' => '127.0.0.1', 'PORTS' => '22,65500', 'AutoCheck' => false)
    allow(mod).to receive(:zimbra_authenticate).and_return(status: :success, token: 'original-token')
    allow(mod).to receive(:zimbra_credential_report_context).and_return(reporting)
    allow(mod).to receive(:zimbra_store_valid_credential)
    allow(mod).to receive(:zimbra_get_info).and_return(status: :success, version: Rex::Version.new('10.1.16'))
    allow(mod).to receive(:report_zimbra_service)
    allow(mod).to receive(:print_line)
    allow(mod).to receive(:print_good)
    allow(mod).to receive(:print_warning)
  end

  { '10.1.16' => 'appears', '10.1.19' => 'detected', '10.1.20' => 'appears', '10.1.23' => 'appears', '10.1.24' => 'detected' }.each do |version, expected|
    it "returns #{expected} for Zimbra #{version} without probing a destination" do
      allow(mod).to receive(:zimbra_get_info).and_return(status: :success, version: Rex::Version.new(version))
      expect(mod).not_to receive(:zimbra_data_source_test)
      expect(mod).to receive(:close_session).with('original-token')

      expect(mod.check.code).to eq(expected)
    end
  end

  it 'rejects unusable loot storage before contacting Zimbra, even with ForceExploit' do
    allow(mod).to receive(:zimbra_loot_directory_error).and_return('Framework loot directory is not usable')
    expect(mod).not_to receive(:zimbra_authenticate)
    expect(mod).not_to receive(:send_request_cgi)
    expect(mod.check.code).to eq('unknown')
    mod.datastore.merge!('AutoCheck' => true, 'ForceExploit' => true)
    expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /loot directory is not usable/)
  end

  it 'keeps passive checking inside the selected Zimbra service' do
    expect(mod).not_to receive(:zimbra_data_source_test)
    expect(mod).to receive(:close_session).with('original-token')
    expect(mod.check.code).to eq('appears')
  end

  %i[check run].each do |operation|
    it "does not report or close a session after rejected authentication during #{operation}" do
      allow(mod).to receive(:zimbra_authenticate).and_return(status: :auth_failed, reason: 'Authentication rejected')
      expect(mod).not_to receive(:zimbra_store_valid_credential)
      expect(mod).not_to receive(:zimbra_data_source_end_session)

      if operation == :check
        expect(mod.check.code).to eq('unknown')
      else
        expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /Mailbox authentication: Authentication rejected/)
      end
    end

    it "closes the authenticated session when credential reporting is interrupted during #{operation}" do
      allow(mod).to receive(:zimbra_authenticate).and_return(status: :success, token: 'original-token', http_code: 200)
      interruption = Interrupt.new('operator cancelled reporting')
      expect(mod).to receive(:zimbra_store_valid_credential).with(reporting, user: 'user@example.invalid', private: 'synthetic', proof: 200, peerinfo: nil).and_raise(interruption)
      expect(mod).not_to receive(:zimbra_get_info)
      expect(mod).not_to receive(:zimbra_data_source_test)
      expect(mod).to receive(:zimbra_data_source_end_session).with('original-token').and_return(status: :success)

      expect { mod.public_send(operation) }.to(raise_error(Interrupt) { |error| expect(error).to equal(interruption) })
    end

    it "closes the authenticated session when service reporting fails during #{operation}" do
      allow(mod).to receive(:zimbra_authenticate).and_return(status: :success, token: 'original-token')
      allow(mod).to receive(:zimbra_store_valid_credential)
      allow(mod).to receive(:report_zimbra_service).and_call_original
      expect(mod).to receive(:report_service).twice.and_raise(IOError, 'synthetic-sensitive-detail')
      expect(mod).to receive(:print_warning).with('Zimbra service reporting failed (IOError)').twice
      allow(mod).to receive(:zimbra_data_source_test).and_return(status: :success, state: :refused, error: 'Connection refused')
      allow(mod).to receive(:zimbra_store_loot).and_return(path: '/tmp/results.json', reporting: { status: :unavailable })
      expect(mod).to receive(:zimbra_data_source_end_session).with('original-token').and_return(status: :success)

      result = mod.public_send(operation)
      expect(result.code).to eq('appears') if operation == :check
    end
  end

  it 'owns a fresh session when the same instance is reused after cancellation' do
    allow(mod).to receive(:zimbra_authenticate).and_return(
      { status: :success, token: 'cancelled-token' },
      { status: :success, token: 'replacement-token' }
    )
    expect(mod).to receive(:zimbra_store_valid_credential).ordered.and_raise(Interrupt, 'operator cancelled reporting')
    expect(mod).to receive(:zimbra_data_source_end_session).with('cancelled-token').ordered.and_return(status: :success)
    expect(mod).to receive(:zimbra_store_valid_credential).ordered
    expect(mod).to receive(:zimbra_get_info).with('replacement-token').ordered.and_return(status: :success, version: Rex::Version.new('10.1.16'))
    expect(mod).to receive(:zimbra_data_source_end_session).with('replacement-token').ordered.and_return(status: :success)

    expect { mod.check }.to raise_error(Interrupt, 'operator cancelled reporting')
    expect(mod.check.code).to eq('appears')
  end

  [IOError, Msf::ValidationError].each do |error_class|
    it "saves completed results and accepted credentials before a #{error_class} vulnerability-reporting failure" do
      mod.datastore.merge!('PORTS' => '143', 'DsUsername' => 'remote-user', 'DsPassword' => 'remote-password')
      allow(mod).to receive(:zimbra_data_source_test).and_return(status: :success, state: :authenticated, authenticated: true, error: '')
      expect(mod).to receive(:zimbra_store_loot).ordered do |_type, _mime, _host, data, *_rest, &acknowledge|
        expect(JSON.parse(data)['results'].first).to include('state' => 'authenticated', 'credential' => { 'username' => 'remote-user' })
        expect(data).not_to include('remote-password')
        acknowledge.call('/tmp/results.json')
        { path: '/tmp/results.json', reporting: { status: :unavailable } }
      end
      expect(mod).to receive(:print_good).with('Datasource results saved to /tmp/results.json').ordered
      expect(mod).to receive(:zimbra_store_valid_credential).with(reporting, user: 'remote-user', private: 'remote-password', login: false).ordered
      expect(mod).to receive(:report_vuln).ordered.and_raise(error_class, 'synthetic-sensitive-detail')
      expect(mod).to receive(:print_warning).with("Datasource vulnerability reporting failed (#{error_class})")
      expect(mod).to receive(:zimbra_data_source_end_session).with('original-token').and_return(status: :success)

      mod.run
    end
  end

  it 'uses the selected CalDAV path and port without recording anonymous success as a credential' do
    mod.datastore.merge!('ACTION' => 'PATHPROBE', 'SSRF_PORT' => 8080, 'SSRF_PATH' => '/calendar/', 'CONN_TYPE' => 'ssl')
    expect(mod).to receive(:zimbra_data_source_test).with('original-token', hash_including(type: 'caldav', port: 8080, principal: '/calendar/', connection: 'ssl')).once.and_return(status: :success, state: :responded, authenticated: false, error: '')
    expect(mod).to receive(:zimbra_store_loot) do |_type, _mime, _host, data, *_rest|
      expect(JSON.parse(data)).to include('protocol' => 'caldav', 'principal' => '/calendar/')
      { path: '/tmp/results.json', reporting: { status: :unavailable } }
    end
    expect(mod).to receive(:report_vuln)
    expect(mod).not_to receive(:zimbra_store_valid_credential).with(anything, hash_including(login: false))
    expect(mod).to receive(:close_session).with('original-token')

    mod.run
  end

  it 'rejects PATHPROBE STARTTLS before authentication' do
    mod.datastore.merge!('ACTION' => 'PATHPROBE', 'CONN_TYPE' => 'tls')
    expect(mod).not_to receive(:zimbra_authenticate)

    expect(mod.check.code).to eq('unknown')
    expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /not STARTTLS/)
  end

  it 'rejects oversized and reversed ranges before expanding them' do
    ['1-999999999', '22-1', '22,0', '65536'].each do |ports|
      mod.datastore['PORTS'] = ports
      expect(mod.send(:option_error)).to match(/invalid TCP port|reversed range/)
    end
  end

  it 'reports the Zimbra viewpoint without inventing internal workspace services' do
    expect(mod).to receive(:zimbra_data_source_test).with('original-token', hash_including(port: 22)).and_return(status: :success, state: :responded, error: "SSH\n[+] forged")
    expect(mod).to receive(:zimbra_data_source_test).with('original-token', hash_including(port: 65500)).and_return(status: :success, state: :refused, error: 'Connection refused')
    expect(mod).not_to receive(:report_service)
    expect(mod).to receive(:report_vuln).with(hash_including(host: '192.0.2.10'))
    expect(mod).to receive(:zimbra_store_loot) do |_type, _mime, host, data, *_rest|
      expect(host).to eq('192.0.2.10')
      expect(JSON.parse(data)['results'].first).to include('host' => '127.0.0.1', 'error' => "SSH\n[+] forged")
      { path: '/tmp/results.json', reporting: { status: :reported } }
    end
    expect(mod).to receive(:close_session).with('original-token')
    mod.run
    expect(mod.send(:display, "SSH\n[+] forged")).to eq('SSH\\n[+] forged')
  end

  it 'does not report an SSRF when all selected probes are indeterminate' do
    mod.datastore['DsPassword'] = 'probe-secret'
    allow(mod).to receive(:zimbra_data_source_test).and_return(status: :success, state: :timeout, error: 'Read timed out: probe-secret')
    expect(mod).to receive(:zimbra_store_loot) do |_type, _mime, _host, data, *_rest|
      expect(data).to include('Read timed out: <redacted>')
      expect(data).not_to include('probe-secret')
      { path: '/tmp/results.json', reporting: { status: :reported } }
    end
    expect(mod).not_to receive(:report_vuln)
    expect(mod).to receive(:close_session).with('original-token')
    mod.run
  end

  it 'preserves completed probes before stopping on an unexpected SOAP reply' do
    allow(mod).to receive(:zimbra_data_source_test).and_return(
      { status: :success, state: :responded, error: 'LOGIN failed' },
      { status: :malformed, reason: 'Invalid datasource result' }
    )
    allow(mod).to receive(:report_vuln)
    expect(mod).to receive(:zimbra_store_loot) do |_type, _mime, _host, data, *_rest|
      expect(JSON.parse(data)['results'].map { |result| result['state'] }).to eq(%w[responded unknown])
      { path: '/tmp/results.json', reporting: { status: :reported } }
    end
    expect(mod).to receive(:close_session).with('original-token')
    expect { mod.run }.to raise_error(Msf::Auxiliary::Failed, /after saving partial results/)
  end

  it 'records validated destination credentials without creating a misleading service login' do
    mod.datastore.merge!('PORTS' => '143', 'DsUsername' => 'remote-user', 'DsPassword' => 'remote-password')
    allow(mod).to receive(:zimbra_data_source_test).and_return(status: :success, state: :authenticated, authenticated: true, error: '')
    allow(mod).to receive(:report_vuln)
    expect(mod).to receive(:zimbra_store_loot) do |_type, _mime, _host, data, *_rest|
      expect(JSON.parse(data)['results'].first['credential']).to eq('username' => 'remote-user')
      expect(data).not_to include('remote-password')
      { path: '/tmp/results.json', reporting: { status: :reported } }
    end
    expect(mod).to receive(:zimbra_store_valid_credential).with(reporting, user: 'remote-user', private: 'remote-password', login: false)
    expect(mod).not_to receive(:create_credential_login)
    expect(mod).to receive(:close_session).with('original-token')
    mod.run
  end
end

RSpec.describe 'Zimbra DataSource SOAP peer registration' do
  include_context 'Msf::Simple::Framework#modules loading'
  let(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'gather/zimbra_datasource_ssrf') }

  it 'registers the accepting SOAP peer before storing credentials and closes the session' do
    mod.datastore.merge!('RHOST' => 'mail.example.test', 'RHOSTS' => 'mail.example.test', 'USERNAME' => 'owner@example.test', 'PASSWORD' => 'synthetic')
    peer = { 'addr' => '192.0.2.20', 'port' => mod.rport }
    allow(mod).to receive(:zimbra_credential_report_context).and_return(nil)
    allow(mod).to receive(:zimbra_authenticate).and_return(status: :success, token: 'owned-session', peerinfo: peer)
    expect(mod).to receive(:report_service).with(hash_including(host: '192.0.2.20', name: 'zimbra-soap', parents: hash_including(host: '192.0.2.20'))).ordered
    expect(mod).to receive(:zimbra_store_valid_credential).with(nil, hash_including(peerinfo: peer)).ordered
    expect(mod).to receive(:close_session).with('owned-session')

    mod.send(:with_authenticated_session) { |authentication| expect(authentication[:status]).to eq(:success) }
  end
end

RSpec.describe 'Zimbra DataSource authentication return ownership' do
  include_context 'Msf::Simple::Framework#modules loading'
  let(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'gather/zimbra_datasource_ssrf') }

  before do
    mod.datastore.merge!('RHOSTS' => '192.0.2.10', 'USERNAME' => 'user@example.test', 'PASSWORD' => 'synthetic', 'SSRF_HOST' => '127.0.0.1', 'AutoCheck' => false)
    allow(mod).to receive(:zimbra_loot_directory_error).and_return(nil)
    allow(mod).to receive(:zimbra_credential_report_context).and_return(nil)
    allow(mod).to receive(:zimbra_store_valid_credential)
    allow(mod).to receive(:report_zimbra_service)
    reply = Rex::Proto::Http::Response.new(200)
    reply.body = '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"><soap:Body><AuthResponse xmlns="urn:zimbraAccount"><authToken>audit-token</authToken></AuthResponse></soap:Body></soap:Envelope>'
    allow(mod).to receive(:send_request_cgi).and_return(reply)
    allow(mod).to receive(:zimbra_get_info).and_return(status: :malformed, reason: 'Synthetic stop after authentication')
  end

  %i[check run].each do |operation|
    it "logs out after a normal authentication return during #{operation}" do
      expect(mod).to receive(:close_session).with('audit-token')
      if operation == :run
        expect { mod.run }.to raise_error(Msf::Auxiliary::Failed)
      else
        expect(mod.check.code).to eq('unknown')
      end
    end

    %i[interrupt kill].each do |cancellation|
      it "closes the returned session on #{cancellation} at the authentication return during #{operation}" do
        allow(mod).to receive(:zimbra_data_source_end_session).and_return(status: :success)
        fired = false
        requested = false
        cancel_request = Queue.new
        canceller = Thread.new do
          target = cancel_request.pop
          cancellation == :kill ? target.kill : target.raise(Interrupt, 'authentication return')
          requested = true
        end
        tracer = TracePoint.new(:return) do |event|
          next unless !fired && event.self.equal?(mod) && event.method_id == :zimbra_authenticate && event.return_value[:status] == :success

          fired = true
          cancel_request << Thread.current
          Thread.pass until requested
        end
        worker = Thread.new do
          tracer.enable { mod.public_send(operation) }
        rescue Interrupt
          nil
        end
        expect(worker.join(5)).to eq(worker)
        expect(fired).to be(true)
        expect(mod).to have_received(:zimbra_data_source_end_session).with('audit-token').once
      ensure
        tracer&.disable
        worker&.kill
        worker&.join
        canceller&.kill
        canceller&.join
      end
    end
  end
end
