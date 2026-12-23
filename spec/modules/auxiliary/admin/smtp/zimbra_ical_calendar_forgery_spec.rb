require 'spec_helper'

RSpec.describe 'Zimbra iCalendar forgery verification' do
  include_context 'Msf::Simple::Framework#modules loading'

  let(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'admin/smtp/zimbra_ical_calendar_forgery') }
  let(:context) { { action: 'RSVP_FORGE', recipient: 'owner@example.test', organizer: 'owner@example.test', attendee: 'attendee@example.test', uid: 'calendar-uid', sequence: 2, partstat: 'DECLINED' } }
  let(:appointment) { { id: '300', folder: '10', recurring: false, organizer: 'owner@example.test', sequence: 1, attendees: { 'attendee@example.test' => 'NE' } } }

  before do
    allow(mod).to receive(:zimbra_end_session).and_return(status: :success)
    mod.datastore.merge!('RHOST' => '192.0.2.10', 'VERIFY_USERNAME' => 'owner@example.test', 'VERIFY_PASSWORD' => 'synthetic', 'AutoCheck' => false)
    allow(mod).to receive(:zimbra_authenticate).and_return(status: :success, token: 'token')
    allow(mod).to receive(:zimbra_calendar_folder_ancestors).and_return(status: :success, ids: %w[10 1])
    allow(mod).to receive(:zimbra_get_info).and_return(status: :success, name: 'owner@example.test')
    allow(mod).to receive(:report_verification_service)
    allow(mod).to receive(:store_valid_credential)
  end

  it 'rejects an RSVP sent to a mailbox other than the verified owner' do
    expect(mod).not_to receive(:zimbra_appointment)
    expect(mod.send(:prepare_verification, context.merge(recipient: 'other@example.test'))).to include(status: :bad_config, reason: /SMTP recipient/)
  end

  it 'rejects an RSVP whose organizer differs from the verified recipient' do
    expect(mod).not_to receive(:zimbra_appointment)
    expect(mod.send(:prepare_verification, context.merge(organizer: 'other@example.test'))).to include(status: :bad_config, reason: /organizer/)
  end

  it 'accepts matching recipient and organizer identities before delivery' do
    allow(mod).to receive(:zimbra_appointment).and_return(status: :success, appointment: appointment)
    expect(mod.send(:prepare_verification, context)[:status]).to eq(:success)
  end

  it 'does not attribute an independently observed Trash move to the forged message' do
    cancellation = context.merge(action: 'CANCEL_MODIFY', method: 'CANCEL')
    allow(mod).to receive(:validate_options!)
    allow(mod).to receive(:action_context).and_return(cancellation)
    allow(mod).to receive(:prepare_verification).and_return(status: :success, token: 'token', before: appointment)
    allow(mod).to receive(:deliver!).and_return("250 Accepted\r\n")
    allow(mod).to receive(:zimbra_appointment).and_return(status: :success, appointment: appointment.merge(folder: '3'))
    allow(mod).to receive(:print_warning)
    expect(mod).not_to receive(:report_action_vulnerability)
    expect(mod).to receive(:print_warning).with(/cannot attribute the change/)

    mod.run
  end

  it 'does not attribute a legitimate attendee reply to the forged message' do
    mod.datastore['PARTSTAT'] = 'DECLINED'
    allow(mod).to receive(:validate_options!)
    allow(mod).to receive(:action_context).and_return(context.merge(method: 'REPLY'))
    allow(mod).to receive(:prepare_verification).and_return(status: :success, token: 'token', before: appointment)
    allow(mod).to receive(:deliver!).and_return("250 Accepted\r\n")
    allow(mod).to receive(:zimbra_appointment).and_return(status: :success, appointment: appointment.merge(attendees: { 'attendee@example.test' => 'DE' }))
    allow(mod).to receive(:print_warning)
    expect(mod).not_to receive(:report_action_vulnerability)
    expect(mod).to receive(:print_warning).with(/Observed.*DECLINED.*cannot attribute the change/)

    mod.run
  end

  it 'keeps the verification session until polling completes and then logs out' do
    mod.zimbra_session_authenticate('owner@example.test', 'synthetic')
    allow(mod).to receive(:validate_options!)
    allow(mod).to receive(:action_context).and_return(context)
    allow(mod).to receive(:prepare_verification).and_return(status: :success, token: 'token', before: appointment)
    allow(mod).to receive(:deliver!).and_return("250 Accepted\r\n")
    allow(mod).to receive(:print_action)
    expect(mod).to receive(:wait_for_calendar_result).ordered.and_return(status: :observed, reason: 'Observed status')
    expect(mod).to receive(:zimbra_end_session).with('token').ordered.and_return(status: :success)

    mod.run
    expect(mod.instance_variable_get(:@zimbra_owned_sessions)).to be_empty
  end

  it 'uses the web authority for session recovery instead of the SMTP port and SNI' do
    mod.datastore.merge!('WEB_PORT' => 8443, 'WEB_SSL' => true, 'VHOST' => 'web.example.test', 'SSLServerNameIndication' => 'smtp.example.test')
    expect(mod.zimbra_session_target).to include(port: 8443, ssl: true, sni: 'web.example.test')
  end
  it 'refuses replacement of a recurring event before delivery' do
    replacement = context.merge(action: 'CANCEL_MODIFY', method: 'REQUEST')
    allow(mod).to receive(:zimbra_appointment).and_return(status: :success, appointment: appointment.merge(recurring: true))
    expect(mod.send(:prepare_verification, replacement)).to include(status: :bad_config, reason: /recurrence schedule/)
  end

  it 'still permits cancellation of an entire recurring series' do
    cancellation = context.merge(action: 'CANCEL_MODIFY', method: 'CANCEL')
    event = appointment.merge(recurring: true, attendees: { 'owner@example.test' => 'AC' })
    allow(mod).to receive(:zimbra_appointment).and_return(status: :success, appointment: event)
    expect(mod.send(:prepare_verification, cancellation)[:status]).to eq(:success)
  end

  it 'rejects an existing event below a trashed calendar' do
    allow(mod).to receive(:zimbra_appointment).and_return(status: :success, appointment: appointment)
    allow(mod).to receive(:zimbra_calendar_folder_ancestors).and_return(status: :success, ids: %w[10 20 3 1])
    expect(mod.send(:prepare_verification, context)).to include(status: :bad_config, reason: /calendar is in Trash/)
  end

  it 'does not continue after an indeterminate parent-folder lookup' do
    allow(mod).to receive(:zimbra_appointment).and_return(status: :success, appointment: appointment)
    allow(mod).to receive(:zimbra_calendar_folder_ancestors).and_return(status: :unreachable, reason: 'No response')
    expect(mod.send(:prepare_verification, context)).to include(status: :unreachable)
  end

  describe 'SMTP identification' do
    before do
      allow(mod).to receive(:option_error)
    end

    it 'returns Unknown for a refused SMTP greeting' do
      allow(mod).to receive(:zimbra_smtp_probe).and_return(status: :not_smtp, reason: 'SMTP refused the connection')
      result = mod.check
      expect(result.code).to eq(Msf::Exploit::CheckCode::Unknown.code)
      expect(result.message).to include('SMTP refused the connection')
    end

    it 'identifies the mailbox verification options after an SMTP greeting' do
      allow(mod).to receive(:zimbra_smtp_probe).and_return(status: :success)
      mod.datastore.merge!('VERIFY_USERNAME' => nil, 'VERIFY_PASSWORD' => nil)
      expect(mod.check.message).to include('VERIFY_USERNAME', 'VERIFY_PASSWORD', 'MAILTO')
    end
  end

  describe 'SOAP HTTP transport' do
    let(:http) { instance_double(Rex::Proto::Http::Client) }
    let(:request) { { 'method' => 'POST', 'uri' => '/service/soap', 'data' => '<request/>' } }

    before do
      allow(mod).to receive(:zimbra_calendar_http_client).and_return(http)
    end

    it 'uses the dedicated client and configured web endpoint' do
      expect(mod).to receive(:send_request_cgi).with(hash_including('client' => http, 'rport' => 443, 'SSL' => true), 30, false).and_return(:response)
      expect(mod).to receive(:zimbra_http_disconnect).with(http)
      expect(mod.zimbra_soap_http_request(request, 30)).to eq(:response)
    end

    it 'closes the dedicated client when the HTTP operation raises' do
      allow(mod).to receive(:send_request_cgi).and_raise(IOError, 'closed')
      expect(mod).to receive(:zimbra_http_disconnect).with(http)
      expect { mod.zimbra_soap_http_request(request) }.to raise_error(IOError, 'closed')
    end

    it 'retains HTTP aliases alongside the SMTP connection methods' do
      expect(mod.method(:zimbra_http_connect).owner).to eq(Msf::Exploit::Remote::HTTP::Zimbra::Calendar::Soap)
      expect(mod.method(:zimbra_http_disconnect).owner).to eq(Msf::Exploit::Remote::HTTP::Zimbra::Calendar::Soap)
      expect(mod.method(:send_request_cgi).owner).to eq(Msf::Exploit::Remote::HttpClient)
      expect(mod.method(:connect).owner).to eq(Msf::Exploit::Remote::SMTPDeliver)
    end
  end

  describe 'operator inputs' do
    before do
      mod.datastore.merge!('MAILFROM' => 'sender@example.test', 'MAILTO' => 'owner@example.test', 'ORGANIZER' => 'organizer@example.test')
    end

    it 'registers one canonical RHOSTS option with the RHOST alias' do
      expect(mod.options.keys.grep(/\ARHOSTS?\z/)).to eq(['RHOSTS'])
      expect(mod.options['RHOSTS'].aliases).to include('RHOST')
    end

    it 'preserves the Framework RHOST alias when a new command target is supplied' do
      mod.datastore.import_options_from_hash('RHOSTS' => '192.0.2.11')
      expect { mod.validate }.not_to raise_error
      expect(mod.rhost).to eq('192.0.2.11')
    end

    it 'rejects multiple servers before the console can split them' do
      mod.datastore['RHOSTS'] = '192.0.2.10 192.0.2.11'
      expect { mod.validate }.to raise_error(Msf::OptionValidateError, /RHOSTS/)
    end

    [' calendar-uid', 'calendar-uid ', ' '].each do |uid|
      it "rejects a padded UID #{uid.inspect}" do
        mod.datastore['UID'] = uid
        expect(mod.send(:option_error)).to match(/UID must not have leading or trailing whitespace/)
      end
    end

    it 'allows longer multibyte descriptions' do
      mod.datastore['DESCRIPTION'] = 'é' * 1024
      expect(mod.send(:option_error)).to be_nil
    end

    it 'requires an owner-authorized precheck for replacement' do
      mod.datastore.merge!('ACTION' => 'CANCEL_MODIFY', 'ICAL_METHOD' => 'REQUEST', 'UID' => 'calendar-uid', 'VERIFY_USERNAME' => nil, 'VERIFY_PASSWORD' => nil)
      expect(mod.send(:option_error)).to match(/check its recurrence and folder/)
    end
  end
  describe 'console target handling' do
    include_context 'Msf::UIDriver'
    let(:dispatcher) { Msf::Ui::Console::CommandDispatcher::Auxiliary.new(driver) }

    before do
      mod.datastore.merge!('MAILFROM' => 'sender@example.test', 'MAILTO' => 'owner@example.test', 'ORGANIZER' => 'organizer@example.test')
      allow(driver).to receive(:input).and_return(driver_input)
      allow(driver).to receive(:output).and_return(driver_output)
      Msf::Simple::Framework.simplify_module(mod)
      allow(dispatcher).to receive(:mod).and_return(mod)
    end

    it 'delivers a command-line RHOST override to the selected module instance' do
      targets = []
      mod.define_singleton_method(:run_simple) { |_options| targets << rhost }
      dispatcher.cmd_run('rhost=192.0.2.11')
      expect(targets).to eq(['192.0.2.11'])
    end

    it 'rejects a target list before starting any module instance' do
      mod.define_singleton_method(:run_simple) { |_options| raise 'Unexpected module execution' }
      expect(dispatcher.cmd_run('rhosts=192.0.2.10 192.0.2.11')).to be(false)
    end
  end
end

RSpec.describe 'Calendar session teardown' do
  include_context 'Msf::Simple::Framework#modules loading'
  let(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'admin/smtp/zimbra_ical_calendar_forgery') }

  %i[check_simple run_simple].each do |operation|
    it "ends the authenticated session after #{operation} fails identity lookup" do
      mod.datastore.merge!('RHOSTS' => '192.0.2.10', 'AutoCheck' => false, 'MAILFROM' => 'sender@example.test', 'MAILTO' => 'owner@example.test', 'ORGANIZER' => 'organizer@example.test', 'SUBJECT' => 'Meeting', 'VERIFY_USERNAME' => 'owner@example.test', 'VERIFY_PASSWORD' => 'synthetic')
      operations = []
      wire = lambda do |options, *_args|
        name = Nokogiri::XML(options.fetch('data')).at_xpath('/*[local-name()="Envelope"]/*[local-name()="Body"]/*').name
        operations << name
        reply = Rex::Proto::Http::Response.new(200)
        content = case name
                  when 'AuthRequest'
                    '<AuthResponse xmlns="urn:zimbraAccount"><authToken>audit-token</authToken></AuthResponse>'
                  when 'EndSessionRequest'
                    '<EndSessionResponse xmlns="urn:zimbraAccount"/>'
                  else
                    '<GetInfoResponse xmlns="urn:zimbraAccount"/>'
                  end
        reply.body = '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"><soap:Body>' + content + '</soap:Body></soap:Envelope>'
        reply
      end
      configure = lambda do |instance|
        allow(instance).to receive(:zimbra_soap_http_request, &wire)
        allow(instance).to receive(:zimbra_smtp_probe).and_return(status: :success)
        allow(instance).to receive(:report_verification_service)
        allow(instance).to receive(:store_valid_credential)
      end
      configure.call(mod)
      if operation == :run_simple
        mod.run_simple('RunAsJob' => false) { |copy| configure.call(copy) }
      else
        mod.check_simple
      end
      expect(operations).to eq(%w[AuthRequest GetInfoRequest EndSessionRequest])
    end
  end
end

RSpec.describe 'Calendar session cancellation' do
  include_context 'Msf::Simple::Framework#modules loading'
  let(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'admin/smtp/zimbra_ical_calendar_forgery') }

  before do
    mod.datastore.merge!('RHOSTS' => '192.0.2.10', 'AutoCheck' => false, 'MAILFROM' => 'sender@example.test', 'MAILTO' => 'owner@example.test', 'ORGANIZER' => 'organizer@example.test', 'SUBJECT' => 'Meeting', 'VERIFY_USERNAME' => 'owner@example.test', 'VERIFY_PASSWORD' => 'synthetic')
    allow(mod).to receive(:zimbra_smtp_probe).and_return(status: :success)
    allow(mod).to receive(:report_verification_service)
    allow(mod).to receive(:store_valid_credential)
    reply = Rex::Proto::Http::Response.new(200)
    reply.body = '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"><soap:Body><AuthResponse xmlns="urn:zimbraAccount"><authToken>returned-token</authToken></AuthResponse></soap:Body></soap:Envelope>'
    allow(mod).to receive(:zimbra_soap_http_request).and_return(reply)
    allow(mod).to receive(:zimbra_end_session).and_return(status: :success)
  end

  %i[check run].each do |operation|
    %i[interrupt kill].each do |cancellation|
      it "ends the session after #{cancellation} at authentication return during #{operation}" do
        fired = false
        requested = false
        requests = Queue.new
        canceller = Thread.new do
          target = requests.pop
          cancellation == :kill ? target.kill : target.raise(Interrupt, 'authentication return')
          requested = true
        end
        tracer = TracePoint.new(:return) do |event|
          next unless !fired && event.self.equal?(mod) && event.method_id == :zimbra_authenticate && event.return_value[:status] == :success

          fired = true
          requests << Thread.current
          Thread.pass until requested
        end
        worker = Thread.new do
          tracer.enable { mod.public_send(operation) }
        rescue Interrupt
          nil
        end
        expect(worker.join(5)).to eq(worker)
        expect(fired).to be(true)
        expect(mod).to have_received(:zimbra_end_session).with('returned-token').once
        expect(mod.instance_variable_get(:@zimbra_owned_sessions)).to be_empty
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
