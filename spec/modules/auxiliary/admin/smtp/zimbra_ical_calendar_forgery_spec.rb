require 'spec_helper'

RSpec.describe 'Zimbra iCalendar forgery verification' do
  include_context 'Msf::Simple::Framework#modules loading'

  let(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'admin/smtp/zimbra_ical_calendar_forgery') }
  let(:context) { { action: 'RSVP_FORGE', recipient: 'owner@example.test', organizer: 'owner@example.test', attendee: 'attendee@example.test', uid: 'calendar-uid', sequence: 2, partstat: 'DECLINED' } }
  let(:appointment) { { id: '300', folder: '10', recurring: false, organizer: 'owner@example.test', sequence: 1, attendees: { 'attendee@example.test' => 'NE' } } }

  before do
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
