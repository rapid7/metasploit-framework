require 'spec_helper'

RSpec.describe 'Zimbra iCalendar forgery verification' do
  include_context 'Msf::Simple::Framework#modules loading'

  let(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'admin/smtp/zimbra_ical_calendar_forgery') }
  let(:context) { { action: 'RSVP_FORGE', recipient: 'owner@example.test', organizer: 'owner@example.test', attendee: 'attendee@example.test', uid: 'calendar-uid', sequence: 2 } }
  let(:appointment) { { id: '300', folder: '10', organizer: 'owner@example.test', sequence: 1, attendees: { 'attendee@example.test' => 'NE' } } }

  before do
    mod.datastore.merge!('RHOST' => '192.0.2.10', 'VERIFY_USERNAME' => 'owner@example.test', 'VERIFY_PASSWORD' => 'synthetic', 'AutoCheck' => false)
    allow(mod).to receive(:zimbra_authenticate).and_return(status: :success, token: 'token')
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
end
