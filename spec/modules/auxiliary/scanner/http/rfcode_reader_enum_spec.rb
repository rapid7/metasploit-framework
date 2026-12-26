require 'rspec'

RSpec.describe 'RFCode Reader Enum' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject do
    load_and_create_module(
      module_type: 'auxiliary',
      reference_name: 'scanner/http/rfcode_reader_enum'
    )
  end

  let(:rhost) { '192.0.2.1' }
  let(:rport) { 8080 }
  let(:user) { 'admin' }
  let(:pass) { 'admin' }

  describe '#do_login' do
    before do
      allow(subject).to receive(:rhost).and_return(rhost)
      allow(subject).to receive(:rport).and_return(rport)
      allow(subject).to receive(:vprint_status)
      allow(subject).to receive(:vprint_error)
      allow(subject).to receive(:print_good)
      allow(subject).to receive(:collect_info)
      allow(subject).to receive(:report_cred)
    end

    context 'when no response is received' do
      before do
        allow(subject).to receive(:send_request_cgi).and_return(nil)
      end

      it 'logs a no response failure without raising' do
        expect(subject).to receive(:vprint_error).with("FAILED LOGIN - #{user.inspect}:#{pass.inspect} - no response received")
        expect(subject).not_to receive(:print_good)
        expect(subject).not_to receive(:report_cred)

        expect(subject.do_login(user, pass)).to be_nil
      end
    end

    context 'when a 401 response is received' do
      let(:res) { instance_double(Rex::Proto::Http::Response, code: 401) }

      before do
        allow(subject).to receive(:send_request_cgi).and_return(res)
      end

      it 'logs a failed login with the response code' do
        expect(subject).to receive(:vprint_error).with("#{rhost}:#{rport} - FAILED LOGIN - #{user.inspect}:#{pass.inspect} with code 401")
        expect(subject).not_to receive(:print_good)
        expect(subject).not_to receive(:report_cred)

        expect(subject.do_login(user, pass)).to be_nil
      end
    end

    context 'when a non-401 response is received' do
      let(:res) { instance_double(Rex::Proto::Http::Response, code: 200) }

      before do
        allow(subject).to receive(:send_request_cgi).and_return(res)
      end

      it 'logs success, collects info, reports credentials, and returns :next_user' do
        expect(subject).to receive(:print_good).with("#{rhost}:#{rport} - SUCCESSFUL LOGIN - #{user.inspect}:#{pass.inspect}")
        expect(subject).to receive(:collect_info).with(user, pass)
        expect(subject).to receive(:report_cred).with(
          ip: rhost,
          port: rport,
          service_name: 'RFCode Reader',
          user: user,
          password: pass,
          proof: '200'
        )

        expect(subject.do_login(user, pass)).to eq(:next_user)
      end
    end
  end
end
