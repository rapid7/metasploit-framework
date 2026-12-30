require 'spec_helper'

RSpec.describe 'SIP Endpoint Scanner (UDP)' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject do
    load_and_create_module(
      module_type: 'auxiliary',
      reference_name: 'scanner/sip/options'
    )
  end

  # Replies to the address in the Via header instead of the source of the packet
  let(:server) { UDPSocket.new.tap { |s| s.bind('127.0.0.1', 0) } }
  let(:responses) { [] }

  let!(:server_thread) do
    Thread.new do
      loop do
        request, = server.recvfrom(65535)
        next unless request.start_with?('OPTIONS ')

        host, port = request.match(%r{^Via: SIP/2\.0/UDP ([^:;]+):(\d+)}).captures
        server.send("SIP/2.0 200 OK\r\nServer: test\r\n\r\n", 0, host, port.to_i)
      end
    end
  end

  before do
    subject.datastore['RPORT'] = server.local_address.ip_port
    subject.datastore['ScannerRecvWindow'] = 1
    allow(subject).to receive(:inside_workspace_boundary?).and_return(true)
    allow(subject).to receive(:print_status)
    allow(subject).to receive(:report_response) { |data, *| responses << data }
  end

  after do
    server_thread.kill.join
    server.close
  end

  it 'receives replies sent to the address in the Via header' do
    subject.run_batch(['127.0.0.1'])
    expect(responses).to contain_exactly(start_with('SIP/2.0 200 OK'))
  end
end
