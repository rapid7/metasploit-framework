require 'rspec'

RSpec.describe 'MySQL version scanner' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:mod) do
    load_and_create_module(
      module_type: 'auxiliary',
      reference_name: 'scanner/mysql/mysql_version'
    )
  end

  # Pre-handshake ERR packet (ER_HOST_NOT_PRIVILEGED, 1130): 0xff, error code (LE), message
  let(:message) { "Host '127.0.0.1' is not allowed to connect to this MySQL server" }
  let(:payload) { "\xff".b + [1130].pack('v') + message }
  let(:packet) { [payload.length].pack('V')[0, 3] + "\x00" + payload }

  before do
    mod.datastore['RHOSTS'] = '127.0.0.1'
    mod.datastore['RPORT'] = 3306
    allow(mod).to receive(:connect).and_return(double('sock', get_once: packet))
    allow(mod).to receive(:disconnect)
    allow(mod).to receive(:report_service)
  end

  it 'reports the error message without the error code byte' do
    expect(mod).to receive(:print_status).with("127.0.0.1:3306 is running MySQL, but responds with an error: #{message}")
    mod.run_host('127.0.0.1')
  end
end
