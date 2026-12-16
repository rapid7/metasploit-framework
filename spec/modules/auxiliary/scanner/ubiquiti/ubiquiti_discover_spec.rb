require 'rspec'

RSpec.describe 'ubiquiti_discover' do
  include_context 'Msf::Simple::Framework#modules loading'

  let(:subject) do
    load_and_create_module(
      module_type: 'auxiliary',
      reference_name: 'scanner/ubiquiti/ubiquiti_discover'
    )
  end

  let(:mac_ip_field) { [0x02, 10].pack('Cn') + "\x04\x18\xd6\x0a\x0b\x0c\xc0\xa8\x01\x02".b }

  # discovery reply: type 1 header with the length of the fields that follow
  def reply(fields)
    [1, fields.bytesize].pack('vn') + fields
  end

  def info_for(data)
    printed = []
    allow(subject).to receive(:print_good) { |msg| printed << msg }
    allow(subject).to receive(:report_service)
    subject.scanner_process(data, '192.0.2.1', 10001)
    printed.join
  end

  it 'reads every field and prints zero padded MACs' do
    info = info_for(reply(mac_ip_field + [0x0c, 4].pack('Cn') + 'E300'))

    expect(info).to include('04:18:d6:0a:0b:0c', '192.168.1.2', 'E300')
  end

  it 'skips a field that claims more data than the reply has left' do
    info = info_for(reply(mac_ip_field + [0x0c, 10].pack('Cn') + 'E'))

    expect(info).to include('04:18:d6:0a:0b:0c')
    expect(info).not_to include('model_short')
  end

  it 'handles a reply without MAC or IP fields' do
    info = info_for(reply([0x0b, 6].pack('Cn') + 'router'))

    expect(info).to include('router')
    expect(info).not_to include('macs')
  end

  it 'reads a MAC only field with leading zero bytes' do
    info = info_for(reply([0x01, 6].pack('Cn') + "\x00\x18\x0a\x01\x02\x03".b))

    expect(info).to include('00:18:0a:01:02:03')
  end

  it 'ignores a MAC field that is not six bytes' do
    info = info_for(reply([0x01, 1].pack('Cn') + "\x04".b + [0x0b, 6].pack('Cn') + 'router'))

    expect(info).to include('router')
    expect(info).not_to include('macs')
  end

  it 'stops on a field header cut short' do
    expect { info_for(reply(mac_ip_field + "\x0c\x00".b)) }.not_to raise_error
  end
end
