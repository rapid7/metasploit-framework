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
    allow(subject).to receive(:report_host)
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

  it 'ignores a MAC and IP field that is too short' do
    info = info_for(reply([0x02, 4].pack('Cn') + "\x04\x18\xd6\x0a".b + [0x0b, 6].pack('Cn') + 'router'))

    expect(info).to include('router')
    expect(info).not_to include('macs')
  end

  it 'stops on a field header cut short' do
    expect { info_for(reply(mac_ip_field + "\x0c\x00".b)) }.not_to raise_error
  end

  describe 'host reporting' do
    def reported_host(data)
      reported = nil
      allow(subject).to receive(:print_good)
      allow(subject).to receive(:report_service)
      allow(subject).to receive(:report_host) { |opts| reported = opts }
      subject.scanner_process(data, '192.0.2.1', 10001)
      reported
    end

    let(:name_field) { [0x0b, 6].pack('Cn') + 'router' }
    let(:firmware) { 'EdgeRouter.ER-e50.v1.10.7.5127989.181001.1227' }
    let(:firmware_field) { [0x03, firmware.length].pack('Cn') + firmware }
    let(:version_field) { [0x16, 7].pack('Cn') + '11.1.11' }
    let(:scanned_field) { [0x02, 10].pack('Cn') + "\x0e\x18\xd6\x0a\x0b\x0c\xc0\x00\x02\x01".b }

    it 'reports the name, MAC, firmware version and app version' do
      expect(reported_host(reply(scanned_field + name_field + firmware_field + version_field))).to eq(
        host: '192.0.2.1', name: 'router', mac: '0e:18:d6:0a:0b:0c', os_name: 'Ubiquiti Edge', os_sp: 'v1.10.7', info: 'App version: 11.1.11'
      )
    end

    it 'reports the MAC of the scanned address' do
      expect(reported_host(reply(mac_ip_field + scanned_field))[:mac]).to eq('0e:18:d6:0a:0b:0c')
    end

    it 'does not report a MAC that belongs to another address' do
      primary = [0x2f, 10].pack('Cn') + "\x0a\x18\xd6\x0a\x0b\x0c\xc0\xa8\x01\x01".b
      expect(reported_host(reply(mac_ip_field + primary))).not_to include(:mac)
    end

    it 'does not report a firmware string without a version in it' do
      expect(reported_host(reply([0x03, 6].pack('Cn') + 'custom'))).not_to include(:os_sp)
    end

    it 'reads a firmware version without a v in front' do
      expect(reported_host(reply([0x03, 6].pack('Cn') + '1.1.11'))[:os_sp]).to eq('1.1.11')
    end

    it 'reports Unifi for a firmware version without a product name' do
      expect(reported_host(reply([0x03, 6].pack('Cn') + '1.1.11'))[:os_name]).to eq('Ubiquiti Unifi')
    end

    it 'reports Unifi for a Cloud Key, which also has a v in its firmware version' do
      cloud_key = 'UCK.mtk7623.v0.12.0.29a26c9.181001.1444'
      expect(reported_host(reply([0x03, cloud_key.length].pack('Cn') + cloud_key))[:os_name]).to eq('Ubiquiti Unifi')
    end

    it 'reads the version from a firmware string with a hotfix suffix' do
      hotfix = 'EdgeRouter.ER-e50.v1.9.7+hotfix.4.5024279.171006.0255'
      expect(reported_host(reply([0x03, hotfix.length].pack('Cn') + hotfix))[:os_sp]).to eq('v1.9.7')
    end

    it 'leaves out fields the device did not send' do
      expect(reported_host(reply(name_field))).to eq(host: '192.0.2.1', name: 'router', os_name: 'Ubiquiti Unifi')
    end

    it 'replaces bytes that are not valid UTF-8' do
      expect(reported_host(reply([0x0b, 3].pack('Cn') + "ap\xff".b))[:name]).to eq("ap\uFFFD")
    end
  end

  describe 'newer field types' do
    # field type and value captured from a UDM Pro, sanitized (#22359)
    let(:udm_fields) do
      [
        [0x2f, '001122334455cb00712a'],
        [0x32, '00112233445dcb00712a7b2274797065223a2257414e222c226e616d65223a2265746838222c22706c7567676564223a747275657d'],
        [0x32, '001122334456000000007b2274797065223a224c414e222c226e616d65223a2265746831222c22706c7567676564223a747275657d'],
        [0x06, '55444d2d50726f2d4578616d706c65'],
        [0x0a, '00196980'],
        [0x17, '00'],
        [0x0e, '01'],
        [0x0f, '00001ba8'],
        [0x16, '31312e312e3131'],
        [0x15, '55444d50524f'],
        [0x33, '34386631633261392d376233642d346538312d396130352d623664346532663839303132']
      ].map { |type, hex| [type, hex.length / 2].pack('Cn') + [hex].pack('H*') }.join
    end

    def service_info(data)
      reported = nil
      allow(subject).to receive(:print_good)
      allow(subject).to receive(:report_host)
      allow(subject).to receive(:report_service) { |opts| reported = opts[:info] }
      subject.scanner_process(data, '192.0.2.1', 10001)
      reported
    end

    let(:info) { service_info(reply(udm_fields + [0x0b, 15].pack('Cn') + 'UDM-Pro-Example')) }

    it 'reads the single value fields' do
      expect(info).to include(
        'model_short' => 'UDMPRO', 'version' => '11.1.11', 'uptime' => 1665408,
        'default_config' => false, 'wireless_mode' => 1, 'management_port' => 7080, 'uuid' => '48f1c2a9-7b3d-4e81-9a05-b6d4e2f89012'
      )
    end

    it 'collects the interface MACs' do
      expect(info['macs']).to eq(%w[00:11:22:33:44:55 00:11:22:33:44:56 00:11:22:33:44:5d])
    end

    it 'ignores the 0.0.0.0 address of interfaces without an IP' do
      expect(info['ips']).to eq(['203.0.113.42'])
    end

    it 'keeps the interface descriptions' do
      expect(info['interfaces']).to eq([
        { 'mac' => '00:11:22:33:44:5d', 'ip' => '203.0.113.42', 'type' => 'WAN', 'name' => 'eth8', 'plugged' => true },
        { 'mac' => '00:11:22:33:44:56', 'type' => 'LAN', 'name' => 'eth1', 'plugged' => true }
      ])
    end

    it 'skips the description of an interface when it is not valid JSON' do
      broken = [0x32, 14].pack('Cn') + "\x04\x18\xd6\x0a\x0b\x0c\xc0\xa8\x01\x02{\"a\"".b
      expect(info_for(reply(broken))).to include('04:18:d6:0a:0b:0c').and(satisfy { |printed| !printed.include?('interfaces') })
    end

    it 'replaces invalid UTF-8 in an interface description' do
      description = "{\"name\":\"e\xff\"}".b
      field = [0x32, 10 + description.length].pack('Cn') + mac_ip_field[3..] + description
      expect(service_info(reply(field))['interfaces'].first['name']).to eq("e\uFFFD")
    end

    it 'ignores an interface description that is nested too deeply' do
      description = '{"a":' * 99 + '1' + '}' * 99
      field = [0x32, 10 + description.length].pack('Cn') + mac_ip_field[3..] + description
      expect(service_info(reply(field))).not_to include('interfaces')
    end

    it 'leaves all zero MACs out' do
      zero_mac = [0x01, 6].pack('Cn') + "\x00".b * 6
      expect(info_for(reply(zero_mac + mac_ip_field))).not_to include('00:00:00:00:00:00')
    end

    it 'escapes control characters in the verbose output' do
      messages = []
      allow(subject).to receive(:vprint_status) { |msg| messages << msg }
      info_for(reply([0x0b, 6].pack('Cn') + "ap\e[2J"))
      expect(messages).to eq(['192.0.2.1:10001 Name (type 11): ap\e[2J'])
    end

    it 'prints each field when verbose' do
      messages = []
      allow(subject).to receive(:vprint_status) { |msg| messages << msg }
      info_for(reply(udm_fields))
      expect(messages).to include('192.0.2.1:10001 Uptime in seconds (type 10): 1665408', '192.0.2.1:10001 Management port (type 15): 7080')
    end

    it 'does not report the device name as a username' do
      expect(info).not_to include('username')
    end
  end
end
