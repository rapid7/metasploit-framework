require 'spec_helper'
require 'msf/base/sessions/mettle_config'

RSpec.describe Msf::Sessions::MettleConfig do
  subject(:loader) { loader_class.new }

  let(:loader_class) do
    Class.new(Msf::Payload) do
      include Msf::Payload::Stager
      include Msf::Payload::Linux::X64::MeterpreterLoader
    end
  end
  let(:meterpreter) { Rex::Post::Meterpreter }
  let(:uuid) { Msf::Payload::UUID.new(arch: ARCH_X64, platform: 'linux') }
  let(:guid) { '0123456789abcdef' }
  let(:options) { { uuid: uuid, scheme: 'tcp', session_guid: guid } }
  let(:config) { loader.generate_config(options) }
  let(:packet) do
    meterpreter::Packet.new.tap do |value|
      value.add_raw(config.fetch(:config_block))
      value.from_r
    end
  end

  before do
    loader.datastore['LHOST'] = '192.0.2.10'
    loader.datastore['LPORT'] = 4444
    loader.datastore['SessionExpirationTimeout'] = 321
  end

  it 'preserves the supplied session GUID in both configuration formats' do
    expect([Base64.strict_decode64(config.fetch(:session_guid)), packet.get_tlv_value(meterpreter::TLV_TYPE_SESSION_GUID)]).to eq([guid, guid])
  end

  it 'keeps the configured session expiration' do
    expect(packet.get_tlv_value(meterpreter::TLV_TYPE_SESSION_EXPIRY)).to eq(321)
  end

  it 'does not add a transport to a staged socket payload' do
    expect(packet.get_tlvs(meterpreter::TLV_TYPE_C2)).to be_empty
  end

  context 'with an inherited transport' do
    let(:options) { super().merge(stageless: true, inherited_transport: true) }

    it 'does not add a new connection' do
      expect(packet.get_tlvs(meterpreter::TLV_TYPE_C2)).to be_empty
    end
  end

  context 'with explicit transport configuration' do
    let(:options) do
      super().merge(stageless: true, transport_config: [
        {
          scheme: 'tcp', lhost: '192.0.2.20', lport: 5555,
          comm_timeout: 15, retry_total: 20, retry_wait: 2
        }
      ])
    end

    it 'uses the supplied transport instead of the datastore endpoint' do
      transport = packet.get_tlv(meterpreter::TLV_TYPE_C2)
      expect([config[:uri], transport.get_tlv_value(meterpreter::TLV_TYPE_C2_URL)]).to eq(['tcp://192.0.2.20:5555'] * 2)
    end
  end

  context 'with a stageless HTTP payload' do
    let(:options) { super().merge(stageless: true, scheme: 'http') }

    it 'includes the HTTP registration URL' do
      url = packet.get_tlv(meterpreter::TLV_TYPE_C2).get_tlv_value(meterpreter::TLV_TYPE_C2_URL)
      expect(loader.process_uri_resource(URI(url).path)[:mode]).to eq(:init_connect)
    end
  end

  context 'with an invalid session GUID' do
    let(:options) { super().merge(session_guid: 'short') }

    it 'rejects a value that cannot fit the protocol field' do
      expect { config }.to raise_error(ArgumentError, 'Session GUID must be 16 bytes')
    end
  end
end
