require 'spec_helper'
require 'rex/payloads/meterpreter/config'

RSpec.describe Rex::Payloads::Meterpreter::Config do
  let(:meterpreter) { Rex::Post::Meterpreter }
  let(:transport) do
    meterpreter::GroupTlv.new(meterpreter::TLV_TYPE_C2).tap do |value|
      value.add_tlv(meterpreter::TLV_TYPE_C2_URL, 'https://192.0.2.10:8443/active/')
      value.add_tlv(meterpreter::TLV_TYPE_C2_UUID, 'active')
      value.add_tlv(meterpreter::TLV_TYPE_C2_HEADERS, "X-Review: retained\r\n")
      value.tlvs << meterpreter::GroupTlv.new(meterpreter::TLV_TYPE_C2_GET).tap do |profile|
        profile.add_tlv(meterpreter::TLV_TYPE_C2_PREFIX, 'prefix')
      end
    end
  end
  let(:options) do
    {
      uuid: Msf::Payload::UUID.new(arch: ARCH_X64, platform: 'linux'),
      session_guid: '0123456789abcdef', expiration: 600, transports: [transport]
    }
  end

  it 'round trips an entire C2 group without dropping nested configuration' do
    packet = meterpreter::Packet.new
    packet.add_raw(described_class.new(options).to_b)
    packet.from_r
    expect(packet.get_tlv(meterpreter::TLV_TYPE_C2).to_r).to eq(transport.to_r)
  end
end
