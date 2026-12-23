require 'spec_helper'

RSpec.describe Msf::Payload::Linux::X64::MeterpreterLoader do
  subject(:loader) do
    Class.new(Msf::Payload) do
      include Msf::Payload::Stager
      include Msf::Payload::Linux::X64::MeterpreterLoader
    end.new
  end

  let(:options) do
    {
      uuid: Msf::Payload::UUID.new(arch: ARCH_X64, platform: 'linux'),
      session_guid: '0123456789abcdef', inherited_transport: true
    }
  end

  it 'generates an x86-64 ELF process image' do
    image = loader.stage_meterpreter(options)
    expect([image.byteslice(0, 6), image.byteslice(18, 2).unpack1('v')]).to eq(["\x7fELF\x02\x01", 62])
  end

  it 'retains the direct image-generation entry point' do
    image = loader.generate(options)
    expect([image.byteslice(0, 6), image.byteslice(18, 2).unpack1('v')]).to eq(["\x7fELF\x02\x01", 62])
  end
end
