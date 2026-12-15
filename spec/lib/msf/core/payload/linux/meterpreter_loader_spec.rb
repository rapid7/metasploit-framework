require 'spec_helper'

RSpec.describe Msf::Payload::Linux::MeterpreterLoader do
  [
    ['x86', 1, 1, 3], ['x64', 2, 1, 62], ['armle', 1, 1, 40],
    ['aarch64', 2, 1, 183], ['mipsle', 1, 1, 8],
    ['mipsbe', 1, 2, 8], ['mips64', 2, 2, 8]
  ].each do |architecture, elf_class, byte_order, machine|
    context "for #{architecture}" do
      subject(:image) { loader.stage_meterpreter(options) }

      let(:loader) do
        Class.new(Msf::Payload) do
          include Msf::Payload::Stager
          include Msf::Payload::Linux::MeterpreterLoader
        end.new('Platform' => 'linux', 'Arch' => architecture)
      end
      let(:options) do
        {
          uuid: Msf::Payload::UUID.new(arch: architecture, platform: 'linux'),
          session_guid: '0123456789abcdef', inherited_transport: true
        }
      end

      it 'generates a process image with the requested ELF ABI' do
        expect([
          image.byteslice(0, 4), image.getbyte(4), image.getbyte(5),
          image.byteslice(18, 2).unpack1(byte_order == 1 ? 'v' : 'n')
        ]).to eq(["\x7fELF", elf_class, byte_order, machine])
      end
    end
  end
end
