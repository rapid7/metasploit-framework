require 'spec_helper'
require 'tempfile'

RSpec.describe Msf::Payload::CustomExecutable do
  subject(:payload) { Class.new(Msf::Payload).include(described_class).new(payload_info) }

  let(:payload_info) { {} }
  let(:payload_bytes) { "\x7fELF\x00custom\xff".b }
  let(:payload_file) do
    Tempfile.new('custom-payload').tap do |file|
      file.binmode
      file.write(payload_bytes)
      file.flush
    end
  end

  before { payload.datastore['PAYLOADFILE'] = payload_file.path }
  after { payload_file.close! }

  it 'requires a local payload path' do
    expect(payload.options['PAYLOADFILE']).to have_attributes(required: true, type: 'path')
  end

  it 'returns the exact binary file contents' do
    expect(payload.generate).to eq(payload_bytes)
  end

  it 'reads the current file on each generation' do
    payload.generate
    payload_file.rewind
    payload_file.truncate(0)
    payload_file.write("MZ\x00updated".b)
    payload_file.flush

    expect(payload.generate).to eq("MZ\x00updated".b)
  end

  it 'rejects an unset path' do
    payload.datastore['PAYLOADFILE'] = nil

    expect { payload.generate }.to raise_error(RuntimeError, /PAYLOADFILE must name an existing regular file/)
  end

  it 'rejects a missing file' do
    payload.datastore['PAYLOADFILE'] = "#{payload_file.path}.missing"

    expect { payload.generate }.to raise_error(RuntimeError, /PAYLOADFILE must name an existing regular file/)
  end

  it 'rejects a directory' do
    payload.datastore['PAYLOADFILE'] = File.dirname(payload_file.path)

    expect { payload.generate }.to raise_error(RuntimeError, /PAYLOADFILE must name an existing regular file/)
  end

  it 'rejects an empty file' do
    payload_file.truncate(0)

    expect { payload.generate }.to raise_error(RuntimeError, /PAYLOADFILE is empty/)
  end

  it 'reports a file read failure with its operation and path' do
    allow(File).to receive(:binread).with(payload_file.path).and_raise(Errno::EACCES)

    expect { payload.generate }.to raise_error(RuntimeError, /Failed to read PAYLOADFILE #{Regexp.escape(payload_file.path)}/)
  end

  describe 'fetch architecture validation' do
    let(:adapted_platform) { 'linux' }
    let(:adapted_arch) { ARCH_X64 }
    let(:payload_info) { { 'AdaptedPlatform' => adapted_platform, 'AdaptedArch' => adapted_arch } }
    let(:template_name) { 'template_x64_linux.bin' }
    let(:payload_bytes) { File.binread(File.join(Msf::Config.data_directory, 'templates', template_name)) }

    [
      [ARCH_X86, 'template_x86_linux.bin'],
      [ARCH_X64, 'template_x64_linux.bin'],
      [ARCH_ARMLE, 'template_armle_linux.bin'],
      [ARCH_ARMBE, 'template_armbe_linux.bin'],
      [ARCH_AARCH64, 'template_aarch64_linux.bin'],
      [ARCH_MIPSLE, 'template_mipsle_linux.bin'],
      [ARCH_MIPSBE, 'template_mipsbe_linux.bin'],
      [ARCH_MIPS64, 'template_mips64_linux.bin'],
      [ARCH_PPC, 'template_ppc_linux.bin'],
      [ARCH_PPC64, 'template_ppc64_linux.bin'],
      [ARCH_RISCV32LE, 'template_riscv32le_linux.bin'],
      [ARCH_RISCV64LE, 'template_riscv64le_linux.bin'],
      [ARCH_LOONGARCH64, 'template_loongarch64_linux.bin']
    ].each do |architecture, template|
      context "with a matching Linux #{architecture} ELF" do
        let(:adapted_arch) { architecture }
        let(:template_name) { template }

        it 'returns the original executable unchanged' do
          expect(payload.generate).to eq(payload_bytes)
        end
      end
    end

    [
      [ARCH_X86, 'template_x86_windows.exe'],
      [ARCH_X64, 'template_x64_windows.exe'],
      [ARCH_AARCH64, 'template_aarch64_windows.exe']
    ].each do |architecture, template|
      context "with a matching Windows #{architecture} EXE" do
        let(:adapted_platform) { 'win' }
        let(:adapted_arch) { architecture }
        let(:template_name) { template }

        it 'returns the original executable unchanged' do
          expect(payload.generate).to eq(payload_bytes)
        end
      end
    end

    context 'with an ET_DYN ELF image' do
      let(:template_name) { 'template_x64_linux_dll.bin' }

      it 'allows the ELF type used by position-independent executables' do
        expect(payload.generate).to eq(payload_bytes)
      end
    end

    context 'with a 32-bit ELF selected for x64' do
      let(:template_name) { 'template_x86_linux.bin' }

      it 'reports the selected and detected architectures' do
        expect { payload.generate }.to raise_error(RuntimeError, %r{Invalid PAYLOADFILE for linux/x64: File architecture is x86})
      end

      it 'does not let generation options override the selected architecture' do
        expect { payload.generate(arch: ARCH_X86) }.to raise_error(RuntimeError, %r{Invalid PAYLOADFILE for linux/x64})
      end
    end

    context 'with a big-endian MIPS ELF selected for little-endian MIPS' do
      let(:adapted_arch) { ARCH_MIPSLE }
      let(:template_name) { 'template_mipsbe_linux.bin' }

      it 'rejects the byte-order mismatch' do
        expect { payload.generate }.to raise_error(RuntimeError, /File architecture is mipsbe/)
      end
    end

    context 'with a 32-bit RISC-V ELF selected for 64-bit RISC-V' do
      let(:adapted_arch) { ARCH_RISCV64LE }
      let(:template_name) { 'template_riscv32le_linux.bin' }

      it 'rejects the word-size mismatch' do
        expect { payload.generate }.to raise_error(RuntimeError, /File architecture is riscv32le/)
      end
    end

    context 'with a Windows EXE selected for Linux' do
      let(:template_name) { 'template_x64_windows.exe' }

      it 'rejects the file format' do
        expect { payload.generate }.to raise_error(RuntimeError, %r{Invalid PAYLOADFILE for linux/x64: Invalid magic number})
      end
    end

    context 'with a truncated ELF identification' do
      let(:payload_bytes) { "\x7fELF".b }

      it 'reports a truncated ELF header' do
        expect { payload.generate }.to raise_error(RuntimeError, /ELF header is truncated/)
      end
    end

    context 'with a truncated 64-bit ELF header' do
      let(:payload_bytes) { super().byteslice(0, 52) }

      it 'reports a validation failure instead of a file read failure' do
        expect { payload.generate }.to raise_error(RuntimeError, %r{Invalid PAYLOADFILE for linux/x64})
      end
    end

    [
      ['class', 4, "\x00".b, /Invalid EI_CLASS/],
      ['byte order', 5, "\x00".b, /Invalid EI_DATA/],
      ['identification version', 6, "\x00".b, /invalid size or version/],
      ['header version', 20, [0].pack('V'), /invalid size or version/],
      ['header size', 52, [52].pack('v'), /invalid size or version/]
    ].each do |field, offset, value, reason|
      context "with an invalid ELF #{field}" do
        let(:payload_bytes) { super().tap { |data| data[offset, value.bytesize] = value } }

        it 'reports a payload configuration error' do
          expect { payload.generate }.to raise_error(RuntimeError, %r{\Abad-config: Invalid PAYLOADFILE for linux/x64: .*#{reason}})
        end
      end
    end

    context 'with an ELF relocatable object' do
      let(:payload_bytes) { super().tap { |data| data[16, 2] = [1].pack('v') } }

      it 'rejects a non-executable ELF type' do
        expect { payload.generate }.to raise_error(RuntimeError, /ELF must be an executable/)
      end
    end

    context 'with an unknown ELF machine' do
      let(:payload_bytes) { super().tap { |data| data[18, 2] = [0xffff].pack('v') } }

      it 'reports the unsupported architecture fields' do
        expect { payload.generate }.to raise_error(RuntimeError, /Unsupported ELF architecture \(machine=65535, class=64, byte order=little\)/)
      end
    end

    context 'with Windows fetch' do
      let(:adapted_platform) { 'win' }
      let(:template_name) { 'template_x64_windows.exe' }

      context 'with an ELF file' do
        let(:template_name) { 'template_x64_linux.bin' }

        it 'rejects the file format' do
          expect { payload.generate }.to raise_error(RuntimeError, %r{Invalid PAYLOADFILE for win/x64})
        end
      end

      context 'with an x64 EXE selected for ARM64' do
        let(:adapted_arch) { ARCH_AARCH64 }

        it 'compares the machine type rather than just pointer width' do
          expect { payload.generate }.to raise_error(RuntimeError, %r{Invalid PAYLOADFILE for win/aarch64: File architecture is x64})
        end
      end

      context 'with a DLL' do
        let(:template_name) { 'template_x64_windows.dll' }

        it 'rejects an image that cannot be launched as an EXE' do
          expect { payload.generate }.to raise_error(RuntimeError, /PE must be an executable image, not a DLL/)
        end
      end

      context 'with a truncated DOS header' do
        let(:payload_bytes) { 'MZ'.b }

        it 'reports the truncated DOS header' do
          expect { payload.generate }.to raise_error(RuntimeError, /PE DOS header is truncated/)
        end
      end

      context 'with an out-of-bounds PE header offset' do
        let(:payload_bytes) { super().tap { |data| data[60, 4] = [data.bytesize].pack('V') } }

        it 'rejects the invalid PE header offset' do
          expect { payload.generate }.to raise_error(RuntimeError, /PE file header is outside the file/)
        end
      end

      context 'with a PE header offset inside the DOS header' do
        let(:payload_bytes) { super().tap { |data| data[60, 4] = [0].pack('V') } }

        it 'rejects the overlapping PE header' do
          expect { payload.generate }.to raise_error(RuntimeError, /PE file header is outside the file/)
        end
      end

      context 'with an invalid PE signature' do
        let(:payload_bytes) do
          super().tap do |data|
            offset = data.byteslice(60, 4).unpack1('V')
            data[offset, 4] = "PX\x00\x00".b
          end
        end

        it 'converts the parser error to a payload configuration error' do
          expect { payload.generate }.to raise_error(RuntimeError, %r{\Abad-config: Invalid PAYLOADFILE for win/x64: Couldn't find the PE magic})
        end
      end

      context 'without the executable-image characteristic' do
        let(:payload_bytes) do
          super().tap do |data|
            offset = data.byteslice(60, 4).unpack1('V') + Rex::PeParsey::PeBase::IMAGE_FILE_HEADER_SIZE - 2
            characteristics = data.byteslice(offset, 2).unpack1('v')
            data[offset, 2] = [characteristics & ~0x0002].pack('v')
          end
        end

        it 'rejects a PE image that is not executable' do
          expect { payload.generate }.to raise_error(RuntimeError, /PE must be an executable image, not a DLL/)
        end
      end

      context 'with a truncated optional header' do
        let(:payload_bytes) do
          data = super()
          offset = data.byteslice(60, 4).unpack1('V') + Rex::PeParsey::PeBase::IMAGE_FILE_HEADER_SIZE
          data.byteslice(0, offset + 2)
        end

        it 'rejects the incomplete PE header' do
          expect { payload.generate }.to raise_error(RuntimeError, /PE optional header is missing or truncated/)
        end
      end

      context 'with an inconsistent optional-header magic' do
        let(:payload_bytes) do
          super().tap do |data|
            offset = data.byteslice(60, 4).unpack1('V') + Rex::PeParsey::PeBase::IMAGE_FILE_HEADER_SIZE
            data[offset, 2] = [Rex::PeParsey::PeBase::IMAGE_NT_OPTIONAL_HDR32_MAGIC].pack('v')
          end
        end

        it 'rejects conflicting PE machine and word-size fields' do
          expect { payload.generate }.to raise_error(RuntimeError, /Unsupported PE architecture \(machine=0x8664, optional header=0x010b\)/)
        end
      end
    end
  end
end
