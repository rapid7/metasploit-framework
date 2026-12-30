# frozen_string_literal: true

require 'elftools'
require 'rex/peparsey'
require 'stringio'

# Supplies a complete executable to fetch payload adapters.
module Msf::Payload::CustomExecutable
  # elftools 1.3.1 does not define EM_RISCV. Assigned ELF machine values:
  # https://gabi.xinuos.com/elf/a-emachine.html
  ELF_MACHINE_RISCV = 243

  ELF_ARCHITECTURES = {
    [32, :little, ELFTools::Constants::EM::EM_386] => ARCH_X86,
    [64, :little, ELFTools::Constants::EM::EM_X86_64] => ARCH_X64,
    [32, :little, ELFTools::Constants::EM::EM_ARM] => ARCH_ARMLE,
    [32, :big, ELFTools::Constants::EM::EM_ARM] => ARCH_ARMBE,
    [64, :little, ELFTools::Constants::EM::EM_AARCH64] => ARCH_AARCH64,
    [32, :little, ELFTools::Constants::EM::EM_MIPS] => ARCH_MIPSLE,
    [32, :big, ELFTools::Constants::EM::EM_MIPS] => ARCH_MIPSBE,
    [64, :big, ELFTools::Constants::EM::EM_MIPS] => ARCH_MIPS64,
    [32, :big, ELFTools::Constants::EM::EM_PPC] => ARCH_PPC,
    [64, :big, ELFTools::Constants::EM::EM_PPC64] => ARCH_PPC64,
    [32, :little, ELF_MACHINE_RISCV] => ARCH_RISCV32LE,
    [64, :little, ELF_MACHINE_RISCV] => ARCH_RISCV64LE,
    [64, :little, ELFTools::Constants::EM::EM_LOONGARCH] => ARCH_LOONGARCH64
  }.freeze

  PE_ARCHITECTURES = {
    [Rex::PeParsey::PeBase::IMAGE_FILE_MACHINE_I386, Rex::PeParsey::PeBase::IMAGE_NT_OPTIONAL_HDR32_MAGIC] => ARCH_X86,
    [Rex::PeParsey::PeBase::IMAGE_FILE_MACHINE_AMD64, Rex::PeParsey::PeBase::IMAGE_NT_OPTIONAL_HDR64_MAGIC] => ARCH_X64,
    [Rex::PeParsey::PeBase::IMAGE_FILE_MACHINE_ARM64, Rex::PeParsey::PeBase::IMAGE_NT_OPTIONAL_HDR64_MAGIC] => ARCH_AARCH64
  }.freeze

  # COFF file characteristics identify executable images and DLLs.
  # https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#characteristics
  PE_EXECUTABLE_IMAGE = 0x0002
  PE_DLL = 0x2000

  # Registers the complete executable supplied by the operator.
  #
  # @param info [Hash] Payload metadata.
  # @return [void]
  def initialize(info = {})
    super
    register_options([
      Msf::OptPath.new('PAYLOADFILE', [true, 'Local executable to serve unchanged (Windows SMB requires a DLL); must match the selected platform and architecture'])
    ])
  end

  # Reads a complete executable without adding shellcode or executable headers.
  #
  # @param _opts [Hash] Payload generation options.
  # @return [String] The exact executable bytes.
  def generate(_opts = {})
    path = datastore['PAYLOADFILE']
    fail_with(Msf::Module::Failure::BadConfig, 'PAYLOADFILE must name an existing regular file') if path.to_s.empty? || !File.file?(path)

    data = File.binread(path)
    fail_with(Msf::Module::Failure::BadConfig, "PAYLOADFILE is empty: #{path}") if data.empty?

    validate_executable(data) if module_info['AdaptedArch']
    data
  rescue SystemCallError, IOError => e
    elog('Failed to read custom payload file', error: e)
    fail_with(Msf::Module::Failure::BadConfig, "Failed to read PAYLOADFILE #{path}: #{e.message}")
  end

  private

  def validate_executable(data)
    expected_platform = module_info['AdaptedPlatform']
    expected_arch = module_info['AdaptedArch']
    if expected_arch == ARCH_ANY
      raise Msf::ValidationError, 'Custom fetch payloads require a fixed architecture'
    end

    detected_arch = case expected_platform
                    when 'linux'
                      elf_architecture(data)
                    when 'win'
                      pe_architecture(data)
                    else
                      raise Msf::ValidationError, "Unsupported fetch platform: #{expected_platform}"
                    end
    return if detected_arch == expected_arch

    raise Msf::ValidationError, "File architecture is #{detected_arch}"
  rescue Msf::ValidationError, ELFTools::ELFError, Rex::PeParsey::PeError, EOFError => e
    elog('Failed to validate custom payload executable', error: e)
    fail_with(Msf::Module::Failure::BadConfig, "Invalid PAYLOADFILE for #{expected_platform}/#{expected_arch}: #{e.message}")
  end

  # ELF class, byte order and machine must agree; e_machine alone cannot
  # distinguish the supported ARM, MIPS, PowerPC and RISC-V variants.
  # https://gabi.xinuos.com/elf/02-eheader.html
  def elf_architecture(data)
    raise Msf::ValidationError, 'ELF header is truncated' if data.bytesize < 52

    elf = ELFTools::ELFFile.new(StringIO.new(data))
    header = elf.header
    unless header.e_ehsize.to_i == header.num_bytes && header.e_version.to_i == 1 && header.e_ident.ei_version.to_i == 1
      raise Msf::ValidationError, 'ELF header has an invalid size or version'
    end
    unless [ELFTools::Constants::ET::ET_EXEC, ELFTools::Constants::ET::ET_DYN].include?(header.e_type.to_i)
      raise Msf::ValidationError, 'ELF must be an executable or position-independent executable'
    end

    machine = header.e_machine.to_i
    ELF_ARCHITECTURES.fetch([elf.elf_class, elf.endian, machine]) do
      raise Msf::ValidationError, "Unsupported ELF architecture (machine=#{machine}, class=#{elf.elf_class}, byte order=#{elf.endian})"
    end
  end

  # Parse only the headers needed for architecture selection. Full PE loading
  # also parses directories and sections that do not affect this decision.
  # https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
  def pe_architecture(data)
    pe_base = Rex::PeParsey::PeBase
    raise Msf::ValidationError, 'PE DOS header is truncated' if data.bytesize < pe_base::IMAGE_DOS_HEADER_SIZE

    dos = pe_base::DosHeader.new(data.byteslice(0, pe_base::IMAGE_DOS_HEADER_SIZE))
    offset = dos.e_lfanew
    if offset < pe_base::IMAGE_DOS_HEADER_SIZE || offset + pe_base::IMAGE_FILE_HEADER_SIZE > data.bytesize
      raise Msf::ValidationError, 'PE file header is outside the file'
    end

    header = pe_base::FileHeader.new(data.byteslice(offset, pe_base::IMAGE_FILE_HEADER_SIZE))
    offset += pe_base::IMAGE_FILE_HEADER_SIZE
    if header.SizeOfOptionalHeader < 2 || offset + header.SizeOfOptionalHeader > data.bytesize
      raise Msf::ValidationError, 'PE optional header is missing or truncated'
    end

    dll_required = respond_to?(:fetch_protocol) && fetch_protocol == 'SMB'
    expected_characteristics = PE_EXECUTABLE_IMAGE | (dll_required ? PE_DLL : 0)
    unless (header.Characteristics & (PE_EXECUTABLE_IMAGE | PE_DLL)) == expected_characteristics
      reason = dll_required ? 'Windows SMB fetch requires a PE DLL' : 'PE must be an executable image, not a DLL'
      raise Msf::ValidationError, reason
    end

    magic = data.byteslice(offset, 2).unpack1('v')
    PE_ARCHITECTURES.fetch([header.Machine, magic]) do
      raise Msf::ValidationError, format('Unsupported PE architecture (machine=0x%<machine>04x, optional header=0x%<magic>04x)', machine: header.Machine, magic: magic)
    end
  end
end
