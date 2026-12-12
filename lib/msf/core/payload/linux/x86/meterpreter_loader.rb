# -*- coding: binary -*-
# frozen_string_literal: true

module Msf
  # Generates native x86 Mettle process images for migration.
  module Payload::Linux::X86::MeterpreterLoader
    include Msf::Sessions::MeterpreterOptions::Linux
    include Msf::Sessions::MettleConfig

    # @param info [Hash] Payload metadata
    # @return [void]
    def initialize(info = {})
      super(
        update_info(
          info,
          'Name' => 'Linux Mettle Process Image (x86)',
          'Description' => 'Generate an x86 Mettle process image and configuration',
          'Author' => ['sf', 'OJ Reeves'],
          'Platform' => 'linux',
          'Arch' => ARCH_X86
        )
      )
    end

    # @param opts [Hash] Mettle image and session configuration
    # @return [String] ELF process image
    def stage_meterpreter(opts = {})
      opts = mettle_logging_config(opts).merge(opts)
      MetasploitPayloads::Mettle.new('i486-linux-musl', generate_config(opts)).to_binary(:process_image)
    end
  end
end
