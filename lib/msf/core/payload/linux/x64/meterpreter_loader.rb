# -*- coding: binary -*-
# frozen_string_literal: true

module Msf
  # Generates native x64 Mettle process images for migration.
  module Payload::Linux::X64::MeterpreterLoader
    include Msf::Sessions::MeterpreterOptions::Linux
    include Msf::Sessions::MettleConfig

    # @param info [Hash] Payload metadata
    # @return [void]
    def initialize(info = {})
      super(
        update_info(
          info,
          'Name' => 'Linux Mettle Process Image (x64)',
          'Description' => 'Generate an x64 Mettle process image and configuration',
          'Author' => ['sf', 'OJ Reeves', 'msutovsky-r7'],
          'Platform' => 'linux',
          'Arch' => ARCH_X64
        )
      )
    end

    # @return [String] Base URI used when generating a new HTTP transport
    def luri
      ''
    end

    # @param opts [Hash] Mettle image and session configuration
    # @return [String] ELF process image
    def generate(opts = {})
      opts = mettle_logging_config(opts).merge(opts)
      MetasploitPayloads::Mettle.new('x86_64-linux-musl', generate_config(opts)).to_binary(:process_image)
    end

    # @param opts [Hash] Mettle image and session configuration
    # @return [String] ELF process image
    def stage_meterpreter(opts = {})
      generate(opts)
    end
  end
end
