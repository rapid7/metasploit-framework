# -*- coding: binary -*-
# frozen_string_literal: true

require 'rex/post/meterpreter/migration'

# Generates configured Mettle process images for Linux migration.
module Msf::Payload::Linux::MeterpreterLoader
  include Msf::Sessions::MeterpreterOptions::Linux
  include Msf::Sessions::MettleConfig

  # @return [String] Base URI used when generating a new HTTP transport
  def luri
    ''
  end

  # @param opts [Hash] Mettle image and session configuration
  # @return [String] ELF process image for the payload's architecture
  def stage_meterpreter(opts = {})
    target = Rex::Post::Meterpreter::Migration::ARCHITECTURES.fetch(arch.first)
    opts = mettle_logging_config(opts).merge(opts)
    MetasploitPayloads::Mettle.new(target.fetch(:triple), generate_config(opts)).to_binary(:process_image)
  end
end
