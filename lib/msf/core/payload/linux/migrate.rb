# frozen_string_literal: true

require 'rex/post/meterpreter/migration'

# Generates the child bootstrap for Mettle's Linux process injector.
module Msf::Payload::Linux::Migrate
  # @param _opts [Hash] Reserved generation options
  # @return [String] Position-independent migration bootstrap
  def generate(_opts = {})
    architecture = arch.first
    Rex::Post::Meterpreter::Migration::ARCHITECTURES.fetch(architecture)
    path = File.join(Msf::Config.data_directory, 'shellcode', 'linux', "migrate_#{architecture}.bin")
    File.binread(path)
  end
end
