# frozen_string_literal: true

##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
##

module MetasploitModule
  CachedSize = :dynamic

  include Msf::Payload::Single
  include Msf::Payload::CustomExecutable

  def initialize(info = {})
    super(
      merge_info(
        info,
        'Name' => 'Custom Executable',
        'Description' => %q{
          Serve and execute an existing executable through a fetch payload adapter.
          PAYLOADFILE is read unchanged, without generating a Metasploit executable
          or starting a session handler. Select a fixed-architecture fetch payload
          matching the executable's platform and architecture. Fetch payloads
          validate the executable headers before serving the file. Windows SMB
          fetch requires a DLL; other Windows fetch transports require an EXE.
        },
        'Author' => [
          'OpenAI' # Module implementation
        ],
        'License' => MSF_LICENSE,
        'Platform' => info['AdaptedPlatform'] || %w[linux win],
        'Arch' => info['AdaptedArch'] || ARCH_ANY,
        'Handler' => Msf::Handler::None
      )
    )
  end
end
