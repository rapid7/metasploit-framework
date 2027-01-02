require 'spec_helper'
require 'metasploit/framework/ssh/platform'

RSpec.describe Metasploit::Framework::Ssh::Platform do
  describe '.get_platform_from_info' do
    [
      {
        info: 'uid=197616(vagrant) gid=197121(None) groups=197121(None),11(Authenticated Users),66048(LOCAL),66049(CONSOLE LOGON),4(INTERACTIVE),15(This Organization),545(Users),4095(CurrentSession),544(Administrators),559(Performance Log Users),405504(High Mandatory Level) MSYS_NT-10.0-17763 EC2AMAZ-PDSMQ8L 3.4.9.x86_64 2023-09-15 12:15 UTC x86_64 Msys ',
        expected: 'windows'
      }
    ].each do |test|
      it "correctly identifies #{test[:info]} as #{test[:expected]}" do
        expect(described_class.get_platform_from_info(test[:info])).to eq(test[:expected])
      end
    end

    it 'handles invalid UTF-8 bytes without raising ArgumentError' do
      cp866_windows = "\"id\" \xAD\xA5 \xEF\xA2\xAB\xEF\xA5\xE2\xE1\xEF\nMicrosoft Windows [\x82\xA5\xE0\xE1\xA8\xEF 10.0.19045]".dup.force_encoding(Encoding::UTF_8)
      expect(described_class.get_platform_from_info(cp866_windows)).to eq('windows')
    end
  end

  describe '.get_platform' do
    it 'identifies Windows when cmd output contains CP866 bytes' do
      ssh_socket = double('ssh_socket')
      allow(ssh_socket).to receive(:exec!).with("id\n").and_return(
        "\"id\" \xAD\xA5 \xEF\xA2\xAB\xEF\xA5\xE2\xE1\xEF \xA2\xAD\xE3\xE2\xE0\xA5\xAD\xAD\xA5\xA9 \xA8\xAB\xA8 \xA2\xAD\xA5\xE8\xAD\xA5\xA9\r\n".dup.force_encoding(Encoding::UTF_8)
      )
      allow(ssh_socket).to receive(:exec!).with("help\n?\n\n\n").and_return(
        "\x84\xAB\xEF \xAF\xAE\xAB\xE3\xE7\xA5\xAD\xA8\xEF \xE1\xA2\xA5\xA4\xA5\xAD\xA8\xA9\r\n".dup.force_encoding(Encoding::UTF_8)
      )
      allow(ssh_socket).to receive(:exec!).with("ver\n").and_return(
        "\r\nMicrosoft Windows [\x82\xA5\xE0\xE1\xA8\xEF 10.0.19045.5487]\r\n".dup.force_encoding(Encoding::UTF_8)
      )

      expect(described_class.get_platform(ssh_socket)).to eq('windows')
    end

    it 'returns unknown when unrecognized non-UTF-8 output does not identify a platform' do
      ssh_socket = double('ssh_socket')
      allow(ssh_socket).to receive(:exec!).with("id\n").and_return("\xFF\xFEunknown".dup.force_encoding(Encoding::UTF_8))
      allow(ssh_socket).to receive(:exec!).with("help\n?\n\n\n").and_return("\xFF\xFEno help".dup.force_encoding(Encoding::UTF_8))
      allow(ssh_socket).to receive(:exec!).with("ver\n").and_return("\xFF\xFEno ver".dup.force_encoding(Encoding::UTF_8))

      expect(described_class.get_platform(ssh_socket)).to eq('unknown')
    end
  end
end
