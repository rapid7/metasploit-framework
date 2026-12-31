require 'spec_helper'

RSpec.describe Msf::Sessions::CommandShellOptions do
  let(:base_class) do
    Class.new do
      attr_accessor :user_input, :user_output, :platform, :arch
      attr_reader :platform_seen_in_super, :arch_seen_in_super

      def initialize(info = {})
        @platform = info.fetch(:platform)
        @arch = info.fetch(:arch, 'java')
        @platform_seen_in_super = nil
        @arch_seen_in_super = nil
      end

      def register_advanced_options(_opts); end

      def on_session(session)
        @platform_seen_in_super = session.platform
        @arch_seen_in_super = session.arch
      end
    end
  end

  let(:payload_class) do
    klass = Class.new(base_class)
    klass.include(described_class)
    klass
  end

  let(:session_class) do
    Struct.new(:user_input, :user_output, :platform, :arch, :banner)
  end

  let(:jsp_platform_list) do
    Msf::Module::PlatformList.new(
      Msf::Module::Platform::Linux,
      Msf::Module::Platform::OSX,
      Msf::Module::Platform::Solaris,
      Msf::Module::Platform::Unix,
      Msf::Module::Platform::Windows
    )
  end

  let(:windows_banner) do
    <<~BANNER
      Shell Banner:
      Microsoft Windows [Version 10.0.20348.1547]
      (c) Microsoft Corporation. All rights reserved.
      -----
    BANNER
  end

  let(:linux_banner) do
    <<~BANNER
      Shell Banner:
      Linux target 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux
      -----
    BANNER
  end

  describe '#on_session' do
    context 'when a multi-platform payload receives a Windows shell banner' do
      let(:session) { session_class.new(nil, nil, '', '', windows_banner) }
      subject(:payload) { payload_class.new(platform: jsp_platform_list, arch: ['java']) }

      it 'sets session.platform to windows' do
        payload.on_session(session)
        expect(session.platform).to eq('windows')
      end

      it 'sets session.platform before calling super' do
        payload.on_session(session)
        expect(payload.platform_seen_in_super).to eq('windows')
      end

      it 'sets session.arch before calling super' do
        payload.on_session(session)
        expect(payload.arch_seen_in_super).to eq('java')
      end
    end

    [
      'Microsoft Windows [Version 10.0.20348.1547]',
      'Microsoft Windows XP [Version 5.1.2600]',
      'Copyright Microsoft Corp 1985-1998',
      'Microsoft(R) Windows NT(TM)'
    ].each do |banner|
      context "when a multi-platform payload receives banner #{banner.inspect}" do
        let(:session) { session_class.new(nil, nil, '', '', banner) }
        subject(:payload) { payload_class.new(platform: jsp_platform_list) }

        it 'detects windows' do
          payload.on_session(session)
          expect(session.platform).to eq('windows')
        end
      end
    end

    context 'when a multi-platform payload does not list windows as supported' do
      let(:unix_only_list) do
        Msf::Module::PlatformList.new(Msf::Module::Platform::Linux, Msf::Module::Platform::OSX)
      end
      let(:session) { session_class.new(nil, nil, '', '', windows_banner) }
      subject(:payload) { payload_class.new(platform: unix_only_list) }

      it 'falls back to the first supported platform' do
        payload.on_session(session)
        expect(session.platform).to eq('linux')
      end
    end

    context 'when a multi-platform payload receives a Linux shell banner' do
      let(:session) { session_class.new(nil, nil, '', '', linux_banner) }
      subject(:payload) { payload_class.new(platform: jsp_platform_list) }

      it 'falls back to the first supported platform' do
        payload.on_session(session)
        expect(session.platform).to eq('linux')
      end

      it 'sets session.platform before calling super' do
        payload.on_session(session)
        expect(payload.platform_seen_in_super).to eq('linux')
      end
    end

    context 'when session.platform is already populated' do
      let(:session) { session_class.new(nil, nil, 'windows', '', '') }
      subject(:payload) { payload_class.new(platform: Msf::Module::PlatformList.new(Msf::Module::Platform::Linux)) }

      it 'does not overwrite the existing session.platform' do
        payload.on_session(session)
        expect(session.platform).to eq('windows')
      end
    end

    context 'when session.platform is the generic unix default' do
      let(:session) { session_class.new(nil, nil, 'unix', '', '') }

      it 'refines session.platform to linux for a linux payload platform list' do
        payload = payload_class.new(platform: Msf::Module::PlatformList.new(Msf::Module::Platform::Linux))
        payload.on_session(session)
        expect(session.platform).to eq('linux')
      end

      it 'refines session.platform to osx for an osx payload platform list' do
        payload = payload_class.new(platform: Msf::Module::PlatformList.new(Msf::Module::Platform::OSX))
        payload.on_session(session)
        expect(session.platform).to eq('osx')
      end

      it 'leaves session.platform as unix when the payload platform list is empty' do
        payload = payload_class.new(platform: Msf::Module::PlatformList.new)
        payload.on_session(session)
        expect(session.platform).to eq('unix')
      end

      it 'leaves session.platform as unix when the payload platform is windows' do
        payload = payload_class.new(platform: Msf::Module::PlatformList.new(Msf::Module::Platform::Windows))
        payload.on_session(session)
        expect(session.platform).to eq('unix')
      end
    end

    context 'when the session does not respond to banner' do
      let(:bannerless_session) { Struct.new(:user_input, :user_output, :platform, :arch).new(nil, nil, '', '') }
      subject(:payload) { payload_class.new(platform: jsp_platform_list) }

      it 'falls back to the first supported platform without raising' do
        payload.on_session(bannerless_session)
        expect(bannerless_session.platform).to eq('linux')
      end
    end

    context 'when the platform list is empty' do
      let(:empty_platform_list) { Msf::Module::PlatformList.new }
      let(:session) { session_class.new(nil, nil, '', '', '') }
      subject(:payload) { payload_class.new(platform: empty_platform_list) }

      it 'leaves session.platform unchanged without raising' do
        payload.on_session(session)
        expect(session.platform).to eq('')
      end
    end
  end
end
