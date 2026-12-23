# -*- coding: binary -*-

##
# This file is part of the Metasploit Framework and may be subject to
# redistribution and commercial restrictions. Please see the Metasploit
# Framework web site for more information on licensing and terms of use.
# https://metasploit.com/framework/
##


module Msf
module Sessions
module CommandShellOptions

  WINDOWS_BANNERS = [
    'Microsoft Windows [Version ', # Server 2022, 11, 10, 7, Vista
    'Microsoft Windows XP [Version ', # XP
    'Copyright Microsoft Corp', # 95, 98
    'Microsoft(R) Windows NT(TM)' # NT4
  ].freeze

  def initialize(info = {})
    super(info)

    register_advanced_options(
      [
        OptString.new('InitialAutoRunScript', "An initial script to run on session creation (before AutoRunScript)"),
        OptString.new('AutoRunScript', "A script to run automatically on session creation."),
        OptString.new('CommandShellCleanupCommand', "A command to run before the session is closed"),
        OptBool.new('AutoVerifySession', [true, 'Automatically verify and drop invalid sessions', true])
      ]
    )
  end

  def on_session(session)
    # Configure input/output to match the payload
    session.user_input  = self.user_input if self.user_input
    session.user_output = self.user_output if self.user_output

    platform = nil
    if self.platform && self.platform.kind_of?(Msf::Module::PlatformList)
      # Update a session's platform from the shell banner when possible.
      # Do this before calling super so callbacks (e.g. FileDropper#on_new_session
      # invoked via Payload#on_session) see the resolved session platform.
      supported_platforms = self.platform.platforms.map { |entry| entry.realname.downcase }
      supports_windows = supported_platforms.any? { |name| name == 'windows' || name.start_with?('windows ') }
      if session.respond_to?(:banner) && !session.banner.blank? && supports_windows
        platform = 'windows' if WINDOWS_BANNERS.any? { |banner| session.banner.include?(banner) }
      end
      platform ||= supported_platforms.first
    elsif self.platform && self.platform.kind_of?(Msf::Module::Platform)
      platform = self.platform.realname.downcase
    end

    # A blank platform is *all* platforms and used by the generic modules; avoid
    # overwriting an already-specific session platform, while still allowing a
    # concrete non-Windows platform to refine a generic "unix" default (as set
    # by CommandShellUnix).
    windows_platform = platform.present? && (platform == 'windows' || platform.start_with?('windows '))
    if platform.present? && (session.platform.blank? || (session.platform == 'unix' && platform != 'unix' && !windows_platform))
      session.platform = platform
    end

    if self.arch
      if self.arch.kind_of?(Array)
        session.arch = self.arch.join('')
      else
        session.arch = self.arch
      end
    end

    super
  end

end
end
end
