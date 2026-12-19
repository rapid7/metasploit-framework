module Metasploit
  module Framework
    module Ssh
      module Platform
        def self.get_platform(ssh_socket)
          info = get_platform_info(ssh_socket, timeout: 10)
          get_platform_from_info(info)
        end

        def self.get_platform_info(ssh_socket, timeout: 10)
          info = ''
          begin
            Timeout.timeout(timeout) do
              info = exec_command(ssh_socket, "id\n")
              if (info =~ /id=/)
                info << exec_command(ssh_socket, "uname -a\n")
                if (info =~ /JUNOS /)
                  # We're in the SSH shell for a Juniper JunOS, we can pull the version from the cli
                  # line 2 is hostname, 3 is model, 4 is the Base OS version
                  info = exec_command(ssh_socket, "cli show version\n").split("\n")[2..4].join(', ').to_s
                elsif (info =~ /Linux USG /)
                  # Ubiquiti Unifi USG
                  info << exec_command(ssh_socket, "cat /etc/version\n").rstrip
                end
                temp_proof = exec_command(ssh_socket, "grep unifi.version /tmp/system.cfg\n").rstrip
                if (temp_proof =~ /unifi\.version/)
                  info << temp_proof
                  # Ubiquiti Unifi device (non-USG), possibly a switch.  Tested on US-24, UAP-nanoHD
                  # The /tmp/*.cfg files don't give us device info, however the info command does
                  # we dont call it originally since it doesnt say unifi/ubiquiti in it and info
                  # is a linux command as well
                  info << exec_command(ssh_socket, "grep board.name /etc/board.info\n").rstrip
                end
              elsif info =~ /Unknown command or computer name/
                # Cisco IOS
                info = exec_command(ssh_socket, "ver\n")
                # Juniper ScreenOS
              elsif info =~ /unknown keyword/
                info = exec_command(ssh_socket, "get chassis\n")
                # Juniper JunOS CLI
              elsif info =~ /unknown command: id/
                info = exec_command(ssh_socket, "show version\n").split("\n")[2..4].join(', ').to_s
                # Brocade CLI
              elsif info =~ /Invalid input -> id/ || info =~ /Protocol error, doesn't start with scp!/
                info = exec_command(ssh_socket, "show version\n")
                if info =~ /Version:(?<os_version>.+).+HW: (?<hardware>)/mi
                  info = "Model: #{hardware}, OS: #{os_version}"
                end
                # Arista
              elsif info =~ /% Invalid input at line 1/
                info = exec_command(ssh_socket, "show version\n").split("\n")[0..1]
                info = info.map { |item| item.strip }
                info = info.join(', ').to_s
                # Windows
              elsif info =~ /command not found|is not recognized as an internal or external command|is not recognized as the name of a cmdlet, function, script file, or operable/
                info = exec_command(ssh_socket, "systeminfo\n")
                /OS Name:\s+(?<os_name>.+)$/ =~ info
                /OS Version:\s+(?<os_num>.+)$/ =~ info
                if os_num.present? && os_name.present?
                  info = "#{os_name.strip} #{os_num.strip}"
                else
                  info = exec_command(ssh_socket, "ver\n").strip
                end
                # mikrotik
              elsif info =~ /bad command name id \(line 1 column 1\)/
                info = exec_command(ssh_socket, "/ system resource print\n")
                /platform:\s+(?<platform>.+)$/ =~ info
                /board-name:\s+(?<board>.+)$/ =~ info
                /version:\s+(?<version>.+)$/ =~ info
                if version && platform && board
                  info = "#{platform.strip} #{board.strip} #{version.strip}"
                end
                # esxi 6.7
              elsif info =~ /sh: id: not found/
                info = exec_command(ssh_socket, "vmware -v\n")
                # vcenter 6.7 (photon)
                # VMware vCenter Server 8.0.0.10000
                # VMware VirtualCenter 6.7.0 build-19299595
              elsif info =~ /Unknown command: `id'/
                # eventually we'll want to try to shell in via 'shell'. On failure you see: "User 'user_operator' is not authorized to run this command"
                # on succeess: "Shell access is granted to <username>"
                info = exec_command(ssh_socket, "api com.vmware.appliance.version1.system.version.get\n\n")
                /Product:\s+(?<product>.+)$/ =~ info
                /Version:\s+(?<version>[\d\.]+)$/ =~ info
                if version && product
                  info = "#{product.strip} #{version.strip}"
                end
              else
                info << exec_command(ssh_socket, "help\n?\n\n\n")
                if get_platform_from_info(info) == 'unknown'
                  ver_info = exec_command(ssh_socket, "ver\n").strip
                  info << "\n#{ver_info}" unless ver_info.empty?
                end
              end
            end
          rescue Timeout::Error
          end
          info
        end

        # Normalizes command output to valid UTF-8 so regex matching does not raise
        # ArgumentError on non-UTF-8 console output (for example CP866 or CP932).
        #
        # @param text [String, nil] Raw command output.
        # @return [String] Valid UTF-8 string.
        def self.normalize_encoding(text)
          str = text.to_s
          return str if str.encoding == Encoding::UTF_8 && str.valid_encoding?

          utf8 = str.dup.force_encoding(Encoding::UTF_8)
          return utf8 if utf8.valid_encoding?

          utf8.scrub
        end

        # Executes a command over the SSH socket and returns UTF-8-safe output.
        #
        # @param ssh_socket [#exec!] Connected SSH socket.
        # @param command [String] Command to execute.
        # @return [String] Normalized output string.
        def self.exec_command(ssh_socket, command)
          normalize_encoding(ssh_socket.exec!(command))
        end

        def self.is_posix(platform)
          return ['unifi','linux','osx','solaris','bsd','hpux','aix'].include?(platform)
        end

        def self.get_platform_from_info(info)
          info = normalize_encoding(info)
          case info
          when /unifi\.version|UniFiSecurityGateway/i # Ubiquiti Unifi.  uname -a is left in, so we got to pull before Linux
            'unifi'
          when /Linux/i
            'linux'
          when /VMware ESXi/i
            'linux'
          when /Darwin/i
            'osx'
          when /SunOS/i
            'solaris'
          when /BSD/i
            'bsd'
          when /HP-UX/i
            'hpux'
          when /AIX/i
            'aix'
          when /MSYS_NT|cygwin|Win32|Windows|Microsoft/i
            'windows'
          when /Unknown command or computer name|Line has invalid autocommand/i
            'cisco-ios'
          when /unknown keyword/i # ScreenOS
            'juniper'
          when /JUNOS Base OS/i # JunOS
            'juniper'
          when /MikroTik/i
            'mikrotik'
          when /Arista/i
            'arista'
          when /VMware vCenter Server/i
            'vcenter'
          else
            'unknown'
          end
        end
      end
    end
  end
end
