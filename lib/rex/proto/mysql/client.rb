require 'mysql'

module Rex
  module Proto
    module MySQL

      # This is a Rex Proto wrapper around the ::Mysql client which is currently coming from the 'ruby-mysql' gem.
      # The purpose of this wrapper is to provide 'peerhost' and 'peerport' methods to ensure the client interfaces
      # are consistent between various SQL implementations/protocols.
      class Client < ::Mysql
        # @return [String] The remote IP address that the Mysql server is running on
        def peerhost
          io.remote_address.ip_address
        end

        # @return [Integer] The remote port that the Mysql server is running on
        def peerport
          io.remote_address.ip_port
        end

        # @return [String] The remote peer information containing IP and port
        def peerinfo
          "#{peerhost}:#{peerport}"
        end

        # @return [String] The database this client is currently connected to
        def current_database
          # Current database is stored as an array under the type 1 key.
          session_track.fetch(1, ['']).first
        end

        # List of supported MySQL platforms & architectures:
        # https://www.mysql.com/support/supportedplatforms/database.html
        def map_compile_os_to_platform(compile_os)
          return '' if compile_os.blank?

          compile_os = compile_os.downcase.encode(::Encoding::BINARY)

          if compile_os.match?('linux')
            platform = Msf::Platform::Linux.realname
          elsif compile_os.match?('unix')
            platform = Msf::Platform::Unix.realname
          elsif compile_os.match?(/(darwin|mac|osx)/)
            platform = Msf::Platform::OSX.realname
          elsif compile_os.match?('win')
            platform = Msf::Platform::Windows.realname
          elsif compile_os.match?('solaris')
            platform = Msf::Platform::Solaris.realname
          else
            platform = compile_os
          end

          platform
        end

        def map_compile_arch_to_architecture(compile_arch)
          return '' if compile_arch.blank?

          compile_arch = compile_arch.downcase.encode(::Encoding::BINARY)

          case compile_arch.strip
          when 'x86_64', 'x86_x64', 'x64', 'amd64'
            ARCH_X86_64
          when 'x86', /\Ai[3-6]86\z/
            ARCH_X86
          when 'aarch64', 'arm64'
            ARCH_AARCH64
          when 'armbe', 'armeb', /\Aarmv\d+.*b\z/
            ARCH_ARMBE
          when 'arm', 'armle', 'armel', 'armhf', /\Aarmv\d+.*l\z/, /\Aarmv[0-7]a?\z/
            ARCH_ARMLE
          when 'sparc64', 'sparcv9'
            ARCH_SPARC64
          when 'sparc'
            ARCH_SPARC
          when 'mips64le', 'mips64el'
            ARCH_MIPS64LE
          when 'mips64'
            ARCH_MIPS64
          when 'mipsle', 'mipsel'
            ARCH_MIPSLE
          when 'mipsbe'
            ARCH_MIPSBE
          when 'mips'
            ARCH_MIPS
          when 'ppc64le', 'powerpc64le'
            ARCH_PPC64LE
          when 'ppc64', 'powerpc64'
            ARCH_PPC64
          when 'ppc', 'powerpc'
            ARCH_PPC
          when 'riscv64be'
            ARCH_RISCV64BE
          when 'riscv64', 'riscv64le'
            ARCH_RISCV64LE
          when 'riscv32be'
            ARCH_RISCV32BE
          when 'riscv32', 'riscv32le'
            ARCH_RISCV32LE
          when 'loongarch64'
            ARCH_LOONGARCH64
          when 's390x', 'zarch'
            ARCH_ZARCH
          else
            compile_arch
          end
        end

        # @return [Hash] Detect the platform and architecture of the MySQL server:
        #  * :arch [String] The server architecture.
        #  * :platform [String] The server platform.
        def detect_platform_and_arch
          result = {}

          server_vars = query("show variables where variable_name in ('version_compile_machine', 'version_compile_os')").entries.to_h
          result[:arch] = map_compile_arch_to_architecture(server_vars['version_compile_machine'])
          result[:platform] = map_compile_os_to_platform(server_vars['version_compile_os'])

          result
        end
      end
    end
  end
end
