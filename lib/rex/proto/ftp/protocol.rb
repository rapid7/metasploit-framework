# -*- coding: binary -*-

require 'rex/socket'

module Rex
  module Proto
    module Ftp
      ###
      #
      # Shared FTP client protocol methods used by both Rex::Proto::Ftp::Client
      # and Msf::Exploit::Remote::Ftp.
      #
      ###
      module Protocol
        #
        # This method reads an FTP response based on FTP continuation
        #
        def recv_ftp_resp(nsock = sock)
          @ftpbuff ||= ''
          found_end = false
          resp = ''
          left = ''
          if !@ftpbuff.empty?
            left << @ftpbuff
            @ftpbuff = ''
          end

          unless left.empty?
            # Handle ends without newlines
            enlidx = left.rindex(0x0a.chr)
            tail = ''
            if enlidx != (left.length - 1)
              if !enlidx
                tail = left
                left = ''
              else
                tail = left.slice!((enlidx + 1)..left.length)
              end
            end

            rarr = left.split(/\r?\n/)
            left = tail
            rarr.each do |ln|
              if !found_end
                resp << ln << "\r\n"
                found_end = true if ln.match?(/\A\d{3} /)
              else
                @ftpbuff << ln << "\r\n"
              end
            end
            if found_end
              @ftpbuff << left
              print_status("FTP recv (buff): #{resp.inspect}") if ftp_debug?
              return resp
            end
          end

          loop do
            data = nsock.get_once(-1, ftp_timeout)
            if !data
              @ftpbuff << resp
              @ftpbuff << left
              return data
            end

            got = left + data
            left = ''

            # handle the end w/o newline case
            enlidx = got.rindex(0x0a.chr)
            if enlidx != (got.length - 1)
              if !enlidx
                left << got
                next
              else
                left << got.slice!((enlidx + 1)..got.length)
              end
            end

            # split into lines
            rarr = got.split(/\r?\n/)
            rarr.each do |ln|
              if !found_end
                resp << ln
                resp << "\r\n"
                found_end = true if ln.match?(/\A\d{3} /)
              else
                left << ln
                left << "\r\n"
              end
            end
            next unless found_end

            print_status("FTP recv: #{resp.inspect}") if ftp_debug?
            print_status("FTP buff: #{left.inspect}") if ftp_debug? && !left.empty?
            @ftpbuff << left
            return resp
          end
        end

        #
        # This method transmits an FTP command and does not wait for a response
        #
        def raw_send(cmd, nsock = sock)
          print_status("FTP send: #{cmd.inspect}") if ftp_debug?
          nsock.put(cmd)
        end

        #
        # This method transmits an FTP command and waits for a response. If one is
        # received, it is returned to the caller.
        #
        def raw_send_recv(cmd, nsock = sock)
          nsock.put(cmd)
          nsock.get_once(-1, ftp_timeout)
        end

        #
        # This method logs in as the supplied user by transmitting the FTP
        # 'USER <user>' command.
        #
        def send_user(user, nsock = sock)
          raw_send("USER #{user}\r\n", nsock)
          recv_ftp_resp(nsock)
        end

        #
        # This method completes user authentication by sending the supplied
        # password using the FTP 'PASS <pass>' command.
        #
        def send_pass(pass, nsock = sock)
          raw_send("PASS #{pass}\r\n", nsock)
          recv_ftp_resp(nsock)
        end

        #
        # This method sends a QUIT command.
        #
        def send_quit(nsock = sock)
          raw_send("QUIT\r\n", nsock)
          recv_ftp_resp(nsock)
        end

        #
        # This method sends one command with zero or more parameters
        #
        def send_cmd(args, recv = true, nsock = sock)
          cmd = args.join(' ') + "\r\n"
          ret = raw_send(cmd, nsock)
          return recv_ftp_resp(nsock) if recv

          ret
        end

        #
        # This method handles establishing datasocket for data channel
        #
        def data_connect(mode = nil, nsock = sock)
          if mode
            res = send_cmd(['TYPE', mode], true, nsock)
            return nil unless res =~ /^200/
          end

          # force datasocket to renegotiate
          if datasocket
            old_datasocket = datasocket
            self.datasocket = nil
            old_datasocket.shutdown
            old_datasocket.close
          end

          # Need to be able to do both extended and normal passive modes.
          # Normal passive mode (PASV) is default; details of EPSV are in RFC2428.
          if passive_mode?
            res = send_cmd(['EPSV'], true, nsock)
            unless res&.match?(/^229/)
              ftp_log_warning('FTP server returned an unexpected response to EPSV')
              return nil
            end
            # 229 Entering Passive Mode (|||port|)
            match = res.match(/\(\|\|\|(\d+)\|\)/)
            unless match
              ftp_log_warning('FTP server returned a malformed EPSV response')
              return nil
            end

            dataport = match[1].to_i
            unless dataport.between?(1, 65_535)
              ftp_log_warning("FTP server returned an invalid EPSV port: #{dataport}")
              return nil
            end
          else
            res = send_cmd(['PASV'], true, nsock)
            unless res&.match?(/^227/)
              ftp_log_warning('FTP server returned an unexpected response to PASV')
              return nil
            end
            # 227 Entering Passive Mode (127,0,0,1,196,5)
            match = res.match(/\((\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3})\)/)
            unless match
              ftp_log_warning('FTP server returned a malformed PASV response')
              return nil
            end

            values = match.captures.map(&:to_i)
            unless values.all? { |value| value.between?(0, 255) }
              ftp_log_warning('FTP server returned a PASV value outside the byte range')
              return nil
            end

            dataport = (values[4] * 256) + values[5]
            if dataport.zero?
              ftp_log_warning('FTP server returned an invalid PASV port: 0')
              return nil
            end

            advertised_host = values.first(4).join('.')
            if advertised_host != nsock.peerhost
              ftp_log_status("Ignoring PASV advertised host #{advertised_host}; using control connection host #{nsock.peerhost}")
            end
          end

          # Prefer the original control connection host over the host advertised in the PASV response.
          self.datasocket = Rex::Socket::Tcp.create(data_socket_options(nsock.peerhost, dataport))
          datasocket
        end

        #
        # This method handles disconnecting our data channel
        #
        def data_disconnect
          begin
            if datasocket
              datasocket.shutdown
              datasocket.close
            end
          rescue IOError
          end
          self.datasocket = nil if datasocket
        end

        #
        # This method transmits the command in args and receives / uploads DATA via data channel
        # For commands not needing data, it will fall through to the original send_cmd
        #
        # For commands that send data only, the return will be the server response.
        # For commands returning both data and a server response, an array will be returned.
        #
        # NOTE: This function always waits for a response from the server.
        #
        def send_cmd_data(args, data, mode = 'a', nsock = sock)
          type = nil
          # implement some aliases for various commands
          if args[0] =~ /^DIR$/i || args[0] =~ /^LS$/i
            # TODO: || args[0] =~ /^MDIR$/i || args[0] =~ /^MLS$/i
            args[0] = 'LIST'
            type = 'get'
          elsif args[0] =~ /^GET$/i
            args[0] = 'RETR'
            type = 'get'
          elsif args[0] =~ /^PUT$/i
            args[0] = 'STOR'
            type = 'put'
          end

          # fall back if it's not a supported data command
          return send_cmd(args, true, nsock) unless type

          # Set the transfer mode and connect to the remote server
          return nil unless data_connect(mode, nsock)

          # Our pending command should have got a connection now.
          res = send_cmd(args, true, nsock)
          # make sure could open port
          return nil unless res =~ /^(150|125) /

          # dispatch to the proper method
          if type == 'get'
            # failed listings just disconnect..
            begin
              data = read_ftp_data
            rescue ::EOFError
              data = nil
            end
          else
            datasocket.put(data)
          end

          # close data channel so command channel updates
          data_disconnect

          # get status of transfer
          ret = recv_ftp_resp(nsock)
          type == 'get' ? [ret, data] : ret
        end

        private

        def ftp_debug?
          false
        end

        def passive_mode?
          false
        end

        def data_socket_options(host, port)
          {
            'PeerHost' => host,
            'PeerPort' => port
          }
        end

        def read_ftp_data
          datasocket.get_once(-1, ftp_timeout)
        end

        def ftp_log_status(_msg)
          nil
        end

        def ftp_log_warning(_msg)
          nil
        end
      end
    end
  end
end
