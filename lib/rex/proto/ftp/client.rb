# -*- coding: binary -*-

require 'rex/socket'
require 'rex/proto/ftp/protocol'

module Rex
  module Proto
    module Ftp
      ###
      #
      # Acts as a client to an FTP server
      # See the RFC: https://www.w3.org/Protocols/rfc959/
      #
      ###
      class Client
        include Rex::Proto::Ftp::Protocol

        attr_accessor :datasocket

        #
        # Creates a new client instance.
        #
        def initialize(host, port = 21, ssl = nil, ssl_version = nil, proxies = nil, username = '', password = '', verbose = false)
          self.hostname = host
          self.port     = port.to_i
          self.context  = context
          self.ssl      = ssl
          self.ssl_version = ssl_version
          self.proxies  = proxies
          self.username = username
          self.password = password
          self.verbose  = verbose
          @ftpbuff      = ''
        end

        #
        # This method estabilishes a connection to the host on the port
        # defined in opts{}, if the connection is successful, the method
        # returns a socket which can be used to communicate with the client
        #
        def connect
          nsock = Rex::Socket::Tcp.create(
            'PeerHost'      =>  self.hostname,
            'PeerPort'      =>  self.port,
            'LocalHost'     => "0.0.0.0",
            'LocalPort'     =>  0.to_i,
            'SSL'           =>  self.ssl,
            'SSLVersion'    =>  self.ssl_version,
            'Proxies'       => self.proxies
          )
          self.sock = nsock
          self.banner = recv_ftp_resp(nsock)
          print_status("Connected to target FTP server.") if self.verbose
          nsock
        end

        #
        # This method uses send_user and send_pass to login to the ftp server
        #
        def connect_login
          ftpsock = connect

          if !(self.user && self.pass)
            print_error("No username and password were supplied, unable to login")
            return false
          end

          print_status("Authenticating as #{user} with password #{pass}...") if self.verbose
          res = send_user(user, ftpsock)

          if res !~ /^(331|2)/
            print_error("The server rejected our username") if self.verbose
            return false
          end

          if pass
            print_status("Sending password...") if self.verbose
            res = send_pass(pass, ftpsock)
            if res !~ /^2/
              print_error("The server rejected our password") if self.verbose
              return false
            end
          end

          true
        end

        #
        # Function implementing 'ls' or list files command
        #
        def ls
          datasocket = data_connect
          send_cmd(["list"])
          output = datasocket.get
          data_disconnect
          output
        end

        #
        # Function implementing 'pwd' or present working directory command
        #
        def pwd
          send_cmd(["pwd"])
        end

        #
        # Function implementing 'cd' or change directory command
        #
        def cd(path)
          send_cmd(["cwd " + path])
        end

        #
        # Function implementing download command
        #
        def download(filename)
          datasocket = data_connect
          send_cmd(["retr", filename])
          output = datasocket.get
          file = File.open(filename, "wb")
          file.write(output)
          file.close
          data_disconnect
        end

        #
        # Function implementing upload command
        #
        def upload
          datasocket = data_connect
          file = File.open(filename, "rb")
          data = file.read
          file.close
          send_cmd(["stor", filename])
          datasocket.write(data)
          data_disconnect
        end

        private

        def ftp_debug?
          self.verbose
        end
      end
    end
  end
end
