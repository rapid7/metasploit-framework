module Msf
  module Handler
    # Options and methods needed for all handlers that listen for a connection
    # from the payload.
    module Reverse
      autoload :Comm, 'msf/core/handler/reverse/comm'
      autoload :SSL, 'msf/core/handler/reverse/ssl'
      autoload :Bind, 'msf/core/handler/reverse/bind'

      include Msf::Handler::Reverse::Bind

      def initialize(info = {})
        super

        register_options(
          [
            Msf::OptAddressOrHostname.new('LHOST', [true, 'The listen address (an interface may be specified)']),
            Opt::LPORT(4444)
          ], Msf::Handler::Reverse)

        register_advanced_options(
          [
            OptPort.new('ReverseListenerBindPort', [false, 'The port to bind to on the local system if different from LPORT']),
            OptBool.new('ReverseAllowProxy', [ true, 'Allow reverse tcp even with Proxies specified. Connect back will NOT go through proxy but directly to LHOST', false]),
          ], Msf::Handler::Reverse
        )
      end

      # When the listener was asked to bind to port 0, the operating system picks the port. Read the real port
      # from the listener and store it in LPORT, so payload generation and the handler URI use the port that is
      # actually listening.
      #
      # @param requested_port [Integer] the port that was passed to the listener
      # @return [Integer] the port the listener is bound to
      def adopt_assigned_port(requested_port)
        return requested_port unless requested_port == 0

        assigned_port = bound_port_of(listener_sock)
        return requested_port unless assigned_port > 0

        datastore['LPORT'] = assigned_port
        assigned_port
      end

      # Reads the port a listener is bound to. rex-socket releases without
      # https://github.com/rapid7/rex-socket/pull/87 leave localport at 0 after binding port 0, but the socket
      # address is correct. A listener on a pivot (Meterpreter or SSH channel) has no localport and keeps the
      # port in its parameters.
      #
      # @param sock [Object, nil] the listener. A local socket answers localport or local_address, a pivot channel
      #   (Meterpreter or SSH) answers params.localport, and anything that offers none of them yields 0
      # @return [Integer] the bound port, or 0 when it cannot be read
      def bound_port_of(sock)
        port = sock.respond_to?(:localport) ? sock.localport.to_i : 0
        port = sock.params.localport.to_i if port <= 0 && sock.respond_to?(:params) && sock.params.respond_to?(:localport)
        port = sock.local_address.ip_port.to_i if port <= 0 && sock.respond_to?(:local_address)
        port
      end

      # @return [Integer]
      def bind_port
        port = datastore['ReverseListenerBindPort'].to_i
        (port > 0) ? port : datastore['LPORT'].to_i
      end

      #
      # Starts the listener but does not actually attempt
      # to accept a connection.  Throws socket exceptions
      # if it fails to start the listener.
      #
      def setup_handler
        if !datastore['Proxies'].blank? && !datastore['ReverseAllowProxy']
          raise RuntimeError, "TCP connect-back payloads cannot be used with Proxies. Use 'set ReverseAllowProxy true' to override this behaviour."
        end

        ex = false

        comm = select_comm
        local_port = bind_port

        bind_addresses.each do |ip|
          begin
            self.listener_sock = Rex::Socket::TcpServer.create(
              'LocalHost' => ip,
              'LocalPort' => local_port,
              'Comm'      => comm,
              'Context'   =>
              {
                'Msf'        => framework,
                'MsfPayload' => self,
                'MsfExploit' => assoc_exploit
              })
          rescue
            ex = $!
            print_error("Handler failed to bind to #{ip}:#{local_port}:- #{comm} -")
          else
            ex = false
            local_port = adopt_assigned_port(local_port)
            via = via_string(self.listener_sock.client) if self.listener_sock.respond_to?(:client)
            print_status("Started #{human_name} handler on #{ip}:#{local_port} #{via}")
            break
          end
        end
        raise ex if (ex)
      end
    end
  end
end
