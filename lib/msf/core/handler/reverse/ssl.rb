module Msf
  module Handler
    module Reverse
      module SSL
        #
        # Adds the certificate option.
        #
        def initialize(info = {})
          super
          register_advanced_options(
            [
              OptSslCert.new('HandlerSSLCert', [false, "Path to a SSL certificate and private key in unified PEM format"]),
              Opt::SSLVersion,
            ], Msf::Handler::Reverse::SSL)

        end
      end
    end
  end
end
