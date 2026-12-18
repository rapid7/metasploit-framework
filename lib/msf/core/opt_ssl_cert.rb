# -*- coding: binary -*-

module Msf
  ###
  #
  # Path to an SSL certificate file in unified PEM format. The file must contain
  # a private key and a matching certificate, optionally followed by intermediate
  # certificates.
  #
  ###
  class OptSslCert < OptPath
    def valid?(value, check_empty: true, datastore: nil)
      return false unless super
      # Empty values and memory locations are handled by OptPath
      return true if value.nil? || value.to_s.empty? || value =~ /^memory:/i

      key, cert, = Rex::Socket::X509Certificate.parse_pem_file(File.expand_path(value))
      !key.nil? && !cert.nil? && cert.check_private_key(key)
    rescue SystemCallError, IOError, OpenSSL::OpenSSLError, ArgumentError => e
      elog("Failed to parse the SSL certificate file #{value}", error: e)
      false
    end
  end
end
