# frozen_string_literal: true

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
      return true if value.nil? || value.to_s.empty? || value =~ /^memory:\s*[0-9]+/i

      contents = File.binread(File.expand_path(value))
      # Encrypted private keys are not supported. Checked before parsing, because
      # older versions of rex-socket make OpenSSL prompt for a passphrase.
      return false if encrypted_private_key?(contents)

      key, cert, = Rex::Socket::X509Certificate.parse_pem(contents)
      !key.nil? && !cert.nil? && cert.check_private_key(key)
    rescue SystemCallError, IOError, OpenSSL::OpenSSLError, ArgumentError => e
      elog("Failed to parse the SSL certificate file #{value}", error: e)
      false
    end

    private

    def encrypted_private_key?(contents)
      contents.include?('-----BEGIN ENCRYPTED PRIVATE KEY-----') || contents.match?(/^Proc-Type:\s*4,ENCRYPTED/)
    end
  end
end
