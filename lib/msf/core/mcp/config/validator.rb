# frozen_string_literal: true

require 'openssl'

module Msf::MCP
  module Config
    class Validator
      VALID_API_TYPES = %w[messagepack json-rpc].freeze
      VALID_TRANSPORTS = %w[stdio http].freeze

      # Validate configuration hash (class method)
      #
      # @param config [Hash] Configuration hash to validate
      # @return [true] If validation passes
      # @raise [ValidationError] If validation fails
      def self.validate!(config)
        new.validate!(config)
      end

      # Validate configuration hash (instance method)
      #
      # @param config [Hash] Configuration hash to validate
      # @return [true] If validation passes
      # @raise [ValidationError] If validation fails
      def validate!(config)
        errors = {}

        # Check msf_api section exists
        unless config[:msf_api].is_a?(Hash)
          errors[:msf_api] = 'configuration section is required'
          raise ValidationError, errors
        end

        # Validate API type
        if config[:msf_api][:type] && !VALID_API_TYPES.include?(config[:msf_api][:type])
          errors[:'msf_api.type'] = "must be one of the valid API types: #{VALID_API_TYPES.join(', ')}"
        end

        # Validate API type
        if config[:msf_api][:host] && config[:msf_api][:host].to_s.strip.empty?
          errors[:'msf_api.host'] = 'must be a non-empty string'
        end

        # Validate mcp section type
        if config.key?(:mcp) && !config[:mcp].is_a?(Hash)
          errors[:mcp] = 'must be a configuration hash'
        end

        # Validate transport
        if config[:mcp].is_a?(Hash) && config[:mcp][:transport] && !VALID_TRANSPORTS.include?(config[:mcp][:transport])
          errors[:'mcp.transport'] = "must be one of the valid transport: #{VALID_TRANSPORTS.join(', ')}"
        end

        # Validate port
        if config[:msf_api][:port]
          port = config[:msf_api][:port].to_i
          unless port.between?(1, 65535)
            errors[:'msf_api.port'] = 'must be between 1 and 65535'
          end
        end

        # Validate SSL option
        if config[:msf_api].key?(:ssl) && ![true, false].include?(config[:msf_api][:ssl])
          errors[:'msf_api.ssl'] = 'must be boolean (true or false)'
        end

        # Validate auto_start_rpc option
        if config[:msf_api].key?(:auto_start_rpc) && ![true, false].include?(config[:msf_api][:auto_start_rpc])
          errors[:'msf_api.auto_start_rpc'] = 'must be boolean (true or false)'
        end

        # Validate MCP port
        if config[:mcp].is_a?(Hash) && config[:mcp][:port]
          port = config[:mcp][:port].to_i
          unless port.between?(1, 65535)
            errors[:'mcp.port'] = 'must be between 1 and 65535'
          end
        end

        # Validate MCP TLS settings
        validate_mcp_ssl(config, errors)

        # Validate MCP authentication token
        if config[:mcp].is_a?(Hash) && config[:mcp].key?(:auth_token)
          auth_token = config[:mcp][:auth_token]
          if auth_token.is_a?(String)
            unless auth_token.match?(/\A[!-~]*\z/)
              errors[:'mcp.auth_token'] = 'must be a valid token'
            end
          elsif !auth_token.nil?
            errors[:'mcp.auth_token'] = 'must be a string'
          end

          unless config[:mcp][:transport] == 'http'
            errors[:'mcp.auth_token'] = "authentication must only be used with the 'http' transport"
          end
        end

        # Validate MCP Puma thread/worker settings
        if config[:mcp].is_a?(Hash)
          # rubocop:disable Style/SoleNestedConditional -- nested checks are clearer than compound booleans here
          if config[:mcp].key?(:min_threads)
            unless config[:mcp][:min_threads].is_a?(Integer) && config[:mcp][:min_threads] >= 0
              errors[:'mcp.min_threads'] = 'must be an integer >= 0'
            end
          end

          if config[:mcp].key?(:max_threads)
            unless config[:mcp][:max_threads].is_a?(Integer) && config[:mcp][:max_threads] >= 1
              errors[:'mcp.max_threads'] = 'must be an integer >= 1'
            end
          end

          if config[:mcp].key?(:workers)
            unless config[:mcp][:workers].is_a?(Integer) && config[:mcp][:workers] >= 0
              errors[:'mcp.workers'] = 'must be an integer >= 0'
            end
          end

          if config[:mcp].key?(:min_threads) && config[:mcp].key?(:max_threads)
            if config[:mcp][:min_threads].is_a?(Integer) && config[:mcp][:max_threads].is_a?(Integer) &&
               config[:mcp][:min_threads] > config[:mcp][:max_threads]
              errors[:'mcp.min_threads'] = 'must be less than or equal to mcp.max_threads'
            end
          end
          # rubocop:enable Style/SoleNestedConditional

          if config[:mcp].key?(:dangerous_actions) && ![true, false].include?(config[:mcp][:dangerous_actions])
            errors[:'mcp.dangerous_actions'] = 'must be boolean (true or false)'
          end
        end

        # Validate conditional requirements based on API type
        if config[:msf_api][:type] == 'messagepack'
          validate_messagepack_auth(config, errors)
        elsif config[:msf_api][:type] == 'json-rpc'
          validate_jsonrpc_auth(config, errors)
        end

        # Validate rate_limit section
        if config.key?(:rate_limit)
          if config[:rate_limit].is_a?(Hash)
            validate_rate_limit(config, errors)
          else
            errors[:rate_limit] = 'must be a configuration hash'
          end
        end

        # Validate logging section
        if config.key?(:logging)
          if config[:logging].is_a?(Hash)
            validate_logging(config, errors)
          else
            errors[:logging] = 'must be a configuration hash'
          end
        end

        # Raise error if any validation failed
        unless errors.empty?
          raise ValidationError, errors
        end

        true
      end

      # Parse the certificate and private key and check that they belong together.
      #
      # @param cert_path [String] Expanded path to a PEM certificate
      # @param key_path [String] Expanded path to a PEM private key
      # @return [Array(Symbol, String), nil] [error_field, message] or nil when valid
      def self.ssl_key_pair_error(cert_path, key_path)
        # Puma only loads unencrypted PEM files, so reject anything else here
        # (DER, encrypted keys) instead of letting the server fail later.
        begin
          raise OpenSSL::X509::CertificateError unless File.binread(cert_path).include?('-----BEGIN CERTIFICATE-----')

          # load_file parses every certificate in the file, so a malformed
          # intermediate is caught too. The first one is the server certificate.
          certificate = OpenSSL::X509::Certificate.load_file(cert_path).first
          raise OpenSSL::X509::CertificateError if certificate.nil?
        rescue OpenSSL::X509::CertificateError, SystemCallError
          return [:'mcp.ssl_cert', "must be a valid PEM certificate (#{cert_path})"]
        end

        begin
          private_key_data = File.binread(key_path)
          if private_key_data.include?('-----BEGIN ENCRYPTED PRIVATE KEY-----') ||
             private_key_data.match?(/Proc-Type:\s*4,ENCRYPTED/) ||
             !private_key_data.match?(/-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----/)
            raise OpenSSL::PKey::PKeyError
          end

          private_key = OpenSSL::PKey.read(private_key_data, '')
        rescue OpenSSL::PKey::PKeyError, ArgumentError, SystemCallError
          return [:'mcp.ssl_key', "must be a valid unencrypted PEM private key (#{key_path})"]
        end

        # Not private? : generic PKey objects (Ed25519, RSA-PSS) do not provide it
        begin
          private_key.private_to_der
        rescue OpenSSL::PKey::PKeyError
          return [:'mcp.ssl_key', "must contain a private key, not a public key (#{key_path})"]
        end

        unless certificate.check_private_key(private_key)
          return [:'mcp.ssl_key', 'does not match mcp.ssl_cert (the private key is not the one for this certificate)']
        end

        nil
      end

      private

      # Validate the MCP TLS options (ssl, ssl_cert, ssl_key).
      #
      # TLS is only meaningful with the 'http' transport. When mcp.ssl is true,
      # both ssl_cert and ssl_key are required and must be readable files.
      # When mcp.ssl is false, certificate paths are not checked, so they can
      # stay configured while TLS is turned off.
      #
      # @param config [Hash] Configuration hash
      # @param errors [Hash] Error hash to populate
      # @return [void]
      def validate_mcp_ssl(config, errors)
        return unless config[:mcp].is_a?(Hash)

        mcp = config[:mcp]
        if mcp.key?(:ssl) && ![true, false].include?(mcp[:ssl])
          errors[:'mcp.ssl'] = 'must be boolean (true or false)'
          return
        end

        ssl_opts_set = %i[ssl_cert ssl_key].any? { |k| !mcp[k].to_s.empty? }

        unless mcp[:transport] == 'http'
          if mcp[:ssl] == true
            errors[:'mcp.ssl'] = "TLS must only be used with the 'http' transport"
          elsif ssl_opts_set
            errors[:'mcp.ssl_cert'] = "TLS must only be used with the 'http' transport" unless mcp[:ssl_cert].to_s.empty?
            errors[:'mcp.ssl_key'] = "TLS must only be used with the 'http' transport" unless mcp[:ssl_key].to_s.empty?
          end
          return
        end

        return unless mcp[:ssl] == true

        cert = mcp[:ssl_cert].to_s
        key = mcp[:ssl_key].to_s

        if cert.empty? || key.empty?
          errors[:'mcp.ssl_cert'] = 'is required when mcp.ssl is true (set it together with mcp.ssl_key)' if cert.empty?
          errors[:'mcp.ssl_key'] = 'is required when mcp.ssl is true (set it together with mcp.ssl_cert)' if key.empty?
          return
        end

        %i[ssl_cert ssl_key].each do |key_name|
          path = mcp[key_name].to_s
          unless File.file?(File.expand_path(path)) && File.readable?(File.expand_path(path))
            errors[:"mcp.#{key_name}"] = "must be a readable file (#{path})"
          end
        end
        return if errors.key?(:'mcp.ssl_cert') || errors.key?(:'mcp.ssl_key')

        field, message = self.class.ssl_key_pair_error(File.expand_path(cert), File.expand_path(key))
        errors[field] = message if field
      end

      # Validate MessagePack authentication fields
      #
      # Credentials are optional when auto-start can generate random ones
      # (auto_start_rpc enabled + localhost). If neither user nor password is
      # provided under those conditions, validation passes and the RPC manager
      # will generate random credentials at startup.
      def validate_messagepack_auth(config, errors)
        user_provided = config[:msf_api][:user] && !config[:msf_api][:user].to_s.strip.empty?
        password_provided = config[:msf_api][:password] && !config[:msf_api][:password].to_s.strip.empty?

        # Both provided — nothing to validate
        return if user_provided && password_provided

        # Neither provided and auto-start can generate them — OK
        return if !user_provided && !password_provided && credentials_can_be_generated?(config)

        # Otherwise, require both
        unless user_provided
          errors[:'msf_api.user'] = 'is required for MessagePack authentication. Use --user option or MSF_API_USER environment variable'
        end

        unless password_provided
          errors[:'msf_api.password'] = 'is required for MessagePack authentication. Use --password option or MSF_API_PASSWORD environment variable'
        end
      end

      # Whether the RPC manager can generate random credentials for this config.
      #
      # @param config [Hash] Configuration hash
      # @return [Boolean]
      def credentials_can_be_generated?(config)
        config[:msf_api][:auto_start_rpc] != false &&
          LOCALHOST_HOSTS.include?(config[:msf_api][:host].to_s.downcase)
      end

      # Validate JSON-RPC authentication fields
      def validate_jsonrpc_auth(config, errors)
        unless config[:msf_api][:token] && !config[:msf_api][:token].to_s.strip.empty?
          errors[:'msf_api.token'] = 'is required for JSON-RPC authentication'
        end
      end

      # Validate rate_limit section fields
      def validate_rate_limit(config, errors)
        rate_limit = config[:rate_limit]

        if rate_limit.key?(:enabled) && ![true, false].include?(rate_limit[:enabled])
          errors[:'rate_limit.enabled'] = 'must be boolean (true or false)'
        end

        # rubocop:disable Style/SoleNestedConditional -- nested checks are clearer than compound booleans here
        if rate_limit.key?(:requests_per_minute)
          unless rate_limit[:requests_per_minute].is_a?(Integer) && rate_limit[:requests_per_minute] >= 1
            errors[:'rate_limit.requests_per_minute'] = 'must be an integer >= 1'
          end
        end
        # rubocop:enable Style/SoleNestedConditional

        # rubocop:disable Style/SoleNestedConditional -- nested checks are clearer than compound booleans here
        if rate_limit.key?(:burst_size)
          unless rate_limit[:burst_size].is_a?(Integer) && rate_limit[:burst_size] >= 1
            errors[:'rate_limit.burst_size'] = 'must be an integer >= 1'
          end
        end
        # rubocop:enable Style/SoleNestedConditional
      end

      VALID_LOG_LEVELS = %w[DEBUG INFO WARN ERROR].freeze

      # Validate logging section fields
      def validate_logging(config, errors)
        logging = config[:logging]

        if logging.key?(:enabled) && ![true, false].include?(logging[:enabled])
          errors[:'logging.enabled'] = 'must be boolean (true or false)'
        end

        if logging.key?(:level) && !VALID_LOG_LEVELS.include?(logging[:level].to_s.upcase)
          errors[:'logging.level'] = "must be one of: #{VALID_LOG_LEVELS.join(', ')}"
        end

        if logging.key?(:log_file) && logging[:log_file].to_s.strip.empty?
          errors[:'logging.log_file'] = 'must be a non-empty string'
        end

        if logging.key?(:sanitize) && ![true, false].include?(logging[:sanitize])
          errors[:'logging.sanitize'] = 'must be boolean (true or false)'
        end
      end
    end
  end
end
