require 'metasploit/framework/login_scanner/http'
require 'rex/text'
require 'json'

module Metasploit
  module Framework
    module LoginScanner
      # CouchDB login scanner
      #
      # Authenticates against the CouchDB +/_session+ endpoint using HTTP Basic
      # auth. Per the CouchDB documentation, a +GET /_session+ returns HTTP 200
      # with a non-null +userCtx.name+ when the supplied credentials are valid,
      # and HTTP 401 when they are not. This works for both admin and ordinary
      # (non-admin) users, unlike checks against admin-only endpoints such as
      # +/_users/_all_docs+.
      class CouchDB < HTTP

        # Inherit LIKELY_PORTS, LIKELY_SERVICE_NAMES, and REALM_KEY from HTTP
        CAN_GET_SESSION = true
        DEFAULT_PORT = 5984
        PRIVATE_TYPES = [ :password ].freeze
        LOGIN_PATH = '_session'.freeze

        # Checks if the target is a CouchDB server.
        #
        # @return [false] if the target looks like CouchDB
        # @return [String] a human-readable error message if it does not
        def check_setup
          res = send_request({
            'method' => 'GET',
            'uri' => normalize_uri(uri, LOGIN_PATH),
            'authenticate' => false
          })

          return 'Unable to connect to the CouchDB server' unless res
          return 'Target does not appear to be a CouchDB server (Is this really CouchDB?)' unless couchdb?(res)

          report_service(service_opts)

          false
        rescue Rex::ConnectionError
          'Unable to connect to the CouchDB server'
        end

        # (see Base#set_sane_defaults)
        def set_sane_defaults
          self.uri = '/' if uri.nil?
          self.method = 'GET' if method.nil?

          super
        end

        def attempt_login(credential)
          result_opts = {
            credential: credential,
            **service_as_result(service_opts)
          }

          begin
            res = send_request({
              'method' => 'GET',
              'uri' => normalize_uri(uri, LOGIN_PATH),
              'authorization' => basic_auth_header(credential.public, credential.private),
              # don't retry a 401 with HttpUsername/HttpPassword, that would report the wrong credential as valid
              'authenticate' => false
            })

            result_opts.merge!(parse_response(res, credential.public))
          rescue ::EOFError, Errno::ETIMEDOUT, Errno::ECONNRESET, Rex::ConnectionError, OpenSSL::SSL::SSLError, ::Timeout::Error => e
            result_opts.merge!(status: Metasploit::Model::Login::Status::UNABLE_TO_CONNECT, proof: e)
          end

          Result.new(result_opts)
        end

        def service_opts
          build_service_opts('couchdb')
        end

        private

        # Builds an HTTP Basic +Authorization+ header value.
        #
        # @param [String] username the user name
        # @param [String] password the password
        # @return [String] a value suitable for the +Authorization+ header
        def basic_auth_header(username, password)
          'Basic ' + Rex::Text.encode_base64("#{username}:#{password}")
        end

        # Determines the login status from a CouchDB +/_session+ response.
        #
        # @param [Rex::Proto::Http::Response, nil] res the HTTP response
        # @param [String] username the user name that was submitted
        # @return [Hash] a hash with +:status+ and +:proof+ keys
        def parse_response(res, username)
          return { status: Metasploit::Model::Login::Status::UNABLE_TO_CONNECT, proof: res } if res.nil?

          # Not a CouchDB server (or no longer responding as one) -> no basis to
          # judge the credential, so do not report a false positive/negative.
          unless couchdb?(res)
            return { status: Metasploit::Model::Login::Status::UNABLE_TO_CONNECT, proof: res }
          end

          # 401 means the credential is simply wrong.
          return { status: Metasploit::Model::Login::Status::INCORRECT, proof: res } if res.code == 401

          # CouchDB answers 403 while an account is locked after too many failures
          return { status: Metasploit::Model::Login::Status::LOCKED_OUT, proof: res } if res.code == 403

          if res.code == 200
            name = session_name(res)
            # userCtx.name is the user the session belongs to. A null name is the
            # anonymous/admin-party context, which is not a successful
            # credentialed login.
            if !name.to_s.empty? && name.to_s.b == username.to_s.b
              return { status: Metasploit::Model::Login::Status::SUCCESSFUL, proof: res }
            end

            return { status: Metasploit::Model::Login::Status::INCORRECT, proof: res }
          end

          # anything else (e.g. a 500) says nothing about the credential
          { status: Metasploit::Model::Login::Status::UNABLE_TO_CONNECT, proof: res }
        end

        # @return [Boolean] whether the response looks like it came from CouchDB
        def couchdb?(res)
          return true if res.headers['Server'].to_s =~ /CouchDB/i

          body = res.body.to_s
          body.include?('"couchdb"') || body.include?('userCtx')
        end

        # Extracts +userCtx.name+ from a +/_session+ response body.
        #
        # @param [Rex::Proto::Http::Response] res the HTTP response
        # @return [String, nil] the authenticated user name, or nil
        def session_name(res)
          json = res.get_json_document
          return nil unless json.is_a?(Hash)

          user_ctx = json['userCtx']
          return nil unless user_ctx.is_a?(Hash)

          user_ctx['name']
        rescue StandardError
          nil
        end
      end
    end
  end
end
