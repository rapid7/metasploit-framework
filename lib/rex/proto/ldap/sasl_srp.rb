# frozen_string_literal: true

require 'securerandom'
require 'stringio'

module Rex
  module Proto
    module LDAP
      # Encodes and decodes the initial Cyrus SASL SRP exchange. Callers supply
      # the client evidence; password proof calculation, server-proof validation,
      # fast reauthentication, and the negotiated security layer are not implemented.
      # Cyrus SASL's SRP framing differs from VMware's RPC SRP mechanism.
      # The mechanism is described by the expired draft-burdis-cat-srp-sasl-08:
      # https://datatracker.ietf.org/doc/html/draft-burdis-cat-srp-sasl-08
      # Cyrus implementation (MakeBuffer/UnBuffer):
      # https://github.com/cyrusimap/cyrus-sasl/blob/cyrus-sasl-2.1.27/plugins/srp.c
      module SaslSrp
        class Error < ArgumentError; end

        # The option spelling and AES IV size match Cyrus SASL 2.1.27.
        DEFAULT_OPTIONS = 'mda=SHA-1,replay_detection,integrity=HMAC-SHA-1,confidentiality=AES'
        # Bound work on attacker-controlled group parameters to 8192 bits.
        MAX_MODULUS_BITS = 8192

        class << self
          # @param username [String] authentication identity
          # @param authorization_id [String] authorization identity
          # @return [String] initial SASL credentials
          def initial_response(username:, authorization_id: username)
            frame(string16(username.encode(::Encoding::UTF_8)) + string16(authorization_id.encode(::Encoding::UTF_8)) + string16('') + octets8(''))
          end

          # @param credentials [String] server's SASL credentials
          # @return [Hash] decoded modulus, generator, salt, server public value, and options
          # @raise [Error] if the challenge is malformed or unsupported
          def parse_challenge(credentials)
            raise Error, 'Missing SRP challenge' unless credentials.is_a?(String)

            stream = StringIO.new(credentials.b)
            length = read_exact(stream, 4).unpack1('N')
            raise Error, 'Incorrect SRP challenge length' unless length == credentials.bytesize - 4
            raise Error, 'Unsupported SRP reauthentication challenge' unless read_exact(stream, 1) == "\x00".b

            challenge = {
              modulus: read_integer(stream),
              generator: read_integer(stream),
              salt: read_string(stream, 1),
              server_public: read_integer(stream),
              options: read_string(stream, 2)
            }
            raise Error, 'Trailing SRP challenge data' unless stream.eof?

            validate_group(challenge[:modulus], challenge[:generator])
            raise Error, 'Invalid SRP server public value' unless challenge[:server_public].positive?

            challenge
          end

          # Encode a client response using a caller-supplied SRP evidence value.
          # This is also useful for exercising invalid-proof authentication paths.
          # @param challenge [Hash] decoded server challenge
          # @param proof [String] client evidence M1
          # @param options [String] negotiated Cyrus security-layer options
          # @param private_value [Integer, nil] private exponent; generated when nil
          # @param client_iv [String, nil] AES IV; generated when nil
          # @return [String] second-step SASL credentials
          # @raise [Error] if the group or private exponent is invalid
          def proof_response(challenge:, proof:, options: DEFAULT_OPTIONS, private_value: nil, client_iv: nil)
            modulus = challenge.fetch(:modulus)
            generator = challenge.fetch(:generator)
            validate_group(modulus, generator)
            private_value ||= SecureRandom.random_number((1 << 256) - 1) + 1
            raise Error, 'Invalid SRP private exponent' unless private_value.is_a?(Integer) && private_value.positive?

            public_value = generator.pow(private_value, modulus)
            client_iv ||= SecureRandom.random_bytes(16)
            frame(string16(integer_bytes(public_value)) + octets8(proof) + string16(options) + octets8(client_iv))
          end

          private

          def validate_group(modulus, generator)
            unless modulus.is_a?(Integer) && modulus > 2 && modulus.bit_length <= MAX_MODULUS_BITS && generator.is_a?(Integer) && generator > 1 && generator < modulus
              raise Error, 'Invalid or oversized SRP group'
            end
          end

          def integer_bytes(value)
            hex = value.to_s(16)
            hex = "0#{hex}" if hex.length.odd?
            [hex].pack('H*')
          end

          def frame(value)
            [value.bytesize].pack('N') + value
          end

          def string16(value)
            raise Error, 'SRP string exceeds 65535 bytes' if value.bytesize > 65_535

            [value.bytesize].pack('n') + value.b
          end

          def octets8(value)
            raise Error, 'SRP octet string exceeds 255 bytes' if value.bytesize > 255

            [value.bytesize].pack('C') + value.b
          end

          def read_exact(stream, length)
            value = stream.read(length)
            raise Error, 'Truncated SRP challenge' unless value && value.bytesize == length

            value
          end

          def read_string(stream, length_bytes)
            length = read_exact(stream, length_bytes).unpack1(length_bytes == 1 ? 'C' : 'n')
            read_exact(stream, length)
          end

          def read_integer(stream)
            value = read_string(stream, 2)
            raise Error, 'Empty SRP integer' if value.empty?

            value.unpack1('H*').to_i(16)
          end
        end
      end
    end
  end
end
