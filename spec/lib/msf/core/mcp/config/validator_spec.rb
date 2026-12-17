# frozen_string_literal: true

require 'open3'
require 'tmpdir'
require 'fileutils'

require 'msf/core/mcp'

RSpec.describe Msf::MCP::Config::Validator do
  describe '.validate!' do
    context 'with valid messagepack configuration' do
      let(:valid_config) do
        {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            port: 55553,
            user: 'msf',
            password: 'password'
          }
        }
      end

      it 'returns true for valid configuration' do
        expect(described_class.validate!(valid_config)).to be true
      end

      it 'does not raise error' do
        expect { described_class.validate!(valid_config) }.not_to raise_error
      end
    end

    context 'with valid json-rpc configuration' do
      let(:valid_config) do
        {
          msf_api: {
            type: 'json-rpc',
            host: 'localhost',
            port: 8081,
            token: 'secret_token_123'
          }
        }
      end

      it 'returns true for valid configuration' do
        expect(described_class.validate!(valid_config)).to be true
      end
    end

    context 'with missing optional fields' do
      it 'does not raise error for missing msf_api.type (has default)' do
        config = { msf_api: { host: 'localhost', user: 'msf', password: 'pass' } }

        expect do
          described_class.validate!(config)
        end.not_to raise_error
      end

      it 'does not raise error for missing msf_api.host (has default)' do
        config = { msf_api: { type: 'messagepack', user: 'msf', password: 'pass' } }

        expect do
          described_class.validate!(config)
        end.not_to raise_error
      end

      it 'raises ValidationError for empty msf_api.type' do
        config = {
          msf_api: {
            type: '',
            host: 'localhost',
            user: 'msf',
            password: 'pass'
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.type']).to eq('must be one of the valid API types: messagepack, json-rpc')
        end
      end

      it 'raises ValidationError for whitespace-only msf_api.host' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: '   ',
            user: 'msf',
            password: 'pass'
          }
        }

        # Whitespace host is not validated as "required", loader will apply default
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.host']).to eq('must be a non-empty string')
        end
      end

      it 'does not raise error for missing type and host (have defaults)' do
        config = { msf_api: { user: 'msf', password: 'pass' } }

        expect do
          described_class.validate!(config)
        end.not_to raise_error
      end
    end

    context 'with invalid enum values' do
      it 'raises ValidationError for invalid msf_api.type' do
        config = {
          msf_api: {
            type: 'soap',
            host: 'localhost'
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.type']).to eq('must be one of the valid API types: messagepack, json-rpc')
        end
      end

      it 'raises ValidationError for invalid mcp_transport' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            user: 'msf',
            password: 'password'
          },
          mcp: {
            transport: 'websocket'
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'mcp.transport']).to eq('must be one of the valid transport: stdio, http')
        end
      end

      it 'allows valid mcp_transport http' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            user: 'msf',
            password: 'password'
          },
          mcp: {
            transport: 'http'
          }
        }

        expect(described_class.validate!(config)).to be true
      end

      it 'allows valid mcp_transport stdio' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            user: 'msf',
            password: 'password'
          },
          mcp: {
            transport: 'stdio'
          }
        }

        expect(described_class.validate!(config)).to be true
      end
    end

    context 'with MCP auth token validation' do
      let(:base_config) do
        {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            user: 'msf',
            password: 'password'
          },
          mcp: {
            transport: 'http'
          }
        }
      end

      it 'accepts nil, empty, and printable non-whitespace string tokens' do
        [nil, '', 'password', 'abc_123-XYZ.~'].each do |auth_token|
          config = base_config.merge(mcp: base_config[:mcp].merge(auth_token: auth_token))
          expect(described_class.validate!(config)).to be true
        end
      end

      it 'rejects non-string tokens' do
        config = base_config.merge(mcp: base_config[:mcp].merge(auth_token: 123))

        expect { described_class.validate!(config) }.to raise_error(Msf::MCP::Config::ValidationError, /mcp\.auth_token must be a string/)
      end

      it 'rejects whitespace and non-printable tokens' do
        ['with space', "tab\t", "newline\n", "bad\x7f"].each do |auth_token|
          config = base_config.merge(mcp: base_config[:mcp].merge(auth_token: auth_token))

          expect { described_class.validate!(config) }.to raise_error(Msf::MCP::Config::ValidationError, /mcp\.auth_token must be a valid token/)
        end
      end

      it 'rejects auth tokens for stdio transport' do
        config = base_config.merge(mcp: { transport: 'stdio', auth_token: 'password' })

        expect { described_class.validate!(config) }.to raise_error(
          Msf::MCP::Config::ValidationError,
          /mcp\.auth_token authentication must only be used with the 'http' transport/
        )
      end
    end

    context 'with MCP TLS validation' do
      let(:rsa_key) { OpenSSL::PKey::RSA.new(2048) }
      let(:other_key) { OpenSSL::PKey::RSA.new(2048) }
      let(:certificate) do
        cert = OpenSSL::X509::Certificate.new
        cert.version = 2
        cert.serial = 1
        cert.subject = cert.issuer = OpenSSL::X509::Name.parse('/CN=localhost')
        cert.public_key = rsa_key.public_key
        cert.not_before = Time.now - 60
        cert.not_after = Time.now + 3600
        cert.sign(rsa_key, OpenSSL::Digest.new('SHA256'))
        cert
      end
      let(:cert_file) do
        Tempfile.new(['server', '.crt']).tap do |f|
          f.write(certificate.to_pem)
          f.flush
        end
      end
      let(:key_file) do
        Tempfile.new(['server', '.key']).tap do |f|
          f.write(rsa_key.to_pem)
          f.flush
        end
      end
      let(:config) do
        {
          msf_api: { type: 'messagepack', host: 'localhost', port: 55553, user: 'msf', password: 'password' },
          mcp: { transport: 'http', ssl: true, ssl_cert: cert_file.path, ssl_key: key_file.path }
        }
      end

      after do
        cert_file.close!
        key_file.close!
      end

      it 'accepts ssl with a readable certificate and key' do
        expect(described_class.validate!(config)).to be true
      end

      it 'rejects a private key that does not match the certificate' do
        File.write(key_file.path, other_key.to_pem)
        expect { described_class.validate!(config) }.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'mcp.ssl_key']).to match(/does not match mcp\.ssl_cert/)
        end
      end

      it 'rejects a certificate file that is not valid PEM' do
        File.write(cert_file.path, 'not a certificate')
        expect { described_class.validate!(config) }.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'mcp.ssl_cert']).to match(/must be a valid PEM certificate/)
        end
      end

      it 'rejects a key file that is not valid PEM' do
        File.write(key_file.path, 'not a key')
        expect { described_class.validate!(config) }.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'mcp.ssl_key']).to match(/unencrypted PEM private key/)
        end
      end

      it 'rejects a DER encoded certificate' do
        File.binwrite(cert_file.path, certificate.to_der)
        expect { described_class.validate!(config) }.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'mcp.ssl_cert']).to match(/must be a valid PEM certificate/)
        end
      end

      it 'rejects a certificate chain with a malformed intermediate' do
        bad = "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n"
        File.write(cert_file.path, certificate.to_pem + bad)
        expect { described_class.validate!(config) }.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'mcp.ssl_cert']).to match(/must be a valid PEM certificate/)
        end
      end

      it 'rejects an encrypted private key' do
        File.write(key_file.path, rsa_key.private_to_pem(OpenSSL::Cipher.new('aes-256-cbc'), 'secret'))
        expect { described_class.validate!(config) }.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'mcp.ssl_key']).to match(/unencrypted PEM private key/)
        end
      end

      it 'accepts an Ed25519 certificate and key pair' do
        ed_key = OpenSSL::PKey.generate_key('ED25519')
        ed_cert = OpenSSL::X509::Certificate.new
        ed_cert.version = 2
        ed_cert.serial = 1
        ed_cert.subject = ed_cert.issuer = OpenSSL::X509::Name.parse('/CN=localhost')
        ed_cert.public_key = ed_key
        ed_cert.not_before = Time.now - 60
        ed_cert.not_after = Time.now + 3600
        ed_cert.sign(ed_key, nil)
        File.write(cert_file.path, ed_cert.to_pem)
        File.write(key_file.path, ed_key.private_to_pem)
        expect(described_class.validate!(config)).to be true
      end

      it 'accepts an RSA-PSS certificate and key pair' do
        Dir.mktmpdir('mcp_pss') do |dir|
          out, status = Open3.capture2e(
            'openssl', 'req', '-x509', '-newkey', 'rsa-pss', '-pkeyopt', 'rsa_keygen_bits:2048',
            '-sigopt', 'rsa_padding_mode:pss', '-nodes', '-days', '1', '-subj', '/CN=localhost',
            '-keyout', File.join(dir, 'k.pem'), '-out', File.join(dir, 'c.pem')
          )
          skip "openssl CLI cannot create an RSA-PSS pair: #{out}" unless status.success?

          FileUtils.cp(File.join(dir, 'c.pem'), cert_file.path)
          FileUtils.cp(File.join(dir, 'k.pem'), key_file.path)
          expect(described_class.validate!(config)).to be true
        end
      end

      it 'rejects a key file that only contains a public key' do
        File.write(key_file.path, rsa_key.public_key.to_pem)
        expect { described_class.validate!(config) }.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'mcp.ssl_key']).to match(/private key|valid PEM/)
        end
      end

      it 'does not require a certificate when ssl is disabled' do
        config[:mcp] = { transport: 'http', ssl: false }
        expect(described_class.validate!(config)).to be true
      end

      it 'rejects ssl enabled with no cert/key' do
        config[:mcp] = { transport: 'http', ssl: true }
        expect { described_class.validate!(config) }.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'mcp.ssl_cert']).to match(/is required when mcp\.ssl is true/)
          expect(error.errors[:'mcp.ssl_key']).to match(/is required when mcp\.ssl is true/)
        end
      end

      it 'does not check certificate paths when ssl is disabled' do
        config[:mcp] = {
          transport: 'http', ssl: false,
          ssl_cert: '/nonexistent/server.crt', ssl_key: '/nonexistent/server.key'
        }
        expect(described_class.validate!(config)).to be true
      end

      it 'rejects a non-boolean ssl value' do
        config[:mcp][:ssl] = 'yes'
        expect { described_class.validate!(config) }.to raise_error(Msf::MCP::Config::ValidationError, /mcp\.ssl must be boolean/)
      end

      it 'rejects ssl_cert given without ssl_key' do
        config[:mcp].delete(:ssl_key)
        expect { described_class.validate!(config) }.to raise_error(Msf::MCP::Config::ValidationError, /mcp\.ssl_key is required when mcp\.ssl is true/)
      end

      it 'rejects ssl_key given without ssl_cert' do
        config[:mcp].delete(:ssl_cert)
        expect { described_class.validate!(config) }.to raise_error(Msf::MCP::Config::ValidationError, /mcp\.ssl_cert is required when mcp\.ssl is true/)
      end

      it 'rejects a certificate path that is not a readable file' do
        config[:mcp][:ssl_cert] = '/nonexistent/server.crt'
        expect { described_class.validate!(config) }.to raise_error(Msf::MCP::Config::ValidationError, /mcp\.ssl_cert must be a readable file/)
      end

      it 'rejects ssl with the stdio transport' do
        config[:mcp][:transport] = 'stdio'
        expect { described_class.validate!(config) }.to raise_error(Msf::MCP::Config::ValidationError, /TLS must only be used with the 'http' transport/)
      end

      it 'flags mcp.ssl_cert (not mcp.ssl) when ssl_cert is set without ssl enabled on a non-http transport' do
        config[:mcp] = { transport: 'stdio', ssl: false, ssl_cert: cert_file.path }
        expect { described_class.validate!(config) }.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'mcp.ssl_cert']).to match(/TLS must only be used with the 'http' transport/)
        end
      end
    end

    context 'with Puma thread/worker validation' do
      let(:valid_base) do
        {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            user: 'msf',
            password: 'password'
          },
          mcp: { transport: 'http' }
        }
      end

      it 'accepts valid min_threads value' do
        config = valid_base.merge(mcp: { transport: 'http', min_threads: 2 })
        expect(described_class.validate!(config)).to be true
      end

      it 'accepts valid max_threads value' do
        config = valid_base.merge(mcp: { transport: 'http', max_threads: 16 })
        expect(described_class.validate!(config)).to be true
      end

      it 'accepts valid workers value' do
        config = valid_base.merge(mcp: { transport: 'http', workers: 4 })
        expect(described_class.validate!(config)).to be true
      end

      it 'rejects negative min_threads' do
        config = valid_base.merge(mcp: { transport: 'http', min_threads: -1 })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'mcp.min_threads']).to include('>= 0')
        end
      end

      it 'rejects zero max_threads' do
        config = valid_base.merge(mcp: { transport: 'http', max_threads: 0 })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'mcp.max_threads']).to include('>= 1')
        end
      end

      it 'rejects negative workers' do
        config = valid_base.merge(mcp: { transport: 'http', workers: -1 })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'mcp.workers']).to include('>= 0')
        end
      end

      it 'rejects min_threads greater than max_threads' do
        config = valid_base.merge(mcp: { transport: 'http', min_threads: 10, max_threads: 5 })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'mcp.min_threads']).to include('less than or equal')
        end
      end

      it 'rejects non-integer min_threads' do
        config = valid_base.merge(mcp: { transport: 'http', min_threads: 'abc' })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'mcp.min_threads']).to include('>= 0')
        end
      end
    end

    context 'with port validation' do
      it 'accepts port 8080' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            port: 8080,
            user: 'msf',
            password: 'password'
          }
        }

        expect(described_class.validate!(config)).to be true
      end

      it 'accepts port 1' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            port: 1,
            user: 'msf',
            password: 'password'
          }
        }

        expect(described_class.validate!(config)).to be true
      end

      it 'accepts port 65535' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            port: 65535,
            user: 'msf',
            password: 'password'
          }
        }

        expect(described_class.validate!(config)).to be true
      end

      it 'rejects port 0' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            port: 0,
            user: 'msf',
            password: 'password'
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.port']).to eq('must be between 1 and 65535')
        end
      end

      it 'rejects negative port' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            port: -1,
            user: 'msf',
            password: 'password'
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.port']).to eq('must be between 1 and 65535')
        end
      end

      it 'rejects port 65536' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            port: 65536,
            user: 'msf',
            password: 'password'
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.port']).to eq('must be between 1 and 65535')
        end
      end
    end

    context 'with auto_start_rpc validation' do
      it 'accepts auto_start_rpc set to true' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            user: 'msf',
            password: 'password',
            auto_start_rpc: true
          }
        }

        expect(described_class.validate!(config)).to be true
      end

      it 'accepts auto_start_rpc set to false' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            user: 'msf',
            password: 'password',
            auto_start_rpc: false
          }
        }

        expect(described_class.validate!(config)).to be true
      end

      it 'raises ValidationError for non-boolean auto_start_rpc' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            user: 'msf',
            password: 'password',
            auto_start_rpc: 'yes'
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.auto_start_rpc']).to eq('must be boolean (true or false)')
        end
      end

      it 'raises ValidationError for integer auto_start_rpc' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            user: 'msf',
            password: 'password',
            auto_start_rpc: 1
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.auto_start_rpc']).to eq('must be boolean (true or false)')
        end
      end

      it 'does not raise error when auto_start_rpc is not present' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            user: 'msf',
            password: 'password'
          }
        }

        expect { described_class.validate!(config) }.not_to raise_error
      end
    end

    context 'with conditional messagepack authentication requirements' do
      it 'raises ValidationError for missing msf_api.user when auto-start cannot generate credentials' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            password: 'password',
            auto_start_rpc: false
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.user']).to eq('is required for MessagePack authentication. Use --user option or MSF_API_USER environment variable')
        end
      end

      it 'raises ValidationError for empty msf_api.user' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            user: '',
            password: 'password',
            auto_start_rpc: false
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.user']).to eq('is required for MessagePack authentication. Use --user option or MSF_API_USER environment variable')
        end
      end

      it 'raises ValidationError for missing msf_api.password when auto-start cannot generate credentials' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            user: 'msf',
            auto_start_rpc: false
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.password']).to eq('is required for MessagePack authentication. Use --password option or MSF_API_PASSWORD environment variable')
        end
      end

      it 'raises ValidationError for whitespace-only msf_api.password' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            user: 'msf',
            password: '   ',
            auto_start_rpc: false
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.password']).to eq('is required for MessagePack authentication. Use --password option or MSF_API_PASSWORD environment variable')
        end
      end

      it 'raises ValidationError for both missing user and password when auto-start is disabled' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            auto_start_rpc: false
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.user']).to eq('is required for MessagePack authentication. Use --user option or MSF_API_USER environment variable')
          expect(error.errors[:'msf_api.password']).to eq('is required for MessagePack authentication. Use --password option or MSF_API_PASSWORD environment variable')
        end
      end

      it 'raises ValidationError for both missing user and password on remote host' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: '192.0.2.1',
            auto_start_rpc: true
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.user']).to be_a(String)
          expect(error.errors[:'msf_api.password']).to be_a(String)
        end
      end

      it 'raises ValidationError for only user provided (partial credentials)' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            user: 'msf',
            auto_start_rpc: true
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.password']).to be_a(String)
        end
      end

      it 'raises ValidationError for only password provided (partial credentials)' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            password: 'pass',
            auto_start_rpc: true
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.user']).to be_a(String)
        end
      end
    end

    context 'with optional credentials when auto-start can generate them' do
      it 'allows missing credentials on localhost with auto_start_rpc enabled' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            auto_start_rpc: true
          }
        }

        expect(described_class.validate!(config)).to be true
      end

      it 'allows missing credentials on 127.0.0.1 with auto_start_rpc enabled' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: '127.0.0.1',
            auto_start_rpc: true
          }
        }

        expect(described_class.validate!(config)).to be true
      end

      it 'allows missing credentials on ::1 with auto_start_rpc enabled' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: '::1',
            auto_start_rpc: true
          }
        }

        expect(described_class.validate!(config)).to be true
      end

      it 'allows missing credentials when auto_start_rpc key is absent (defaults to true)' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost'
          }
        }

        expect(described_class.validate!(config)).to be true
      end

      it 'does not allow missing credentials on remote host even with auto_start_rpc true' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: '192.0.2.1',
            auto_start_rpc: true
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError)
      end

      it 'does not allow missing credentials when auto_start_rpc is false' do
        config = {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            auto_start_rpc: false
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError)
      end
    end

    context 'with conditional json-rpc authentication requirements' do
      it 'raises ValidationError for missing msf_api.token' do
        config = {
          msf_api: {
            type: 'json-rpc',
            host: 'localhost'
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.token']).to eq('is required for JSON-RPC authentication')
        end
      end

      it 'raises ValidationError for empty msf_api.token' do
        config = {
          msf_api: {
            type: 'json-rpc',
            host: 'localhost',
            token: ''
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.token']).to eq('is required for JSON-RPC authentication')
        end
      end

      it 'raises ValidationError for whitespace-only msf_api.token' do
        config = {
          msf_api: {
            type: 'json-rpc',
            host: 'localhost',
            token: '   '
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'msf_api.token']).to eq('is required for JSON-RPC authentication')
        end
      end

      it 'accepts valid token' do
        config = {
          msf_api: {
            type: 'json-rpc',
            host: 'localhost',
            token: 'valid_token_123'
          }
        }

        expect(described_class.validate!(config)).to be true
      end
    end

    context 'with multiple validation errors' do
      it 'collects all validation errors' do
        config = {
          msf_api: {
            type: 'invalid_type',
            port: 0,
            user: 'msf',
            password: 'pass'
          },
          mcp: {
            transport: 'invalid'
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors.keys).to include(:'msf_api.type', :'msf_api.port', :'mcp.transport')
          expect(error.errors.size).to be >= 3
        end
      end

      it 'includes all errors in message' do
        config = {
          msf_api: {
            type: 'messagepack',
            port: 70000,
            user: '',
            password: ''
          }
        }

        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.message).to include('msf_api.port')
          expect(error.message).to include('msf_api.user')
          expect(error.message).to include('msf_api.password')
        end
      end
    end
    context 'with rate_limit validation' do
      let(:base_config) do
        {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            user: 'msf',
            password: 'pass'
          }
        }
      end

      it 'accepts valid rate_limit configuration' do
        config = base_config.merge(rate_limit: { enabled: true, requests_per_minute: 60, burst_size: 10 })
        expect(described_class.validate!(config)).to be true
      end

      it 'accepts rate_limit with only enabled' do
        config = base_config.merge(rate_limit: { enabled: false })
        expect(described_class.validate!(config)).to be true
      end

      it 'accepts rate_limit with no keys (all optional)' do
        config = base_config.merge(rate_limit: {})
        expect(described_class.validate!(config)).to be true
      end

      it 'does not validate rate_limit when section is absent' do
        expect(described_class.validate!(base_config)).to be true
      end

      it 'raises ValidationError when rate_limit is not a Hash' do
        config = base_config.merge(rate_limit: 'yes')
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:rate_limit]).to eq('must be a configuration hash')
        end
      end

      it 'raises ValidationError for non-boolean enabled' do
        config = base_config.merge(rate_limit: { enabled: 'yes' })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'rate_limit.enabled']).to eq('must be boolean (true or false)')
        end
      end

      it 'raises ValidationError for requests_per_minute of 0' do
        config = base_config.merge(rate_limit: { requests_per_minute: 0 })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'rate_limit.requests_per_minute']).to eq('must be an integer >= 1')
        end
      end

      it 'raises ValidationError for negative requests_per_minute' do
        config = base_config.merge(rate_limit: { requests_per_minute: -5 })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'rate_limit.requests_per_minute']).to eq('must be an integer >= 1')
        end
      end

      it 'raises ValidationError for non-integer requests_per_minute' do
        config = base_config.merge(rate_limit: { requests_per_minute: 'fast' })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'rate_limit.requests_per_minute']).to eq('must be an integer >= 1')
        end
      end

      it 'raises ValidationError for float requests_per_minute' do
        config = base_config.merge(rate_limit: { requests_per_minute: 1.5 })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'rate_limit.requests_per_minute']).to eq('must be an integer >= 1')
        end
      end

      it 'accepts requests_per_minute of 1' do
        config = base_config.merge(rate_limit: { requests_per_minute: 1 })
        expect(described_class.validate!(config)).to be true
      end

      it 'raises ValidationError for burst_size of 0' do
        config = base_config.merge(rate_limit: { burst_size: 0 })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'rate_limit.burst_size']).to eq('must be an integer >= 1')
        end
      end

      it 'raises ValidationError for negative burst_size' do
        config = base_config.merge(rate_limit: { burst_size: -1 })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'rate_limit.burst_size']).to eq('must be an integer >= 1')
        end
      end

      it 'raises ValidationError for non-integer burst_size' do
        config = base_config.merge(rate_limit: { burst_size: 'large' })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'rate_limit.burst_size']).to eq('must be an integer >= 1')
        end
      end

      it 'accepts burst_size of 1' do
        config = base_config.merge(rate_limit: { burst_size: 1 })
        expect(described_class.validate!(config)).to be true
      end

      it 'collects multiple rate_limit errors at once' do
        config = base_config.merge(rate_limit: { enabled: 'yes', requests_per_minute: 0, burst_size: -1 })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors.keys).to include(:'rate_limit.enabled', :'rate_limit.requests_per_minute', :'rate_limit.burst_size')
        end
      end
    end
    context 'with mcp section type validation' do
      let(:base_config) do
        {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            user: 'msf',
            password: 'pass'
          }
        }
      end

      it 'raises ValidationError when mcp is not a Hash' do
        config = base_config.merge(mcp: 'stdio')
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:mcp]).to eq('must be a configuration hash')
        end
      end

      it 'raises ValidationError when mcp is an integer' do
        config = base_config.merge(mcp: 42)
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:mcp]).to eq('must be a configuration hash')
        end
      end

      it 'does not raise when mcp is absent' do
        expect(described_class.validate!(base_config)).to be true
      end
    end

    context 'with logging validation' do
      let(:base_config) do
        {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            user: 'msf',
            password: 'pass'
          }
        }
      end

      it 'accepts valid logging configuration' do
        config = base_config.merge(logging: { enabled: true, level: 'INFO', log_file: 'msfmcp.log' })
        expect(described_class.validate!(config)).to be true
      end

      it 'accepts logging with no keys' do
        config = base_config.merge(logging: {})
        expect(described_class.validate!(config)).to be true
      end

      it 'does not validate logging when section is absent' do
        expect(described_class.validate!(base_config)).to be true
      end

      it 'raises ValidationError when logging is not a Hash' do
        config = base_config.merge(logging: true)
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:logging]).to eq('must be a configuration hash')
        end
      end

      it 'raises ValidationError for non-boolean logging.enabled' do
        config = base_config.merge(logging: { enabled: 'yes' })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'logging.enabled']).to eq('must be boolean (true or false)')
        end
      end

      it 'raises ValidationError for invalid logging.level' do
        config = base_config.merge(logging: { level: 'VERBOSE' })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'logging.level']).to include('must be one of')
        end
      end

      it 'accepts all valid log levels' do
        %w[DEBUG INFO WARN ERROR].each do |level|
          config = base_config.merge(logging: { level: level })
          expect(described_class.validate!(config)).to be true
        end
      end

      it 'accepts case-insensitive log levels' do
        config = base_config.merge(logging: { level: 'info' })
        expect(described_class.validate!(config)).to be true
      end

      it 'raises ValidationError for empty logging.log_file' do
        config = base_config.merge(logging: { log_file: '' })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'logging.log_file']).to eq('must be a non-empty string')
        end
      end

      it 'raises ValidationError for whitespace-only logging.log_file' do
        config = base_config.merge(logging: { log_file: '   ' })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'logging.log_file']).to eq('must be a non-empty string')
        end
      end

      it 'accepts sanitize set to true' do
        config = base_config.merge(logging: { sanitize: true })
        expect(described_class.validate!(config)).to be true
      end

      it 'accepts sanitize set to false' do
        config = base_config.merge(logging: { sanitize: false })
        expect(described_class.validate!(config)).to be true
      end

      it 'raises ValidationError for non-boolean logging.sanitize' do
        config = base_config.merge(logging: { sanitize: 'yes' })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'logging.sanitize']).to eq('must be boolean (true or false)')
        end
      end

      it 'does not validate sanitize when key is absent' do
        config = base_config.merge(logging: { enabled: true, level: 'INFO' })
        expect(described_class.validate!(config)).to be true
      end
    end

    context 'with dangerous_actions validation' do
      let(:base_config) do
        {
          msf_api: {
            type: 'messagepack',
            host: 'localhost',
            user: 'msf',
            password: 'password'
          }
        }
      end

      it 'accepts dangerous_actions set to true' do
        config = base_config.merge(mcp: { dangerous_actions: true })
        expect(described_class.validate!(config)).to be true
      end

      it 'accepts dangerous_actions set to false' do
        config = base_config.merge(mcp: { dangerous_actions: false })
        expect(described_class.validate!(config)).to be true
      end

      it 'does not raise when dangerous_actions is not present' do
        config = base_config.merge(mcp: { transport: 'stdio' })
        expect(described_class.validate!(config)).to be true
      end

      it 'rejects non-boolean dangerous_actions (string)' do
        config = base_config.merge(mcp: { dangerous_actions: 'true' })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'mcp.dangerous_actions']).to eq('must be boolean (true or false)')
        end
      end

      it 'rejects non-boolean dangerous_actions (integer)' do
        config = base_config.merge(mcp: { dangerous_actions: 1 })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'mcp.dangerous_actions']).to eq('must be boolean (true or false)')
        end
      end

      it 'rejects non-boolean dangerous_actions (nil)' do
        config = base_config.merge(mcp: { dangerous_actions: nil })
        expect do
          described_class.validate!(config)
        end.to raise_error(Msf::MCP::Config::ValidationError) do |error|
          expect(error.errors[:'mcp.dangerous_actions']).to eq('must be boolean (true or false)')
        end
      end
    end
  end

  describe '#credentials_can_be_generated?' do
    subject(:validator) { described_class.new }

    it 'returns true for localhost with auto_start_rpc true' do
      config = { msf_api: { host: 'localhost', auto_start_rpc: true } }
      expect(validator.send(:credentials_can_be_generated?, config)).to be true
    end

    it 'returns true for 127.0.0.1 with auto_start_rpc true' do
      config = { msf_api: { host: '127.0.0.1', auto_start_rpc: true } }
      expect(validator.send(:credentials_can_be_generated?, config)).to be true
    end

    it 'returns true for ::1 with auto_start_rpc true' do
      config = { msf_api: { host: '::1', auto_start_rpc: true } }
      expect(validator.send(:credentials_can_be_generated?, config)).to be true
    end

    it 'returns true when auto_start_rpc key is absent (not explicitly false)' do
      config = { msf_api: { host: 'localhost' } }
      expect(validator.send(:credentials_can_be_generated?, config)).to be true
    end

    it 'returns false when auto_start_rpc is false' do
      config = { msf_api: { host: 'localhost', auto_start_rpc: false } }
      expect(validator.send(:credentials_can_be_generated?, config)).to be false
    end

    it 'returns false for remote host' do
      config = { msf_api: { host: '192.0.2.1', auto_start_rpc: true } }
      expect(validator.send(:credentials_can_be_generated?, config)).to be false
    end

    it 'returns false for remote hostname' do
      config = { msf_api: { host: 'remote.example.com', auto_start_rpc: true } }
      expect(validator.send(:credentials_can_be_generated?, config)).to be false
    end

    it 'returns false when host is nil' do
      config = { msf_api: { auto_start_rpc: true } }
      expect(validator.send(:credentials_can_be_generated?, config)).to be false
    end
  end

  describe Msf::MCP::Config::ValidationError do
    describe '#message' do
      it 'has default message for empty errors' do
        error = described_class.new({})
        expect(error.message).to eq('Configuration validation failed')
      end

      it 'includes field names and error descriptions' do
        errors = {
          'msf_api.host': 'is required',
          'msf_api.port': 'must be between 1 and 65535'
        }
        error = described_class.new(errors)

        expect(error.message).to include('msf_api.host is required')
        expect(error.message).to include('msf_api.port must be between 1 and 65535')
      end

      it 'formats multiple errors with bullets' do
        errors = {
          'msf_api.type': 'is required',
          'msf_api.host': 'is required'
        }
        error = described_class.new(errors)

        expect(error.message).to include('Configuration validation failed:')
        expect(error.message).to include('  - ')
      end
    end

    describe '#errors' do
      it 'provides access to errors hash' do
        errors = { 'msf_api.host': 'is required' }
        error = described_class.new(errors)

        expect(error.errors).to eq(errors)
      end
    end
  end
end
