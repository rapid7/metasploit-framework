# frozen_string_literal: true

require 'spec_helper'
require 'rex/text'
require 'openssl'
require 'tmpdir'
require 'fileutils'
require Metasploit::Framework.root.join('plugins/mcp.rb').to_path

RSpec.describe Msf::Plugin::MCP do
  include_context 'Msf::UIDriver'

  let(:framework) { instance_double(Msf::Framework) }
  let(:framework_datastore) { { 'VERBOSE' => false } }
  let(:output) { driver_output }
  let(:base_opts) { { 'LocalOutput' => output } }

  let(:mock_thread) do
    instance_double(Thread, alive?: false, join: true, kill: nil)
  end

  let(:threads_manager) do
    instance_double('Msf::Framework::ThreadManager').tap do |tm|
      allow(tm).to receive(:spawn).and_return(mock_thread)
    end
  end

  let(:plugins_collection) do
    instance_double('Msf::PluginManager').tap do |pm|
      allow(pm).to receive(:find).and_return(nil)
      allow(pm).to receive(:load).and_return(true)
      allow(pm).to receive(:unload).and_return(true)
    end
  end

  let(:mock_client_class) do
    Class.new do
      def initialize(**_args); end

      def authenticate(*_args)
        'token'
      end
    end
  end

  let(:mock_rate_limiter_class) do
    Class.new do
      def initialize(**_args); end
    end
  end

  let(:mock_server_class) do
    Class.new do
      def self.generate_auth_token
        'a' * 64
      end

      def initialize(**_args); end

      def start(**_args); end
      def shutdown; end
    end
  end

  before do
    allow(framework).to receive(:threads).and_return(threads_manager)
    allow(framework).to receive(:plugins).and_return(plugins_collection)
    allow(framework).to receive(:datastore).and_return(framework_datastore)

    stub_const('Msf::MCP::Metasploit::Client', mock_client_class)
    stub_const('Msf::MCP::Metasploit::AuthenticationError', Class.new(StandardError))
    stub_const('Msf::MCP::Metasploit::ConnectionError', Class.new(StandardError))
    stub_const('Msf::MCP::Security::RateLimiter', mock_rate_limiter_class)
    stub_const('Msf::MCP::Server', mock_server_class)

    allow(Rex::Text).to receive(:rand_text_alphanumeric).with(12).and_return('abcdefghijkl')
    allow_any_instance_of(described_class).to receive(:sleep)
    # Default: skip TCP verification since tests don't bind real ports
    allow_any_instance_of(Msf::Plugin::MCP).to receive(:verify_msgrpc_started!)
    allow_any_instance_of(Msf::Plugin::MCP).to receive(:verify_mcp_server_started!)
    allow_any_instance_of(Msf::Plugin::MCP).to receive(:verify_port_available!)

    mock_dispatcher = instance_double(Msf::Plugin::MCP::McpCommandDispatcher)
    allow(mock_dispatcher).to receive(:plugin=)
    allow_any_instance_of(Msf::Plugin::MCP).to receive(:add_console_dispatcher).and_return(mock_dispatcher)
    allow_any_instance_of(Msf::Plugin::MCP).to receive(:remove_console_dispatcher)
  end

  describe '#initialize' do
    subject(:plugin) { described_class.new(framework, base_opts) }

    it 'creates the plugin successfully without starting the server' do
      expect { plugin }.not_to raise_error
    end

    it 'does not create an MCP client' do
      expect(mock_client_class).not_to receive(:new)
      plugin
    end

    it 'does not spawn a server thread' do
      expect(threads_manager).not_to receive(:spawn)
      plugin
    end

    it 'prints a message about using mcp start' do
      plugin
      expect(@output.join("\n")).to include('mcp start')
    end

    it 'registers the command dispatcher' do
      expect_any_instance_of(described_class).to receive(:add_console_dispatcher)
        .with(described_class::McpCommandDispatcher)
        .and_return(instance_double(described_class::McpCommandDispatcher, :plugin= => nil))
      plugin
    end

    it 'has nil server_config' do
      expect(plugin.server_config).to be_nil
    end
  end

  describe '#start_server' do
    subject(:plugin) { described_class.new(framework, base_opts) }

    context 'with default options' do
      before { plugin.start_server({}) }

      it 'creates an MCP client' do
        expect(plugin.msf_client).not_to be_nil
      end

      it 'starts the server in a background thread' do
        expect(threads_manager).to have_received(:spawn).with('MCPServer', false)
      end

      it 'prints a status message with the listening address' do
        expect(@output.join("\n")).to include('MCP server listening on http://localhost:3000/')
      end

      it 'stores the server configuration' do
        expect(plugin.server_config).to be_a(Hash)
        expect(plugin.server_config[:mcp][:transport]).to eq('http')
      end
    end

    context 'with custom options' do
      before { plugin.start_server('ServerHost' => '0.0.0.0', 'ServerPort' => '8080') }

      it 'applies the provided host and port' do
        expect(plugin.server_config[:mcp][:host]).to eq('0.0.0.0')
        expect(plugin.server_config[:mcp][:port]).to eq(8080)
      end
    end

    context 'with AuthToken options' do
      let(:mock_server) { instance_double(mock_server_class, shutdown: nil) }

      before do
        allow(mock_server_class).to receive(:new).and_return(mock_server)
        allow(mock_server).to receive(:class).and_return(mock_server_class)
        allow(threads_manager).to receive(:spawn) do |_name, _critical, &block|
          block.call
          mock_thread
        end
      end

      it 'generates a bearer token when AuthToken is omitted' do
        expect(mock_server).to receive(:start).with(hash_including(auth_token: 'a' * 64))

        plugin.start_server({})

        expect(@output.join("\n")).to include('Authentication: Bearer token (auto-generated)')
        expect(@output.join("\n")).to include("Authorization: Bearer #{'a' * 64}")
      end

      it 'uses an explicit AuthToken without printing it' do
        expect(mock_server_class).not_to receive(:generate_auth_token)
        expect(mock_server).to receive(:start).with(hash_including(auth_token: 'custom-token'))

        plugin.start_server('AuthToken' => 'custom-token')

        expect(@output.join("\n")).to include('Authentication: enabled')
        expect(@output.join("\n")).not_to include('custom-token')
      end

      it 'disables authentication when AuthToken is blank' do
        expect(mock_server_class).not_to receive(:generate_auth_token)
        expect(mock_server).to receive(:start).with(hash_including(auth_token: nil))

        plugin.start_server('AuthToken' => '')

        expect(@output.join("\n")).to include('Authentication: disabled')
      end
    end

    context 'dangerous_actions startup indication' do
      it 'prints a status line noting dangerous mode is disabled by default' do
        plugin.start_server({})
        expect(@output.join("\n")).to include('Dangerous actions mode is disabled')
      end

      it 'prints a warning banner when DangerousActions=true' do
        plugin.start_server('DangerousActions' => 'true')
        expect(@error.join("\n")).to match(/Dangerous actions mode is ENABLED/)
      end

      it 'accepts DangerousActions case-insensitively' do
        plugin.start_server('DangerousActions' => 'TRUE')
        expect(plugin.server_config[:mcp][:dangerous_actions]).to eq(true)
        expect(@error.join("\n")).to match(/Dangerous actions mode is ENABLED/)
      end

      it 'defaults dangerous_actions from Msf::MCP::Config::Defaults::DANGEROUS_ACTIONS when unset' do
        plugin.start_server({})
        expect(plugin.server_config[:mcp][:dangerous_actions])
          .to eq(Msf::MCP::Config::Defaults::DANGEROUS_ACTIONS)
      end
    end

    context 'wiring dangerous_actions into Msf::MCP::Server' do
      it 'passes dangerous_actions: false to Msf::MCP::Server.new by default' do
        expect(mock_server_class).to receive(:new)
          .with(hash_including(dangerous_actions: false))
          .and_call_original
        plugin.start_server({})
      end

      it 'passes dangerous_actions: true to Msf::MCP::Server.new when enabled' do
        expect(mock_server_class).to receive(:new)
          .with(hash_including(dangerous_actions: true))
          .and_call_original
        plugin.start_server('DangerousActions' => 'true')
      end
    end

    context 'RpcSSL case-insensitive parsing (end-to-end)' do
      it 'accepts RpcSSL=TRUE and resolves ssl to true' do
        plugin.start_server('RpcHost' => '192.0.2.10',
                            'RpcUser' => 'msf',
                            'RpcPass' => 'remote_pass',
                            'RpcSSL'  => 'TRUE')
        expect(plugin.server_config[:rpc][:ssl]).to eq(true)
      end

      it 'accepts RpcSSL=False and resolves ssl to false' do
        plugin.start_server('RpcHost' => '192.0.2.10',
                            'RpcUser' => 'msf',
                            'RpcPass' => 'remote_pass',
                            'RpcSSL'  => 'False')
        expect(plugin.server_config[:rpc][:ssl]).to eq(false)
      end
    end

    context 'SSL case-insensitive parsing (end-to-end)' do
      let(:tls_dir) { Dir.mktmpdir('mcp_spec_tls') }
      let(:tls_paths) do
        key = OpenSSL::PKey::RSA.new(2048)
        cert = OpenSSL::X509::Certificate.new
        cert.version = 2
        cert.serial = 1
        cert.subject = cert.issuer = OpenSSL::X509::Name.parse('/CN=localhost')
        cert.public_key = key.public_key
        cert.not_before = Time.now - 60
        cert.not_after = Time.now + 3600
        cert.sign(key, OpenSSL::Digest.new('SHA256'))
        cert_path = File.join(tls_dir, 'server.crt')
        key_path = File.join(tls_dir, 'server.key')
        File.write(cert_path, cert.to_pem)
        File.write(key_path, key.to_pem)
        [cert_path, key_path]
      end

      after { FileUtils.remove_entry(tls_dir) if File.directory?(tls_dir) }

      it 'accepts SSL=TRUE and resolves ssl to true' do
        cert_path, key_path = tls_paths
        plugin.start_server('SSL' => 'TRUE', 'SSLCert' => cert_path, 'SSLKey' => key_path)
        expect(plugin.server_config[:mcp][:ssl]).to eq(true)
      end

      it 'accepts SSL=False and resolves ssl to false' do
        plugin.start_server('SSL' => 'False')
        expect(plugin.server_config[:mcp][:ssl]).to eq(false)
      end

      it 'accepts SSL=false with certificate paths configured without failing' do
        cert_path, key_path = tls_paths
        plugin.start_server('SSL' => 'false', 'SSLCert' => cert_path, 'SSLKey' => key_path)
        expect(plugin.server_config[:mcp][:ssl]).to eq(false)
      end

      it 'fails with a descriptive error when SSL=true has no certificate or key' do
        plugin.start_server('SSL' => 'true')
        expect(@error.join("\n")).to include('Failed to start MCP server')
        expect(@error.join("\n")).to include('SSLCert')
        expect(plugin.server_config).to be_nil
      end

      it 'fails when SSL=true has a certificate but no key' do
        cert_path, = tls_paths
        plugin.start_server('SSL' => 'true', 'SSLCert' => cert_path)
        expect(@error.join("\n")).to include('SSLKey')
        expect(plugin.server_config).to be_nil
      end

      it 'fails when the private key does not match the certificate' do
        cert_path, key_path = tls_paths
        File.write(key_path, OpenSSL::PKey::RSA.new(2048).to_pem)
        plugin.start_server('SSL' => 'true', 'SSLCert' => cert_path, 'SSLKey' => key_path)
        expect(@error.join("\n")).to include('does not match')
        expect(plugin.server_config).to be_nil
      end

      it 'expands ~ in certificate paths' do
        cert_path, key_path = tls_paths
        allow(File).to receive(:expand_path).and_call_original
        allow(File).to receive(:expand_path).with('~/server.crt').and_return(cert_path)
        allow(File).to receive(:expand_path).with('~/server.key').and_return(key_path)
        plugin.start_server('SSL' => 'true', 'SSLCert' => '~/server.crt', 'SSLKey' => '~/server.key')
        expect(plugin.server_config[:mcp][:ssl_cert]).to eq(cert_path)
      end

      context 'with a mocked server' do
        let(:mock_server) { instance_double(mock_server_class, shutdown: nil) }

        before do
          allow(mock_server_class).to receive(:new).and_return(mock_server)
          allow(mock_server).to receive(:class).and_return(mock_server_class)
          allow(threads_manager).to receive(:spawn) do |_name, _critical, &block|
            block.call
            mock_thread
          end
        end

        it 'passes a valid cert/key pair to Server#start and reports HTTPS' do
          cert_path, key_path = tls_paths
          expect(mock_server).to receive(:start).with(
            hash_including(transport: :http, ssl_cert: cert_path, ssl_key: key_path)
          )
          plugin.start_server('SSL' => 'true', 'SSLCert' => cert_path, 'SSLKey' => key_path)
          expect(@output.join("\n")).to include('Starting MCP server on HTTPS transport')
          expect(@output.join("\n")).to include('MCP server listening on https://')
          expect(@output.join("\n")).to include("TLS: enabled (certificate: #{cert_path})")
        end

        it 'serves plain HTTP with no certificate by default' do
          expect(mock_server).to receive(:start).with(hash_including(ssl_cert: nil, ssl_key: nil))
          plugin.start_server({})
          expect(@output.join("\n")).to include('Starting MCP server on HTTP transport')
          expect(@output.join("\n")).not_to include('TLS: enabled')
        end

        it 'warns and serves plain HTTP when cert paths are set but SSL is not true' do
          cert_path, key_path = tls_paths
          expect(mock_server).to receive(:start).with(hash_including(ssl_cert: nil, ssl_key: nil))
          plugin.start_server('SSLCert' => cert_path, 'SSLKey' => key_path)
          expect(@error.join("\n")).to include('SSLCert/SSLKey are set but SSL is not true')
          expect(@output.join("\n")).to include('Starting MCP server on HTTP transport')
        end
      end
    end

    context 'startup verification' do
      def tls_server_context
        key = OpenSSL::PKey::RSA.new(2048)
        cert = OpenSSL::X509::Certificate.new
        cert.version = 2
        cert.serial = 1
        cert.subject = cert.issuer = OpenSSL::X509::Name.parse('/CN=localhost')
        cert.public_key = key.public_key
        cert.not_before = Time.now - 60
        cert.not_after = Time.now + 3600
        cert.sign(key, OpenSSL::Digest.new('SHA256'))
        ctx = OpenSSL::SSL::SSLContext.new
        ctx.cert = cert
        ctx.key = key
        ctx
      end

      it 'accepts a server that completes a TLS handshake' do
        tcp = TCPServer.new('127.0.0.1', 0)
        ssl_server = OpenSSL::SSL::SSLServer.new(tcp, tls_server_context)
        acceptor = Thread.new do
          loop do
            ssl_server.accept.close
          rescue StandardError
            next
          end
        end
        port = tcp.addr[1]
        expect { plugin.send(:verify_tls_handshake!, '127.0.0.1', port, timeout: 3) }.not_to raise_error
      ensure
        acceptor&.kill
        tcp&.close
      end

      it 'raises when the port accepts connections but does not speak TLS' do
        tcp = TCPServer.new('127.0.0.1', 0)
        acceptor = Thread.new do
          loop do
            tcp.accept.close
          rescue StandardError
            next
          end
        end
        port = tcp.addr[1]
        expect { plugin.send(:verify_tls_handshake!, '127.0.0.1', port, timeout: 1) }
          .to raise_error(Msf::MCP::Error, /TLS handshake failed/)
      ensure
        acceptor&.kill
        tcp&.close
      end

      it 'does not hang when the port accepts connections but never answers' do
        tcp = TCPServer.new('127.0.0.1', 0)
        clients = []
        acceptor = Thread.new do
          loop { clients << tcp.accept }
        rescue StandardError
          nil
        end
        port = tcp.addr[1]
        expect do
          Timeout.timeout(15) { plugin.send(:verify_tls_handshake!, '127.0.0.1', port, timeout: 2) }
        end.to raise_error(Msf::MCP::Error, /TLS handshake failed/)
      ensure
        acceptor&.kill
        clients&.each(&:close)
        tcp&.close
      end

      it 'raises when the server thread exited during startup' do
        allow_any_instance_of(Msf::Plugin::MCP).to receive(:verify_mcp_server_started!).and_call_original
        allow(plugin).to receive(:wait_for_port!)
        plugin.instance_variable_set(:@server_thread, Thread.new {}.tap(&:join))
        expect { plugin.send(:verify_mcp_server_started!, 'localhost', 3000) }
          .to raise_error(Msf::MCP::Error, /thread exited during startup/)
      end
    end

    context 'SSL default behavior' do
      it 'defaults ssl to false for localhost ServerHost' do
        plugin.start_server('ServerHost' => 'localhost')
        expect(plugin.server_config[:mcp][:ssl]).to eq(false)
      end

      it 'defaults ssl to false for a non-localhost ServerHost' do
        plugin.start_server('ServerHost' => '0.0.0.0')
        expect(plugin.server_config[:mcp][:ssl]).to eq(false)
      end
    end

    context 'with stdio transport' do
      it 'rejects stdio as an unknown option since Transport is no longer accepted' do
        dispatcher = Msf::Plugin::MCP::McpCommandDispatcher.new(driver)
        dispatcher.plugin = plugin
        capture_logging(dispatcher)
        dispatcher.cmd_mcp('start', 'Transport=stdio')
        expect(@error.join("\n")).to include('Unknown option: Transport')
      end
    end

    context 'when server is already running' do
      before do
        plugin.start_server({})
        reset_logging!
      end

      it 'prints an error and does not restart' do
        plugin.start_server({})
        expect(@error.join("\n")).to include('MCP server is already running')
      end
    end

    context 'when port is already in use' do
      let(:failing_server_class) do
        Class.new do
          def self.generate_auth_token
            'a' * 64
          end

          def initialize(**_args); end

          def start(**_args)
            raise Errno::EADDRINUSE
          end

          def shutdown; end
        end
      end

      before do
        stub_const('Msf::MCP::Server', failing_server_class)
        allow(threads_manager).to receive(:spawn) do |_name, _critical, &block|
          block.call
        end
      end

      it 'prints an error with address-in-use message' do
        plugin.start_server({})
        expect(@error.join("\n")).to include('Address already in use')
      end
    end

    context 'when RPC authentication fails' do
      let(:failing_client_class) do
        error_class = Msf::MCP::Metasploit::AuthenticationError
        Class.new do
          define_method(:initialize) { |**_args| }
          define_method(:authenticate) { |*_args| raise error_class, 'bad credentials' }
        end
      end

      before do
        stub_const('Msf::MCP::Metasploit::Client', failing_client_class)
      end

      it 'prints an error with authentication failure message' do
        plugin.start_server({})
        expect(@error.join("\n")).to include('RPC authentication failed')
      end
    end

    context 'when RPC connection fails' do
      let(:failing_client_class) do
        error_class = Msf::MCP::Metasploit::ConnectionError
        Class.new do
          define_method(:initialize) { |**_args| }
          define_method(:authenticate) { |*_args| raise error_class, 'connection refused' }
        end
      end

      before do
        stub_const('Msf::MCP::Metasploit::Client', failing_client_class)
      end

      it 'prints an error with connection failure message' do
        plugin.start_server({})
        expect(@error.join("\n")).to include('RPC connection failed')
      end

      it 'unloads the auto-started msgrpc plugin on failure' do
        msgrpc_plugin = instance_double('Msf::Plugin::MSGRPC', name: 'msgrpc')
        call_count = 0
        allow(plugins_collection).to receive(:find) do
          call_count += 1
          call_count > 1 ? msgrpc_plugin : nil
        end
        expect(plugins_collection).to receive(:unload).with(msgrpc_plugin)
        plugin.start_server({})
      end
    end
  end

  describe '#stop_server' do
    subject(:plugin) { described_class.new(framework, base_opts) }

    context 'when server is running' do
      before do
        plugin.start_server({})
        reset_logging!
      end

      it 'stops the server and prints a message' do
        plugin.stop_server
        expect(@output.join("\n")).to include('MCP server stopped')
      end

      it 'nils out the server reference' do
        plugin.stop_server
        expect(plugin.mcp_server).to be_nil
      end

      it 'nils out the client reference' do
        plugin.stop_server
        expect(plugin.msf_client).to be_nil
      end
    end

    context 'when server is not running' do
      it 'prints an error' do
        plugin.stop_server
        expect(@error.join("\n")).to include('MCP server is already stopped')
      end
    end
  end

  describe '#restart_server' do
    subject(:plugin) { described_class.new(framework, base_opts) }

    context 'when server is running' do
      before do
        plugin.start_server({})
        reset_logging!
      end

      it 'restarts with new options' do
        plugin.restart_server('ServerPort' => '9090')
        expect(plugin.server_config[:mcp][:port]).to eq(9090)
      end
    end

    context 'when server is not running' do
      it 'starts the server fresh' do
        plugin.restart_server('ServerPort' => '8080')
        expect(plugin.server_config[:mcp][:port]).to eq(8080)
        expect(plugin.mcp_server).not_to be_nil
      end
    end
  end

  describe '#print_mcp_status' do
    subject(:plugin) { described_class.new(framework, base_opts) }

    context 'when server has never been configured' do
      it 'prints not configured status' do
        plugin.print_mcp_status
        expect(@output.join("\n")).to include('stopped (not configured)')
      end
    end

    context 'when server is running' do
      before do
        plugin.start_server({})
        reset_logging!
      end

      it 'prints running status with details' do
        plugin.print_mcp_status
        combined = @output.join("\n")
        expect(combined).to include('MCP server status: running')
        expect(combined).to include('http://localhost:3000')
      end
    end

    context 'when server was started then stopped' do
      before do
        plugin.start_server({})
        plugin.stop_server
        reset_logging!
      end

      it 'prints stopped status with last known config' do
        plugin.print_mcp_status
        combined = @output.join("\n")
        expect(combined).to include('MCP server status: stopped')
      end
    end
  end

  describe '#cleanup' do
    subject(:plugin) { described_class.new(framework, base_opts) }

    before do
      allow(plugin).to receive(:remove_console_dispatcher)
    end

    context 'when server is running' do
      before do
        plugin.start_server({})
        reset_logging!
      end

      it 'shuts down the MCP server' do
        server = plugin.mcp_server
        expect(server).to receive(:shutdown)
        plugin.cleanup
      end

      it 'prints a stop message' do
        plugin.cleanup
        expect(@output.join("\n")).to include('MCP server stopped')
      end

      it 'nils out all references' do
        plugin.cleanup
        expect(plugin.mcp_server).to be_nil
        expect(plugin.server_thread).to be_nil
        expect(plugin.msf_client).to be_nil
        expect(plugin.rate_limiter).to be_nil
        expect(plugin.started_at).to be_nil
      end
    end

    context 'when server was never started' do
      it 'deregisters the console dispatcher without error' do
        expect(plugin).to receive(:remove_console_dispatcher).with('MCP')
        expect { plugin.cleanup }.not_to raise_error
      end
    end

    context 'when msgrpc was auto-started' do
      before { plugin.start_server({}) }

      it 'unloads the auto-started msgrpc plugin' do
        plugin.auto_started_rpc = true
        msgrpc_plugin = instance_double('Msf::Plugin::MSGRPC', name: 'msgrpc')
        allow(plugins_collection).to receive(:find).and_return(msgrpc_plugin)
        expect(plugins_collection).to receive(:unload).with(msgrpc_plugin)
        plugin.cleanup
      end
    end

    context 'when msgrpc was pre-existing' do
      before { plugin.start_server({}) }

      it 'does not unload the msgrpc plugin' do
        plugin.auto_started_rpc = false
        expect(plugins_collection).not_to receive(:unload)
        plugin.cleanup
      end
    end

    context 'when msgrpc unload fails' do
      before { plugin.start_server({}) }

      it 'prints a warning and continues cleanup' do
        plugin.auto_started_rpc = true
        msgrpc_plugin = instance_double('Msf::Plugin::MSGRPC', name: 'msgrpc')
        allow(plugins_collection).to receive(:find).and_return(msgrpc_plugin)
        allow(plugins_collection).to receive(:unload).and_raise(StandardError, 'unload failed')

        plugin.cleanup

        expect(@error.join("\n")).to include('Failed to unload auto-started msgrpc')
        expect(plugin.mcp_server).to be_nil
      end
    end
  end

  describe '#terminate_server_thread' do
    subject(:plugin) { described_class.new(framework, base_opts) }

    context 'when thread terminates within 5 seconds' do
      it 'does not force kill the thread' do
        alive_thread = instance_double(Thread, alive?: true, join: true)
        plugin.server_thread = alive_thread
        expect(alive_thread).not_to receive(:kill)
        plugin.send(:terminate_server_thread)
      end
    end

    context 'when thread does not terminate within 5 seconds' do
      it 'force kills the thread' do
        stuck_thread = instance_double(Thread, alive?: true, join: nil, kill: nil)
        plugin.server_thread = stuck_thread
        expect(stuck_thread).to receive(:kill)
        plugin.send(:terminate_server_thread)
      end

      it 'prints a warning message' do
        stuck_thread = instance_double(Thread, alive?: true, join: nil, kill: nil)
        plugin.server_thread = stuck_thread
        plugin.send(:terminate_server_thread)
        expect(@error.join("\n")).to include('did not terminate gracefully')
      end
    end

    context 'when thread is already dead' do
      it 'does nothing' do
        dead_thread = instance_double(Thread, alive?: false)
        plugin.server_thread = dead_thread
        expect(dead_thread).not_to receive(:join)
        expect(dead_thread).not_to receive(:kill)
        plugin.send(:terminate_server_thread)
      end
    end

    context 'when server_thread is nil' do
      it 'does nothing' do
        plugin.server_thread = nil
        expect { plugin.send(:terminate_server_thread) }.not_to raise_error
      end
    end
  end

  describe 'bind failure handling' do
    subject(:plugin) { described_class.new(framework, base_opts) }

    context 'when find_loaded_msgrpc finds a zombie plugin (server == nil)' do
      let(:zombie_msgrpc_plugin) do
        double('ZombieMsgrpc', name: 'msgrpc', server: nil, respond_to?: true)
      end

      before do
        @error ||= []
        @output ||= []

        allow(plugins_collection).to receive(:find) do |&block|
          [zombie_msgrpc_plugin].find(&block)
        end
      end

      it 'skips the zombie and does not surface a NoMethodError to the user' do
        plugin.start_server({})
        # On unfixed code: introspect_msgrpc calls .users on nil server,
        # causing NoMethodError that leaks into the error output.
        # Expected: zombie should be skipped, no NoMethodError in output.
        combined = (@error || []).join("\n")
        expect(combined).not_to include('NoMethodError')
        expect(combined).not_to include("undefined method")
      end
    end

    context 'when unload_auto_started_rpc is called with nil server msgrpc' do
      let(:zombie_msgrpc_plugin) do
        double('ZombieMsgrpc', name: 'msgrpc', server: nil, respond_to?: true)
      end

      before do
        allow(plugins_collection).to receive(:find) do |&block|
          [zombie_msgrpc_plugin].find(&block)
        end
        allow(plugins_collection).to receive(:unload).with(zombie_msgrpc_plugin).and_return(true)
      end

      it 'does not raise during cleanup' do
        plugin.auto_started_rpc = true
        expect { plugin.cleanup }.not_to raise_error
      end
    end

    context 'after a start failure' do
      let(:failing_client_class) do
        error_class = Msf::MCP::Metasploit::ConnectionError
        Class.new do
          define_method(:initialize) { |**_args| }
          define_method(:authenticate) { |*_args| raise error_class, 'connection refused' }
        end
      end

      before do
        stub_const('Msf::MCP::Metasploit::Client', failing_client_class)
      end

      it 'resets @server_config to nil' do
        plugin.start_server({})
        expect(plugin.server_config).to be_nil
      end
    end

    context 'when auto-started msgrpc has nil server (bind failed)' do
      let(:zombie_msgrpc_plugin) do
        double('ZombieMsgrpc', name: 'msgrpc', server: nil, respond_to?: true)
      end

      before do
        @error ||= []
        @output ||= []

        # Let verify_msgrpc_started! run for real in this context
        allow_any_instance_of(Msf::Plugin::MCP).to receive(:verify_msgrpc_started!).and_call_original

        call_count = 0
        allow(plugins_collection).to receive(:find) do |&block|
          call_count += 1
          # First call in resolve_rpc_config (find_loaded_msgrpc): no healthy msgrpc
          # After load, verify calls find again and gets the zombie
          if call_count <= 1
            nil
          else
            [zombie_msgrpc_plugin].find(&block)
          end
        end

        # Simulate successful plugin load that produces a zombie
        allow(plugins_collection).to receive(:load).with('msgrpc', anything).and_return(true)
      end

      it 'does not print misleading Auto-started success when server is nil' do
        plugin.start_server({})
        # verify_msgrpc_started! sees nil server and raises before print_status
        combined_output = (@output || []).join("\n")
        expect(combined_output).not_to include('Auto-started msgrpc')
      end
    end

    context 'when MCP port is already in use (pre-flight check)' do
      before do
        allow_any_instance_of(described_class).to receive(:verify_port_available!)
          .and_raise(Msf::MCP::Error, 'Address already in use: 0.0.0.0:3000')
      end

      it 'raises before spawning the server thread and reports the address' do
        plugin.start_server('ServerHost' => '0.0.0.0', 'ServerPort' => '3000')
        expect(@error.join("\n")).to include('Address already in use')
        expect(plugin.mcp_server).to be_nil
        expect(plugin.server_thread).to be_nil
      end
    end
  end

  describe 'preservation - existing behavior' do
    subject(:plugin) { described_class.new(framework, base_opts) }

    context 'normal auto-start with no port conflict' do
      it 'auto-starts msgrpc, authenticates, starts MCP server, and prints success messages' do
        plugin.start_server({})

        combined = @output.join("\n")
        expect(combined).to include('Auto-started msgrpc')
        expect(combined).to include('abcdefghijkl')
        expect(combined).to include('MCP server listening on http://localhost:3000/')
        expect(plugin.mcp_server).not_to be_nil
        expect(plugin.msf_client).not_to be_nil
        expect(plugin.server_config).to be_a(Hash)
        expect(plugin.auto_started_rpc).to be true
      end
    end

    context 'pre-existing msgrpc with healthy server' do
      let(:mock_msgrpc_server) do
        instance_double('Msf::RPC::Service').tap do |s|
          allow(s).to receive(:users).and_return({ 'rpcuser' => 'rpcpass' })
          allow(s).to receive(:srvhost).and_return('127.0.0.1')
          allow(s).to receive(:srvport).and_return(55_552)
          allow(s).to receive(:options).and_return({ ssl: false })
        end
      end

      let(:mock_msgrpc_plugin) do
        instance_double('Msf::Plugin::MSGRPC', name: 'msgrpc', server: mock_msgrpc_server)
      end

      before do
        allow(plugins_collection).to receive(:find) do |&block|
          [mock_msgrpc_plugin].find(&block)
        end
      end

      it 'introspects without auto-starting a new instance' do
        expect(plugins_collection).not_to receive(:load)
        plugin.start_server({})

        expect(plugin.server_config[:rpc][:user]).to eq('rpcuser')
        expect(plugin.server_config[:rpc][:pass]).to eq('rpcpass')
        expect(plugin.server_config[:rpc][:host]).to eq('127.0.0.1')
        expect(plugin.server_config[:rpc][:port]).to eq(55_552)
        expect(plugin.auto_started_rpc).to be false
      end
    end

    context 'explicit RPC credentials bypass introspection and auto-start' do
      let(:mock_msgrpc_server) do
        instance_double('Msf::RPC::Service').tap do |s|
          allow(s).to receive(:users).and_return({ 'other' => 'creds' })
          allow(s).to receive(:srvhost).and_return('10.0.0.1')
          allow(s).to receive(:srvport).and_return(55_553)
          allow(s).to receive(:options).and_return({ ssl: false })
        end
      end

      let(:mock_msgrpc_plugin) do
        instance_double('Msf::Plugin::MSGRPC', name: 'msgrpc', server: mock_msgrpc_server)
      end

      before do
        allow(plugins_collection).to receive(:find) do |&block|
          [mock_msgrpc_plugin].find(&block)
        end
      end

      it 'uses explicit creds even when msgrpc is loaded' do
        expect(plugins_collection).not_to receive(:load)
        plugin.start_server('RpcUser' => 'myuser', 'RpcPass' => 'mypass', 'RpcHost' => '192.0.2.1')

        expect(plugin.server_config[:rpc][:user]).to eq('myuser')
        expect(plugin.server_config[:rpc][:pass]).to eq('mypass')
        expect(plugin.server_config[:rpc][:host]).to eq('192.0.2.1')
        expect(plugin.auto_started_rpc).to be false
      end
    end

    context 'mcp stop cleanly stops server and cleanup unloads auto-started msgrpc' do
      before { plugin.start_server({}) }

      it 'stop_server leaves MCP in clean stopped state' do
        plugin.stop_server

        expect(plugin.mcp_server).to be_nil
        expect(plugin.msf_client).to be_nil
        expect(plugin.server_thread).to be_nil
        expect(@output.join("\n")).to include('MCP server stopped')
      end

      it 'cleanup unloads msgrpc that was auto-started' do
        allow(plugin).to receive(:remove_console_dispatcher)
        msgrpc_plugin = instance_double('Msf::Plugin::MSGRPC', name: 'msgrpc')
        allow(plugins_collection).to receive(:find).and_return(msgrpc_plugin)

        expect(plugins_collection).to receive(:unload).with(msgrpc_plugin)
        plugin.cleanup

        expect(plugin.mcp_server).to be_nil
        expect(plugin.auto_started_rpc).to be false
      end
    end

    context 'MCP port EADDRINUSE reports correct address and leaves clean state' do
      let(:failing_server_class) do
        Class.new do
          def self.generate_auth_token
            'a' * 64
          end

          def initialize(**_args); end

          def start(**_args)
            raise Errno::EADDRINUSE
          end

          def shutdown; end
        end
      end

      before do
        stub_const('Msf::MCP::Server', failing_server_class)
        allow(threads_manager).to receive(:spawn) do |_name, _critical, &block|
          block.call
        end
      end

      it 'prints address-in-use error with host:port and resets plugin state' do
        plugin.start_server('ServerHost' => '0.0.0.0', 'ServerPort' => '4444')

        expect(@error.join("\n")).to include('Address already in use')
        expect(@error.join("\n")).to include('0.0.0.0:4444')
        expect(plugin.mcp_server).to be_nil
        expect(plugin.msf_client).to be_nil
        expect(plugin.server_thread).to be_nil
      end
    end
  end

  describe 'RPC resolution' do
    subject(:plugin) { described_class.new(framework, base_opts) }

    context 'with explicit RPC credentials' do
      it 'uses the provided credentials' do
        plugin.start_server('RpcUser' => 'admin', 'RpcPass' => 'secret123')
        expect(plugin.server_config[:rpc][:user]).to eq('admin')
        expect(plugin.server_config[:rpc][:pass]).to eq('secret123')
      end
    end

    context 'when msgrpc is already loaded (introspection path)' do
      let(:mock_msgrpc_server) do
        instance_double('Msf::RPC::Service').tap do |s|
          allow(s).to receive(:users).and_return({ 'admin' => 'secretpass' })
          allow(s).to receive(:srvhost).and_return('127.0.0.1')
          allow(s).to receive(:srvport).and_return(55_553)
          allow(s).to receive(:options).and_return({ ssl: true })
        end
      end

      let(:mock_msgrpc_plugin) do
        instance_double('Msf::Plugin::MSGRPC', name: 'msgrpc', server: mock_msgrpc_server)
      end

      before do
        allow(plugins_collection).to receive(:find) do |&block|
          [mock_msgrpc_plugin].find(&block)
        end
      end

      it 'uses credentials from the loaded msgrpc plugin' do
        plugin.start_server({})
        expect(plugin.server_config[:rpc][:user]).to eq('admin')
        expect(plugin.server_config[:rpc][:pass]).to eq('secretpass')
      end

      it 'uses host and port from the loaded msgrpc plugin' do
        plugin.start_server({})
        expect(plugin.server_config[:rpc][:host]).to eq('127.0.0.1')
        expect(plugin.server_config[:rpc][:port]).to eq(55_553)
      end

      it 'does not auto-start msgrpc' do
        expect(plugins_collection).not_to receive(:load)
        plugin.start_server({})
      end

      it 'does not set auto_started_rpc flag' do
        plugin.start_server({})
        expect(plugin.auto_started_rpc).to be false
      end
    end

    context 'when no msgrpc is loaded and no creds provided (auto-start path)' do
      it 'auto-starts msgrpc and prints credentials' do
        expect(plugins_collection).to receive(:load).with('msgrpc', hash_including('Pass' => 'abcdefghijkl', 'User' => 'msf'))
        plugin.start_server({})
        expect(@output.join("\n")).to include('Auto-started msgrpc')
        expect(@output.join("\n")).to include('abcdefghijkl')
      end

      it 'sets auto_started_rpc flag' do
        plugin.start_server({})
        expect(plugin.auto_started_rpc).to be true
      end
    end
  end

  describe 'option validation' do
    subject(:plugin) { described_class.new(framework, base_opts) }

    context 'with invalid ServerPort' do
      it 'prints an error' do
        plugin.start_server('ServerPort' => '99999')
        expect(@error.join("\n")).to include('Invalid value for ServerPort')
      end
    end

    context 'with invalid Transport' do
      it 'rejects Transport as an unknown option' do
        dispatcher = Msf::Plugin::MCP::McpCommandDispatcher.new(driver)
        dispatcher.plugin = plugin
        capture_logging(dispatcher)
        dispatcher.cmd_mcp('start', 'Transport=websocket')
        expect(@error.join("\n")).to include('Unknown option: Transport')
      end
    end

    context 'with invalid RpcSSL' do
      it 'prints an error' do
        plugin.start_server('RpcSSL' => 'maybe')
        expect(@error.join("\n")).to include('Invalid value for RpcSSL')
      end
    end

    context 'with invalid SSL' do
      it 'prints an error' do
        plugin.start_server('SSL' => 'maybe')
        expect(@error.join("\n")).to include('Invalid value for SSL')
      end
    end

    context 'with SSLCert/SSLKey pairing when SSL is true' do
      it 'prints an error when SSLCert is given without SSLKey' do
        cert_file = Tempfile.new(['server', '.crt'])
        plugin.start_server('SSL' => 'true', 'SSLCert' => cert_file.path)
        expect(@error.join("\n")).to include('SSLKey')
        cert_file.close!
      end

      it 'prints an error when SSLKey is given without SSLCert' do
        key_file = Tempfile.new(['server', '.key'])
        plugin.start_server('SSL' => 'true', 'SSLKey' => key_file.path)
        expect(@error.join("\n")).to include('SSLCert')
        key_file.close!
      end

      it 'prints an error when SSLCert points to a non-existent file' do
        plugin.start_server('SSL' => 'true', 'SSLCert' => '/nonexistent/server.crt', 'SSLKey' => '/nonexistent/server.key')
        expect(@error.join("\n")).to include('SSLCert')
      end
    end

    context 'with invalid RateLimit' do
      it 'prints an error' do
        plugin.start_server('RateLimit' => '0')
        expect(@error.join("\n")).to include('Invalid value for RateLimit')
      end
    end

    context 'with RpcUser but no RpcPass' do
      it 'prints an error' do
        plugin.start_server('RpcUser' => 'admin')
        expect(@error.join("\n")).to include('Invalid value for RpcPass')
      end
    end

    context 'with RpcPass but no RpcUser' do
      it 'prints an error' do
        plugin.start_server('RpcPass' => 'secret')
        expect(@error.join("\n")).to include('Invalid value for RpcUser')
      end
    end
  end

  describe Msf::Plugin::MCP::McpCommandDispatcher do
    let(:plugin_instance) { Msf::Plugin::MCP.new(framework, base_opts) }
    let(:dispatcher) do
      d = Msf::Plugin::MCP::McpCommandDispatcher.new(driver)
      d.plugin = plugin_instance
      d
    end

    before do
      capture_logging(dispatcher)
    end

    describe '#cmd_mcp with start subcommand' do
      it 'parses Key=Value options and passes them to start_server' do
        expect(plugin_instance).to receive(:start_server) do |opts|
          expect(opts).to eq('RateLimit' => '120')
        end
        dispatcher.cmd_mcp('start', 'RateLimit=120')
      end

      it 'parses AuthToken values including blank and case-insensitive keys' do
        parsed_options = []
        allow(plugin_instance).to receive(:start_server) { |opts| parsed_options << opts }

        dispatcher.cmd_mcp('start', 'AuthToken=')
        dispatcher.cmd_mcp('start', 'AuthToken=custom-token')
        dispatcher.cmd_mcp('start', 'authtoken=')

        expect(parsed_options).to eq([
          { 'AuthToken' => '' },
          { 'AuthToken' => 'custom-token' },
          { 'AuthToken' => '' }
        ])
      end

      it 'starts with empty opts when no options given' do
        expect(plugin_instance).to receive(:start_server) do |opts|
          expect(opts).to eq({})
        end
        dispatcher.cmd_mcp('start')
      end

      it 'rejects malformed options' do
        expect(plugin_instance).not_to receive(:start_server)
        dispatcher.cmd_mcp('start', 'badoption')
        expect(@error.join("\n")).to include('Invalid option format')
      end

      it 'rejects unknown option keys' do
        expect(plugin_instance).not_to receive(:start_server)
        dispatcher.cmd_mcp('start', 'FakeOption=value')
        expect(@error.join("\n")).to include('Unknown option: FakeOption')
      end
    end

    describe '#cmd_mcp with restart subcommand' do
      it 'parses options and passes them to restart_server' do
        expect(plugin_instance).to receive(:restart_server) do |opts|
          expect(opts).to eq('ServerPort' => '9090')
        end
        dispatcher.cmd_mcp('restart', 'ServerPort=9090')
      end
    end

    describe '#cmd_mcp with help subcommand' do
      it 'prints usage information including option examples' do
        dispatcher.cmd_mcp('help')
        combined = @output.join("\n")
        expect(combined).to include('Usage: mcp <subcommand> [options]')
        expect(combined).to include('ServerHost=<host>')
        expect(combined).to include('mcp start RpcUser=msf RpcPass=secret')
      end
    end

    describe '#cmd_mcp_tabs' do
      it 'returns subcommands when typing subcommand' do
        # User typed: "mcp <tab>" → words = ['mcp'], str = ''
        result = dispatcher.cmd_mcp_tabs('', ['mcp'])
        expect(result).to contain_exactly('status', 'start', 'stop', 'restart', 'help')
      end

      it 'returns option completions for start subcommand' do
        # User typed: "mcp start <tab>" → words = ['mcp', 'start'], str = ''
        result = dispatcher.cmd_mcp_tabs('', ['mcp', 'start'])
        expect(result).to include('ServerHost=', 'ServerPort=', 'RpcHost=', 'RpcPass=')
      end

      it 'filters options by partial input' do
        # User typed: "mcp start Rpc<tab>" → words = ['mcp', 'start'], str = 'Rpc'
        result = dispatcher.cmd_mcp_tabs('Rpc', ['mcp', 'start'])
        expect(result).to contain_exactly('RpcHost=', 'RpcPort=', 'RpcUser=', 'RpcPass=', 'RpcSSL=')
      end

      it 'filters options by partial input for SSL options' do
        # User typed: "mcp start SSL<tab>" → words = ['mcp', 'start'], str = 'SSL'
        result = dispatcher.cmd_mcp_tabs('SSL', ['mcp', 'start'])
        expect(result).to contain_exactly('SSL=', 'SSLCert=', 'SSLKey=')
      end

      it 'filters options case-insensitively' do
        # User typed: "mcp start rpc<tab>" → words = ['mcp', 'start'], str = 'rpc'
        result = dispatcher.cmd_mcp_tabs('rpc', ['mcp', 'start'])
        expect(result).to contain_exactly('RpcHost=', 'RpcPort=', 'RpcUser=', 'RpcPass=', 'RpcSSL=')
      end

      it 'returns empty for non-start/restart subcommands' do
        # User typed: "mcp status <tab>" → words = ['mcp', 'status'], str = ''
        result = dispatcher.cmd_mcp_tabs('', ['mcp', 'status'])
        expect(result).to eq([])
      end
    end
  end
end
