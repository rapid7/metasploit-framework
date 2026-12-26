# frozen_string_literal: true

module Msf::MCP
  ##
  # MCP Server Wrapper for Metasploit Framework
  #
  # This class initializes and manages the MCP server with all registered tools.
  # It provides a clean interface for starting/stopping the server and integrates
  # with the Metasploit client and security layers.
  #
  # The Server expects fully configured and authenticated dependencies to be
  # provided during initialization. It does not handle configuration loading
  # or client authentication - those are responsibilities of the calling code.
  #
  class Server

    # Puma thread pool configuration defaults
    PUMA_MIN_THREADS = 0
    PUMA_MAX_THREADS = 5
    PUMA_WORKERS = 0

    ##
    # Initialize the MCP server with required dependencies
    #
    # @param msf_client [Metasploit::Client] Configured and authenticated Metasploit client
    # @param rate_limiter [Security::RateLimiter] Configured rate limiter
    # @param dangerous_actions [Boolean] Whether dangerous (destructive) tools are permitted
    #
    def initialize(msf_client:, rate_limiter:, dangerous_actions: false)
      @msf_client = msf_client

      # Create server context (passed to all tool calls)
      # Tools only need msf_client, rate_limiter, and the dangerous_actions gate.
      @server_context = {
        msf_client: @msf_client,
        rate_limiter: rate_limiter,
        dangerous_actions: dangerous_actions == true
      }

      # Create MCP configuration with request lifecycle callbacks
      mcp_config = ::MCP::Configuration.new
      mcp_config.around_request = create_around_request
      mcp_config.exception_reporter = create_exception_reporter

      # Initialize MCP server with all tools
      @mcp_server = ::MCP::Server.new(
        name: 'msfmcp',
        version: Msf::MCP::Application::VERSION,
        tools: [
          Tools::SearchModules,
          Tools::ModuleInfo,
          Tools::ModuleExecute,
          Tools::ModuleCheck,
          Tools::ModuleResults,
          Tools::RunningStats,
          Tools::HostInfo,
          Tools::ServiceInfo,
          Tools::VulnerabilityInfo,
          Tools::NoteInfo,
          Tools::CredentialInfo,
          Tools::LootInfo,
          Tools::SessionList,
          Tools::SessionStop,
          Tools::SessionRead,
          Tools::SessionWrite
        ],
        server_context: @server_context,
        configuration: mcp_config
      )
    end

    ##
    # Start the MCP server with specified transport
    #
    # @param transport [Symbol] Transport type (:stdio or :http)
    # @param host [String] Host address for HTTP transport (default: 'localhost')
    # @param port [Integer] Port number for HTTP transport (default: 3000)
    # @param min_threads [Integer] Minimum number of Puma threads (default: PUMA_MIN_THREADS)
    # @param max_threads [Integer] Maximum number of Puma threads (default: PUMA_MAX_THREADS)
    # @param workers [Integer] Number of Puma worker processes (default: PUMA_WORKERS)
    # @param ssl_cert [String, nil] Path to the TLS certificate (PEM). HTTPS is enabled when both ssl_cert and ssl_key are set
    # @param ssl_key [String, nil] Path to the TLS private key (PEM)
    #
    # @return [MCP::Server] The MCP server instance (for testing purposes)
    # @raise [ArgumentError] If an unknown transport is specified, or only one of ssl_cert/ssl_key is given
    #
    # rubocop:disable Metrics/ParameterLists -- keyword args mirror the existing start_http signature below
    def start(transport: :stdio, host: 'localhost', port: 3000, auth_token: nil, min_threads: PUMA_MIN_THREADS, max_threads: PUMA_MAX_THREADS, workers: PUMA_WORKERS, ssl_cert: nil, ssl_key: nil)
      case transport
      when :stdio
        start_stdio
      when :http
        if ssl_cert.to_s.empty? != ssl_key.to_s.empty?
          raise ArgumentError, 'Both ssl_cert and ssl_key are required to enable HTTPS'
        end

        start_http(host, port, auth_token, min_threads: min_threads, max_threads: max_threads, workers: workers, ssl_cert: ssl_cert, ssl_key: ssl_key)
      else
        raise ArgumentError, "Unknown transport: #{transport}. Use :stdio or :http"
      end
    end
    # rubocop:enable Metrics/ParameterLists

    ##
    # Shutdown the MCP server and cleanup resources
    #
    def shutdown
      @puma_server&.stop(true)
      @puma_launcher&.stop
    rescue StandardError => e
      elog({ message: 'Error stopping Puma', exception: e }, LOG_SOURCE, LOG_ERROR)
    ensure
      @puma_log_io&.close
      @puma_server = nil
      @puma_launcher = nil
      @puma_log_io = nil
      @msf_client&.shutdown
      @mcp_server = nil
    end

    # Generate a random authentication token
    # @return [String]
    def self.generate_auth_token
      SecureRandom.hex(32)
    end

    private

    ##
    # Start stdio transport (for CLI usage)
    #
    # @return [MCP::Server] The MCP server instance (for testing purposes)
    #
    def start_stdio
      transport = ::MCP::Server::Transports::StdioTransport.new(@mcp_server)
      transport.open
      @mcp_server
    end

    ##
    # Start HTTP transport (for web/network usage)
    #
    # The transport implements the Rack app interface (#call), so it is mounted
    # directly. MCP-aware request/response logging is handled by the
    # Middleware::RequestLogger middleware.
    #
    # @param host [String] Host address to bind to
    # @param port [Integer] Port to listen on
    # @param auth_token [String] An authentication token to require
    # @param min_threads [Integer] Minimum number of Puma threads
    # @param max_threads [Integer] Maximum number of Puma threads
    # @param workers [Integer] Number of Puma worker processes
    # @param ssl_cert [String, nil] Path to the TLS certificate; enables HTTPS when set together with ssl_key
    # @param ssl_key [String, nil] Path to the TLS private key
    #
    # @return [MCP::Server] The MCP server instance (for testing purposes)
    #
    def start_http(host, port, auth_token, min_threads: PUMA_MIN_THREADS, max_threads: PUMA_MAX_THREADS, workers: PUMA_WORKERS, ssl_cert: nil, ssl_key: nil)
      require 'rack'
      require 'puma'
      require 'puma/configuration'
      require 'puma/server'
      require 'puma/log_writer'

      # Guard against shutdown racing with startup
      raise Msf::MCP::Error, 'MCP server was shut down before HTTP transport could start' unless @mcp_server

      transport = ::MCP::Server::Transports::StreamableHTTPTransport.new(@mcp_server)

      # Build the Rack application with logging middleware.
      # The transport itself is a Rack app (implements #call).
      rack_app = Rack::Builder.new do
        use Msf::MCP::Middleware::RequestLogger
        use Msf::MCP::Middleware::BearerAuth, auth_token: auth_token.to_s if auth_token && !auth_token.to_s.empty?
        run transport
      end

      # Use Puma's server API directly so we can stop it gracefully on shutdown.
      bind_host = host.include?(':') ? "[#{host}]" : host
      use_ssl = !ssl_cert.to_s.empty? && !ssl_key.to_s.empty?
      if use_ssl
        ssl_cert = File.expand_path(ssl_cert.to_s)
        ssl_key = File.expand_path(ssl_key.to_s)
      end
      @puma_log_io = File.open(File::NULL, 'w')
      begin
        log_writer = Puma::LogWriter.new(@puma_log_io, @puma_log_io)

        if workers.to_i > 0
          require 'puma/configuration'
          require 'puma/launcher'

          puma_config = Puma::Configuration.new do |config|
            if use_ssl
              config.ssl_bind bind_host, port, { cert: ssl_cert, key: ssl_key, no_tlsv1_1: true }
            else
              config.bind "tcp://#{bind_host}:#{port}"
            end
            config.threads min_threads, max_threads
            config.workers workers
            config.log_requests false
            config.app rack_app
          end

          @puma_launcher = Puma::Launcher.new(puma_config, log_writer: log_writer)
          @puma_launcher.run
        else
          @puma_server = Puma::Server.new(rack_app, nil, {
            log_writer: log_writer,
            min_threads: min_threads,
            max_threads: max_threads
          })
          if use_ssl
            require 'puma/minissl'
            ssl_context = Puma::MiniSSL::Context.new
            ssl_context.cert = ssl_cert
            ssl_context.key = ssl_key
            # msfconsole loads a process-wide OpenSSL compatibility config that can allow TLS 1.0/1.1
            ssl_context.no_tlsv1_1 = true
            ssl_context.verify_mode = Puma::MiniSSL::VERIFY_NONE
            @puma_server.add_ssl_listener(bind_host, port, ssl_context)
          else
            @puma_server.add_tcp_listener(bind_host, port)
          end
          @puma_server.run.join
        end
      rescue StandardError
        begin
          @puma_server&.stop(true)
          @puma_launcher&.stop
        rescue StandardError
          nil
        end
        @puma_server = nil
        @puma_launcher = nil
        @puma_log_io&.close
        @puma_log_io = nil
        raise
      end

      @mcp_server
    end

    ##
    # Create around_request callback for MCP SDK
    #
    # This callback wraps every JSON-RPC request handler, providing access to
    # both the instrumentation data and the response result. It replaces the
    # deprecated +instrumentation_callback+ which only fires after completion
    # and does not expose the result.
    #
    # The +data+ hash is populated by the SDK with:
    # - :method — the JSON-RPC method name (e.g. "tools/call", "tools/list")
    # - :tool_name, :prompt_name, :resource_uri — specific handler identifiers
    # - :tool_arguments — arguments passed to a tool call
    # - :client — client info hash (name, version)
    # - :error — error type symbol (e.g. :tool_not_found, :internal_error)
    # - :duration — added in the ensure block after this callback returns
    #
    # @return [Proc] Callback that wraps request execution and logs via Rex
    #
    def create_around_request
      lambda do |data, &request_handler|
        result = request_handler.call

        # Build message based on the type of request
        message = if data[:error]
                    "MCP Error: #{data[:error]}"
                  elsif data[:tool_name]
                    "Tool call: #{data[:tool_name]}"
                  elsif data[:prompt_name]
                    "Prompt call: #{data[:prompt_name]}"
                  elsif data[:resource_uri]
                    "Resource call: #{data[:resource_uri]}"
                  elsif data[:method]
                    "Method call: #{data[:method]}"
                  else
                    'MCP request'
                  end

        context = data.dup
        if result
          message = "#{message} (ERROR)" if result[:isError]
          context[:result] = result
        end

        if data[:error] || result&.fetch(:isError, nil)
          elog({ message: message, context: context }, LOG_SOURCE, LOG_ERROR)
        else
          ilog({ message: message, context: context }, LOG_SOURCE, LOG_INFO)
        end

        result
      end
    end

    ##
    # Create exception reporter callback for MCP SDK
    #
    # This callback is invoked for any server exception during request processing,
    # which are not tool execution errors.
    # It receives:
    # - exception: The Ruby exception object
    # - context: Hash with :request (JSON string) or :notification (method name string)
    #
    # @return [Proc] Callback that logs exceptions via Rex
    #
    def create_exception_reporter
      lambda do |exception, context|
        return unless exception || context

        # Determine the context type and parse data
        error_context = {}

        if context&.fetch(:request, nil)
          error_context[:type] = 'request'
          request = nil
          begin
            request = JSON.parse(context[:request])
          rescue JSON::ParserError
            # Not valid JSON, log raw data
            error_context[:raw_data] = context[:request].inspect
          else
            error_context[:method] = request['method'] if request['method']
            error_context[:params] = request['params'] if request['params']
          end
        elsif context&.fetch(:notification, nil)
          error_context[:type] = 'notification'
          # context[:notification] is the notification method name (string)
          error_context[:method] = context[:notification]
        else
          error_context[:type] = 'unknown'
          error_context[:raw_data] = context.inspect
        end

        elog({
          message: "Error during #{error_context[:type]} processing#{error_context[:method] ? " (#{error_context[:method]})" : ''}",
          exception: exception,
          context: error_context
        }, LOG_SOURCE, LOG_ERROR)
      end
    end
  end
end
