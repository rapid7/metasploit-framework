# -*- coding: binary -*-
require 'rex/socket'


module Rex
module Proto
module Http

###
#
# Acts as an HTTP server, processing requests and dispatching them to
# registered procs.  Some of this server was modeled after webrick.
#
###
class Server

  include Proto

  #
  # A hash that associated a file extension with a mime type for use as the
  # content type of responses.
  #
  ExtensionMimeTypes =
    {
      "rhtml" => "text/html",
      "html"  => "text/html",
      "htm"   => "text/htm",
      "jpg"   => "image/jpeg",
      "jpeg"  => "image/jpeg",
      "gif"   => "image/gif",
      "png"   => "image/png",
      "bmp"   => "image/bmp",
      "txt"   => "text/plain",
      "css"   => "text/css",
      "ico"   => "image/x-icon",
    }

  #
  # The default server name that will be returned in the Server attribute of
  # a response.
  #
  DefaultServer = "Rex"

  #
  # Initializes an HTTP server as listening on the provided port and
  # hostname.
  #
  def initialize(port = 80, listen_host = '0.0.0.0', ssl = false, context = {},
                 comm = nil, ssl_cert = nil, ssl_compression = false,
                 ssl_cipher = nil, ssl_version = nil, max_request_body_size: nil)
    self.listen_host           = listen_host
    self.listen_port           = port
    self.ssl                   = ssl
    self.context               = context
    self.comm                  = comm
    self.ssl_cert              = ssl_cert
    self.ssl_compression       = ssl_compression
    self.ssl_cipher            = ssl_cipher
    self.ssl_version           = ssl_version
    @request_body_limits_mutex = Mutex.new
    @request_body_limits = {}.compare_by_identity
    @resources_mutex = Mutex.new
    self.max_request_body_size = max_request_body_size
    self.listener        = nil
    self.resources       = {}
    self.server_name     = DefaultServer
  end

  # The configured listener limit, tightened by every current service owner.
  # @return [Integer, nil] effective maximum decoded request-body bytes
  def max_request_body_size
    @request_body_limits_mutex.synchronize do
      [@max_request_body_size, *@request_body_limits.values].compact.min
    end
  end

  # Configure the listener's own limit without replacing an owner's limit.
  # @param limit [Integer, nil] nonnegative byte limit, or nil for unlimited
  # @return [Integer, nil] the configured listener limit
  def max_request_body_size=(limit)
    unless limit.nil? || (limit.is_a?(Integer) && limit >= 0)
      raise ::ArgumentError, 'max_request_body_size must be a nonnegative integer or nil'
    end

    @request_body_limits_mutex.synchronize { @max_request_body_size = limit }
  end

  # Apply a global limit for the lifetime of one consumer of a shared listener.
  # @param owner [Object] identity used to release or replace this contribution
  # @param limit [Integer] nonnegative maximum decoded request-body bytes
  # @return [Integer] the registered limit
  def register_request_body_limit(owner, limit)
    unless limit.is_a?(Integer) && limit >= 0
      raise ::ArgumentError, 'Request body limit must be a nonnegative integer'
    end

    @request_body_limits_mutex.synchronize { @request_body_limits[owner] = limit }
  end

  # Release one consumer's contribution while preserving all remaining limits.
  # @param owner [Object] identity supplied to register_request_body_limit
  # @return [Integer, nil] the removed contribution, if any
  def unregister_request_body_limit(owner)
    @request_body_limits_mutex.synchronize { @request_body_limits.delete(owner) }
  end

  # More readable inspect that only shows the url and resources
  # @return [String]
  def inspect
    resources_str = resources.keys.map{|r| r.inspect }.join ", "

    "#<#{self.class} http#{ssl ? "s" : ""}://#{listen_host}:#{listen_port} [ #{resources_str} ]>"
  end

  #
  # Returns the hardcore alias for the HTTP service
  #
  def self.hardcore_alias(*args, **_kwargs)
    parameters = Rex::Socket::Parameters.new('SSL' => args[2], 'SSLVersion' => args[8])
    # Consumers can share a TCP endpoint only when its transport configuration
    # matches. Normalize version aliases as Rex::Socket does; nil means Auto.
    transport = if parameters.ssl
                  [args[5], args[6] || false, args[7], parameters.ssl_version || :SSLv23]
                end
    "#{(args[0] || '')}-#{(args[1] || '')}-#{args[4] || ''}-#{transport.inspect}"
  end

  #
  # HTTP server.
  #
  def alias
    super || "HTTP Server"
  end

  #
  # Listens on the defined port and host and starts monitoring for clients.
  #
  def start

    self.listener = Rex::Socket::TcpServer.create(
      'LocalHost'      => self.listen_host,
      'LocalPort'      => self.listen_port,
      'Context'        => self.context,
      'SSL'            => self.ssl,
      'SSLCert'        => self.ssl_cert,
      'SSLCompression' => self.ssl_compression,
      'SSLCipher'      => self.ssl_cipher,
      'SSLVersion'     => self.ssl_version,
      'Comm'           => self.comm
    )

    # Register callbacks
    self.listener.on_client_connect_proc = Proc.new { |cli|
      on_client_connect(cli)
    }
    self.listener.on_client_data_proc = Proc.new { |cli|
      on_client_data(cli)
    }

    self.listener.start
  end

  #
  # Terminates the monitor thread and turns off the listener.
  #
  def stop
    self.listener.stop
    self.listener.close
  end


  #
  # Waits for the HTTP service to terminate
  #
  def wait
    self.listener.wait if self.listener
  end

  #
  # Closes the supplied client, if valid.
  #
  def close_client(cli)
    listener.close_client(cli)
  end

  #
  # Mounts a directory or resource as being serviced by the supplied handler.
  #
  def mount(root, handler, long_call = false, *args)
    @resources_mutex.synchronize { resources[root] = [ handler, long_call, args ] }
  end

  #
  # Remove the mount point.
  #
  def unmount(root)
    remove_resource(root)
  end

  #
  # Adds a resource handler, such as one for /, which will be called whenever
  # the resource is requested.  The ``opts'' parameter can have any of the
  # following:
  #
  # Proc      (proc) - The procedure to call when a request comes in for this resource.
  # LongCall  (bool) - Hints to the server that this resource may have long
  #                    request processing times.
  # MaxRequestBodySize (integer, callable) - Optional maximum decoded body bytes.
  #   A callable receives the parsed request and returns a nonnegative integer
  #   or nil. It is evaluated before buffering each body read.
  # @return [Array] registration handle for conditional removal
  #
  def add_resource(name, opts)
    limit = opts['MaxRequestBodySize']
    unless limit.nil? || limit.respond_to?(:call) || (limit.is_a?(Integer) && limit >= 0)
      raise ::ArgumentError, 'MaxRequestBodySize must be a nonnegative integer or callable'
    end

    # If a procedure was passed, mount the resource with it.
    if opts['Proc']
      @resources_mutex.synchronize do
        raise RuntimeError, "The supplied resource '#{name}' is already added.", caller if resources[name]

        # Publish the handler and its policy together. The returned entry also
        # lets an owner avoid removing a subsequent replacement at this path.
        resources[name] = [Handler::Proc, false, [opts['Proc'], opts['VirtualDirectory']], limit]
      end
    else
      raise ::ArgumentError, 'You must specify a procedure.'
    end
  end

  #
  # Removes the supplied resource handler. If expected is given, remove only
  # that exact registration, leaving a later replacement untouched.
  # @param name [String] mounted resource path
  # @param expected [Array, nil] registration returned by add_resource
  # @return [Array, nil] the removed registration, if any
  #
  def remove_resource(name, expected: nil)
    @resources_mutex.synchronize do
      resources.delete(name) if expected.nil? || resources[name].equal?(expected)
    end
  end

  #
  # Adds Server headers and stuff.
  #
  def add_response_headers(req, resp)
    resp['Server'] = self.server_name if not resp['Server']
    expl = self.context['MsfExploit'] if self.context
    expl.add_response_headers(req, resp) if expl&.respond_to?(:add_response_headers)
  end

  #
  # Returns the mime type associated with the supplied file.  Right now the
  # set of mime types is fairly limited.
  #
  def mime_type(file)
    type = nil

    if (file =~ /\.(.+?)$/)
      type = ExtensionMimeTypes[$1.downcase]
    end

    type || "text/plain"
  end

  #
  # Sends a 404 error to the client for a given request.
  #
  def send_e404(cli, request)
    resp = Response::E404.new

    resp['Content-Type'] = 'text/html'

    resp.body =
      "<html><head>" +
      "<title>404 Not Found</title>" +
      "</head><body>" +
      "<h1>Not found</h1>" +
      "The requested URL #{ERB::Util.html_escape(request.resource)} was not found on this server.<p><hr>" +
      "</body></html>"

    # Send the response to the client like what
    cli.send_response(resp)
  end

  attr_accessor :listen_port, :listen_host, :server_name, :context, :comm
  attr_accessor :ssl, :ssl_cert, :ssl_compression, :ssl_cipher, :ssl_version
  attr_accessor :listener, :resources

protected

  #
  # Extends new clients with the ServerClient module and initializes them.
  #
  def on_client_connect(cli)
    cli.extend(ServerClient)

    cli.init_cli(self)
  end

  #
  # Processes data coming in from a client.
  #
  def on_client_data(cli)
    begin
      data = cli.read(65535)

      raise ::EOFError if not data
      raise ::EOFError if data.empty?

      case cli.request.parse(data, max_body_size: proc { |request| request_body_limit(cli, request) })
        when Packet::ParseCode::Completed
          dispatch_request(cli, cli.request)
          cli.reset_cli

        when Packet::ParseCode::Partial
          # Return and wait for the on_client_data handler to be called again
          # The Request object tracks the state of the request for us
          return

        when Packet::ParseCode::Error
          reject_request(cli, cli.request.error)
      end
    rescue EOFError
      if (cli.request.completed?)
        dispatch_request(cli, cli.request)

        cli.reset_cli
      end

      close_client(cli)
    end
  end

  #
  # Dispatches the supplied request for a given connection.
  #
  def dispatch_request(cli, request)
    # Is the client requesting keep-alive?
    if request['Connection'] && request['Connection'].downcase == 'keep-alive'
      cli.keepalive = true
    end

    resource_id, p, root = resource_for(cli, request)
    request.conn_id = resource_id

    if (p)
      begin
        # The route or its policy may have changed since the last body read.
        # Check the exact entry that will construct the handler below.
        limit = resource_body_limit(p, request)
        if limit && request.body_bytesize > limit
          raise Packet::BodyTooLarge, "HTTP body is too large (maximum #{limit} bytes)"
        end
      rescue ::ArgumentError => e
        reject_request(cli, e)
        return
      end

      # Create an instance of the handler for this resource
      handler = p[0].new(self, *p[2])

      # If the handler class requires a relative resource...
      if (handler.relative_resource_required?)
        # Substituted the mount point root in the request to make things
        # relative to the mount point.
        request.relative_resource = request.resource.gsub(/^#{root}/, '')
        request.relative_resource = '/' + request.relative_resource if (request.relative_resource !~ /^\//)
      end

      if (p[1] == true)
        Rex::ThreadFactory.spawn("HTTPServerRequestHandler", false) {
          handler.on_request(cli, request)
        }
      else
        handler.on_request(cli, request)
      end
    else
      elog("Failed to find handler for resource: #{request.resource}", LogSource)
      send_e404(cli, request)
    end

    close_client(cli) if cli.keepalive == false
  end

  def request_body_limit(cli, request)
    registry = resource_registry
    # The listener starts before its first resource is mounted. There is no
    # handler that can consume a body during that interval.
    return 0 if registry.empty?

    # An unmatched request will be rejected, so it needs no buffered body.
    # Other mounted handlers retain their independently configured limits.
    resource = resource_for(cli, request, registry)[1]
    resource_body_limit(resource, request)
  end

  def resource_body_limit(resource, request)
    resource_limit = resource ? resource[3] : 0
    resource_limit = resource_limit.call(request) if resource_limit.respond_to?(:call)
    unless resource_limit.nil? || (resource_limit.is_a?(Integer) && resource_limit >= 0)
      raise ::ArgumentError, 'MaxRequestBodySize returned an invalid limit'
    end

    # A route can tighten the server-wide limit, including one set by a
    # colocated RPC service, but must never raise it.
    [max_request_body_size, resource_limit].compact.min
  end

  def reject_request(cli, error)
    if error.is_a?(Packet::BodyTooLarge)
      begin
        cli.send_response(Response.new(413, 'Payload Too Large'))
      ensure
        close_client(cli)
      end
      return
    end

    close_client(cli)
    begin
      elog("Rejected request from #{cli.peerhost}:#{cli.peerport}: #{error&.message}", 'core')
    rescue StandardError
      # Logging must not leave a rejected connection open.
    end
  end

  # Resolve limits and dispatch through the same mounted resource.
  def resource_registry
    @resources_mutex.synchronize { resources.dup }
  end

  def resource_for(cli, request, registry = resource_registry)
    # first, try to match up the request with a handler based on a matching
    # function that's present in the context, if specified.
    expl = self.context['MsfExploit'] if self.context
    resource_id = expl.find_resource_id(cli, request) if expl && expl.respond_to?(:find_resource_id)

    if resource_id && registry[resource_id]
      p = registry[resource_id]
      len = resource_id.length
      root = request.resource
    elsif registry[request.resource]
      p = registry[request.resource]
      # This branch is reached when resource_id is nil (e.g. fetch-payload
      # adapters have no find_resource_id), so the matched resource is the
      # request resource itself -- not resource_id, which would nil-deref.
      len = request.resource.length
      root = request.resource
    else
      # Search for the resource handler for the requested URL.  This is pretty
      # inefficient right now, but we can spruce it up later.
      p    = nil
      len  = 0
      root = nil

      registry.each_pair do |k, val|
        if (request.resource =~ /^#{k}/ and k.length > len)
          p    = val
          len  = k.length
          root = k
        end
      end
    end

    [resource_id, p, root]
  end

end

end
end
end
