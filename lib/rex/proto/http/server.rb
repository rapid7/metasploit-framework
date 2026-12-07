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

  attr_accessor :max_request_body_size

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
    self.max_request_body_size = max_request_body_size
    self.listener        = nil
    self.resources       = {}
    self.server_name     = DefaultServer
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
    "#{(args[0] || '')}-#{(args[1] || '')}-#{args[4] || ''}"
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
    resources[root] = [ handler, long_call, args ]
  end

  #
  # Remove the mount point.
  #
  def unmount(root)
    resources.delete(root)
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
  #
  def add_resource(name, opts)
    if (resources[name])
      raise RuntimeError,
        "The supplied resource '#{name}' is already added.", caller
    end

    limit = opts['MaxRequestBodySize']
    unless limit.nil? || limit.respond_to?(:call) || (limit.is_a?(Integer) && limit >= 0)
      raise ArgumentError, 'MaxRequestBodySize must be a nonnegative integer or callable'
    end

    # If a procedure was passed, mount the resource with it.
    if opts['Proc']
      mount(name, Handler::Proc, false, opts['Proc'], opts['VirtualDirectory'])
      resources[name][3] = limit
    else
      raise ArgumentError, "You must specify a procedure."
    end
  end

  #
  # Removes the supplied resource handler.
  #
  def remove_resource(name)
    self.resources.delete(name)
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
          if cli.request.error.is_a?(Packet::BodyTooLarge)
            begin
              cli.send_response(Response.new(413, 'Payload Too Large'))
            ensure
              close_client(cli)
            end
            return
          end
          close_client(cli)
          begin
            elog("Rejected request from #{cli.peerhost}:#{cli.peerport}: #{cli.request.error&.message}", 'core')
          rescue StandardError
            # A logging sink failure must never be mistaken for a reason to leave
            # the connection open; it's already closed above.
          end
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
    # The listener starts before its first resource is mounted. There is no
    # handler that can consume a body during that interval.
    return 0 if resources.empty?
    return max_request_body_size unless resources.each_value.any? { |resource| !resource[3].nil? }

    # An unmatched request will be rejected, so it needs no buffered body.
    # Other mounted handlers retain their independently configured limits.
    resource = resource_for(cli, request)[1]
    resource_limit = resource ? resource[3] : 0
    resource_limit = resource_limit.call(request) if resource_limit.respond_to?(:call)
    unless resource_limit.nil? || (resource_limit.is_a?(Integer) && resource_limit >= 0)
      raise ArgumentError, 'MaxRequestBodySize returned an invalid limit'
    end

    # A route can tighten the server-wide limit, including one set by a
    # colocated RPC service, but must never raise it.
    [max_request_body_size, resource_limit].compact.min
  end

  # Resolve limits and dispatch through the same mounted resource.
  def resource_for(cli, request)
    # first, try to match up the request with a handler based on a matching
    # function that's present in the context, if specified.
    expl = self.context['MsfExploit'] if self.context
    resource_id = expl.find_resource_id(cli, request) if expl && expl.respond_to?(:find_resource_id)

    if resource_id && resources[resource_id]
      p = resources[resource_id]
      len = resource_id.length
      root = request.resource
    elsif resources[request.resource]
      p = resources[request.resource]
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

      resources.each_pair { |k, val|
        if (request.resource =~ /^#{k}/ and k.length > len)
          p    = val
          len  = k.length
          root = k
        end
      }
    end

    [resource_id, p, root]
  end

end

end
end
end
