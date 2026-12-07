# -*- coding: binary -*-


module Rex
module Proto
module Http

DefaultProtocol = '1.1'

###
#
# This class represents an HTTP packet.
#
###
class Packet

  # Distinguishes a configured body-size rejection from malformed HTTP.
  class BodyTooLarge < ::ArgumentError; end

  #
  # Parser processing codes
  #
  module ParseCode
    Completed = 1
    Partial   = 2
    Error     = 3
  end

  #
  # Parser states
  #
  module ParseState
    ProcessingHeader = 1
    ProcessingBody   = 2
    Completed        = 3
  end

  # Allowance added on top of :max_body_size when bounding bufq while chunked
  # transfer-encoding framing (chunk-length lines, trailing CRLFs) is still
  # incomplete and hasn't yet been counted as body bytes.
  MAX_CHUNK_FRAMING_OVERHEAD = 8192

  #
  # Initializes an instance of an HTTP packet.
  #
  def initialize()
    self.headers = Header.new
    self.auto_cl = true

    reset
  end

  #
  # Return the associated header value, if any.
  #
  def [](key)
    if (self.headers.include?(key))
      return self.headers[key]
    end

    self.headers.each_pair do |k,v|
      if (k.downcase == key.downcase)
        return v
      end
    end

    return nil
  end

  #
  # Set the associated header value.
  #
  def []=(key, value)
    self.headers[key] = value
  end

  #
  # The `body` attribute was overridden by subclasses, causing quirky behaviour issues,
  # such as when a POST request contained query string parameters resulting in the query
  # string being prepended to the data that was contained in the body. To avoid this
  # utterly ridiculous behaviour while maintaning the status-quo of having the request
  # class shoe-horn query strings into POST bodies, we're using `body_bytes` as an internal
  # buffer to collect the request's body, rather than using the attribute, which prevents
  # this insanity from happening.
  #
  def body=(val)
    @body_bytes = val
  end

  def body
    @body_bytes
  end

  # The received body size, excluding Request's query-string fallback.
  # @return [Integer] decoded body bytes retained by the parser
  def body_bytesize
    @body_bytes.bytesize
  end

  #
  # Parses the supplied buffer.  Returns one of the two parser processing
  # codes (Completed, Partial, or Error).
  #
  # @param [String] buf The buffer to parse; possibly not a complete request/response
  # @param [Hash] opts Parsing options
  # @option [Boolean] orig_method The HTTP method used in an associated request, if applicable
  # @option [Integer, Proc] max_body_size Maximum body bytes, or a callable that
  #   receives the parsed packet headers and returns a limit (nil disables it).
  def parse(buf, opts={})

    # HTTP framing counts bytes, regardless of the caller's string encoding.
    self.bufq += buf.to_s.b

    begin

      # Process the header
      if(self.state == ParseState::ProcessingHeader)
        parse_header(opts)
      end

      # Continue on to the body if the header was processed
      if(self.state == ParseState::ProcessingBody)
        max_body_size = opts[:max_body_size]
        max_body_size = max_body_size.call(self) if max_body_size.respond_to?(:call)
        @body_size_limit = max_body_size
        if max_body_size && !transfer_chunked && body_bytes_left > max_body_size
          raise BodyTooLarge, "HTTP body is too large (maximum #{max_body_size} bytes)"
        end

        # Chunked encoding sets the parsing state on its own.
        # HEAD requests can return immediately.
        orig_method = opts.fetch(:orig_method) { '' }
        if (self.body_bytes_left == 0 && (!self.transfer_chunked || orig_method == 'HEAD'))
          self.state = ParseState::Completed
        else
          # Consume every complete chunk available before bounding what's left,
          # so framing overhead for already-decoded chunks (e.g. many tiny
          # chunks) never counts against the limit.
          parse_body

          # Chunked framing (e.g. a chunk-length line with no terminating
          # newline yet) can still accumulate in bufq without ever being
          # counted by body_bytes_left or body.bytesize, so bound whatever
          # parse_body couldn't consume here too -- but only while this
          # message's body is still incomplete. Once state flips to
          # Completed, any bytes left in bufq belong to a different,
          # pipelined message and must not count against this one.
          if max_body_size && self.state != ParseState::Completed && bufq.bytesize > max_body_size + MAX_CHUNK_FRAMING_OVERHEAD
            raise BodyTooLarge, "HTTP body is too large (maximum #{max_body_size} bytes)"
          end

          # Measure the raw body buffer directly rather than `body`, which
          # subclasses (e.g. Request) may override to substitute in query/post
          # params when the raw body is still empty.
          if max_body_size && @body_bytes.bytesize > max_body_size
            raise BodyTooLarge, "HTTP body is too large (maximum #{max_body_size} bytes)"
          end
        end
      end
    rescue
      # XXX: BUG: This rescue might be a problem because it will swallow TimeoutError
      self.error = $!
      return ParseCode::Error
    end

    # Return completed or partial to the parsing status to the caller
    (self.state == ParseState::Completed) ? ParseCode::Completed : ParseCode::Partial
  end

  #
  # Reset the parsing state and buffers.
  #
  def reset
    @body_size_limit = nil
    self.state = ParseState::ProcessingHeader
    self.transfer_chunked = false
    self.inside_chunk     = false
    self.headers.reset
    self.bufq  = ''
    @body_bytes  = ''
  end

  #
  # Reset the parsing state but leave the buffers.
  #
  def reset_except_queue
    @body_size_limit = nil
    self.state = ParseState::ProcessingHeader
    self.transfer_chunked = false
    self.inside_chunk     = false
    self.headers.reset
    @body_bytes  = ''
  end

  #
  # Returns whether or not parsing has completed.
  #
  def completed?

    return true if self.state == ParseState::Completed

    # If the parser state is processing the body and there are an
    # undetermined number of bytes left to read, we just need to say that
    # things are completed as it's hard to tell whether or not they really
    # are.
    if (self.state == ParseState::ProcessingBody and self.body_bytes_left < 0)
      return true
    end

    false
  end

  #
  # Build a 'Transfer-Encoding: chunked' payload with random chunk sizes
  #
  def chunk(str, min_size = 1, max_size = 1000)
    chunked = ''

    # min chunk size is 1 byte
    if (min_size < 1); min_size = 1; end

    # don't be dumb
    if (max_size < min_size); max_size = min_size; end

    while (str.size > 0)
      chunk = str.slice!(0, rand(max_size - min_size) + min_size)
      chunked += sprintf("%x", chunk.size) + "\r\n" + chunk + "\r\n"
    end
    chunked += "0\r\n\r\n"
  end

  #
  # Outputs a readable string of the packet for terminal output
  #
  def to_terminal_output(headers_only: false)
    output_packet(true, headers_only: headers_only)
  end

  #
  # Converts the packet to a string.
  #
  def to_s(headers_only: false)
    output_packet(false, headers_only: headers_only)
  end

  #
  # Converts the packet to a string.
  # If ignore_chunk is set the chunked encoding is omitted (for pretty print)
  #
  def output_packet(ignore_chunk = false, headers_only: false)
    content = self.body.to_s.dup

    # Update the content length field in the header with the body length.
    if (content)
      if !self.compress.nil?
        case self.compress
          when 'gzip'
            self.headers['Content-Encoding'] = 'gzip'
            content = Rex::Text.gzip(content)
          when 'deflate'
            self.headers['Content-Encoding'] = 'deflate'
            content = Rex::Text.zlib_deflate(content)
          when 'none'
          # this one is fine...
          # when 'compress'
          else
            raise RuntimeError, 'Invalid Content-Encoding'
        end
      end

      unless ignore_chunk
        if self.auto_cl && self.transfer_chunked
          raise RuntimeError, "'Content-Length' and 'Transfer-Encoding: chunked' are incompatible"
        end

        if self.auto_cl
          self.headers['Content-Length'] = content.bytesize
        elsif self.transfer_chunked
          if self.proto != '1.1'
            raise RuntimeError, 'Chunked encoding is only available via 1.1'
          end
          self.headers['Transfer-Encoding'] = 'chunked'
          content = self.chunk(content, self.chunk_min_size, self.chunk_max_size)
        end
      end
    end

    str  = self.headers.to_s(cmd_string)
    str += content || '' unless headers_only

    str
  end

  #
  # Converts the packet from a string.
  #
  def from_s(str)
    reset
    parse(str)
  end

  #
  # Returns the command string, such as:
  #
  # HTTP/1.0 200 OK for a response
  #
  # or
  #
  # GET /foo HTTP/1.0 for a request
  #
  def cmd_string
    self.headers.cmd_string
  end

  attr_accessor :headers
  attr_accessor :error
  attr_accessor :state
  attr_accessor :bufq
  attr_accessor :auto_cl
  attr_accessor :max_data
  attr_accessor :transfer_chunked
  attr_accessor :compress
  attr_reader   :incomplete

  attr_accessor :chunk_min_size
  attr_accessor :chunk_max_size

protected

  def check_body_size(size)
    if @body_size_limit && size > @body_size_limit
      raise BodyTooLarge, "HTTP body is too large (maximum #{@body_size_limit} bytes)"
    end
  end

  attr_writer   :incomplete
  attr_accessor :body_bytes_left
  attr_accessor :inside_chunk
  attr_accessor :keepalive

  ##
  #
  # Overridable methods
  #
  ##

  #
  # Allows derived classes to split apart the command string.
  #
  def update_cmd_parts(str)
  end

  ##
  #
  # Parse the HTTP header returned by the target server.
  #
  # @param [Hash] opts Parsing options
  # @option [Boolean] orig_method The HTTP method used in an associated request, if applicable
  ##
  def parse_header(opts)

    head,data = self.bufq.split(/\r?\n\r?\n/, 2)

    return if data.nil?

    self.headers.from_s(head)
    self.bufq = data || ""

    # Set the content-length to -1 as a placeholder (read until EOF)
    self.body_bytes_left = -1
    orig_method = opts.fetch(:orig_method) { '' }
    self.body_bytes_left = 0 if orig_method == 'HEAD'

    # Extract the content length if it was specified (ignoring it for HEAD requests, per RFC9110)
    if (self.headers['Content-Length'] && orig_method != 'HEAD')
      self.body_bytes_left = self.headers['Content-Length'].to_i
    end

    # Look for a chunked transfer header
    if (self.headers['Transfer-Encoding'].to_s.downcase == 'chunked')
      self.transfer_chunked = true
      self.auto_cl = false
    end

    # Determine how to handle data when there is no length header
    if (self.body_bytes_left == -1)
      if (not self.transfer_chunked)
        if (self.headers['Connection'].to_s.downcase.include?('keep-alive'))
          # If we are using keep-alive, but have no content-length and
          # no chunked transfer header, pretend this is the entire
          # buffer and call it done
          self.body_bytes_left = self.bufq.length
        elsif (not self.headers['Content-Length'] and self.class == Rex::Proto::Http::Request)
          # RFC 2616 says: "The presence of a message-body in a request
          # is signaled by the inclusion of a Content-Length or
          # Transfer-Encoding header field in the request's
          # message-headers."
          #
          # So if we haven't seen either a Content-Length or a
          # Transfer-Encoding header, there shouldn't be a message body.
          self.body_bytes_left = 0
        elsif (self.headers['Connection']&.downcase == 'upgrade' && self.headers['Upgrade']&.downcase == 'websocket')
          # The server appears to be responding to a websocket request
          self.body_bytes_left = 0
        #else
        # Otherwise we need to keep reading until EOF
        end
      end
    end

    # Throw an error if we didnt parse the header properly
    if !self.headers.cmd_string
      raise RuntimeError, "Invalid command string", caller
    end

    # Move the state into body processing
    self.state = ParseState::ProcessingBody

    # Allow derived classes to update the parts of the command string
    self.update_cmd_parts(self.headers.cmd_string)
  end

  #
  # Parses the body portion of the request.
  #
  def parse_body
    # Just return if the buffer is empty
    if (self.bufq.length == 0)
      return
    end

    # Handle chunked transfer-encoding responses
    if (self.transfer_chunked and self.inside_chunk != 1 and self.bufq.length)

      # Remove any leading newlines or spaces
      self.bufq.lstrip!

      # If we didn't get a newline, then this might not be the full
      # length, go back and get more.
      # e.g.
      #  first packet: "200"
      #  second packet: "0\r\n\r\n<html>..."
      if not bufq.index("\n")
        return
      end

      # Extract the actual hexadecimal length value
      clen = self.bufq.slice!(/^[a-fA-F0-9]+\r?\n/)

      clen.rstrip! if (clen)

      # if we happen to fall upon the end of the buffer for the next chunk len and have no data left, go get some more...
      if clen.nil? and self.bufq.length == 0
        return
      end

      # Invalid chunk length, exit out early
      if clen.nil?
        self.state = ParseState::Completed
        return
      end

      self.body_bytes_left = clen.to_i(16)
      # Reject the announced decoded size before retaining any of this chunk.
      check_body_size(@body_bytes.bytesize + body_bytes_left)

      if (self.body_bytes_left == 0)
        self.bufq.sub!(/^\r?\n/s,'')
        self.state = ParseState::Completed
        self.check_100
        return
      end

      self.inside_chunk = 1
    end

    # If there are bytes remaining, slice as many as we can and append them
    # to our body state.
    if (self.body_bytes_left > 0)
      check_body_size(@body_bytes.bytesize + [bufq.bytesize, body_bytes_left].min)
      part = self.bufq.slice!(0, self.body_bytes_left)
      @body_bytes += part
      self.body_bytes_left -= part.length
    # Otherwise, just read it all.
    else
      check_body_size(@body_bytes.bytesize + bufq.bytesize)
      @body_bytes += self.bufq
      self.bufq  = ''
    end

    # Finish this chunk and move on to the next one
    if (self.transfer_chunked and self.body_bytes_left == 0)
      self.inside_chunk = 0
      self.parse_body
      return
    end

    # If there are no more bytes left, then parsing has completed and we're
    # ready to go.
    if (not self.transfer_chunked and self.body_bytes_left == 0)
      self.state = ParseState::Completed
      self.check_100
      return
    end
  end

  # Override this as needed
  def check_100
  end

end

end
end
end
