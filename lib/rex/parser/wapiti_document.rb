# -*- coding: binary -*-
require 'ipaddr'
require 'rex'
require 'rex/parser/nokogiri_doc_mixin'
require 'uri'

module Rex
  module Parser

  load_nokogiri && class WapitiDocument < Nokogiri::XML::SAX::Document

    include NokogiriDocMixin

    # Initializes parser state for Wapiti 2.x and 3.x XML documents.
    #
    # @return [void]
    def start_document
      @resolv_cache = {}
      @reported_sites = {}
    end

    # Handles XML opening tags for Wapiti 2.x (`<bug>`) and 3.x (`<report_infos>`, `<entry>`) reports.
    #
    # @param name [String, nil] Element tag name.
    # @param attrs [Array] Element attributes.
    # @return [void]
    def start_element(name = nil, attrs = [])
      attrs = normalize_attrs(attrs)
      @state[:current_tag][name] = true

      case name
      when 'info'
        @state[:report_info_name] = attr_hash(attrs)['name'] if in_tag('report_infos')
        @state[:has_text] = true
        @text = nil
      when 'vulnerability', 'anomaly'
        attrs_hash = attr_hash(attrs)
        @state[:vuln_category_name] = attrs_hash['name'] || attrs_hash['named']
        @state[:vuln_description] = nil
      when 'bug'
        reset_legacy_bug_state
      when 'entry'
        reset_entry_state
      when 'timestamp', 'url', 'addr', 'port', 'parameter', 'description',
           'solution', 'title', 'method', 'path', 'level', 'http_request',
           'curl_command', 'module'
        @state[:has_text] = true
        @text = nil
      end
    end

    # Handles XML closing tags and triggers reporting when `<bug>` or `<entry>` completes.
    #
    # @param name [String, nil] Element tag name.
    # @return [void]
    def end_element(name = nil)
      case name
      when 'timestamp'
        @state[:has_text] = false
        @state[:timestamp] = @text.to_s.strip
        @text = nil
      when 'url'
        @state[:has_text] = false
        @state[:url] = @text.to_s.strip
        @text = nil
      when 'addr'
        @state[:has_text] = false
        @state[:host] = @text.to_s.strip
        @text = nil
      when 'port'
        @state[:has_text] = false
        @state[:port] = @text.to_s.strip
        @text = nil
      when 'parameter'
        @state[:has_text] = false
        @state[:parameter] = @text.to_s.strip
        @text = nil
      when 'info'
        @state[:has_text] = false
        if in_tag('report_infos')
          @state[:target_url] = @text.to_s.strip if @state[:report_info_name] == 'target'
          @state[:report_info_name] = nil
        elsif in_tag('entry') || in_tag('bug')
          @state[:info] = @text.to_s.strip
        end
        @text = nil
      when 'description'
        @state[:has_text] = false
        if (in_tag('vulnerability') || in_tag('anomaly')) && !in_tag('entry')
          @state[:vuln_description] = @text.to_s.strip
        end
        @text = nil
      when 'solution', 'title'
        @state[:has_text] = false
        @text = nil
      when 'method'
        @state[:has_text] = false
        @state[:method] = @text.to_s.strip.upcase if in_tag('entry')
        @text = nil
      when 'path'
        @state[:has_text] = false
        @state[:path] = @text.to_s.strip if in_tag('entry')
        @text = nil
      when 'level'
        @state[:has_text] = false
        @state[:level] = @text.to_s.strip if in_tag('entry')
        @text = nil
      when 'module'
        @state[:has_text] = false
        @state[:module_name] = @text.to_s.strip if in_tag('entry')
        @text = nil
      when 'http_request'
        @state[:has_text] = false
        @state[:http_request] = @text.to_s if in_tag('entry')
        @text = nil
      when 'curl_command'
        @state[:has_text] = false
        @state[:curl_command] = @text.to_s.strip if in_tag('entry')
        @text = nil
      when 'vulnerability', 'anomaly'
        @state[:vuln_category_name] = nil
        @state[:vuln_description] = nil
      when 'bug'
        report_vuln(&@block)
      when 'entry'
        report_entry_vuln(&@block) if in_tag('vulnerabilities') || in_tag('anomalies')
      end
      @state[:current_tag].delete(name)
    end

    # Reports a legacy Wapiti 2.x `<bug>` finding to the database.
    #
    # @yieldparam type [Symbol] Event type emitted to db callbacks.
    # @yieldparam data [Object] Event payload.
    # @return [Object, nil] Reported web_vuln object or nil if skipped.
    def report_vuln(&block)
      url = @state[:url].to_s
      host = @state[:host].to_s
      port = @state[:port].to_s
      parameter = @state[:parameter].to_s
      return if url.empty? || host.empty? || port.empty?

      proto = url.split(':')[0]
      url_parts = url.split('/')
      path = "/#{url_parts[3..]&.join('/')}"
      query = url.split('?')[1]

      web_vuln_info = {}
      web_vuln_info[:web_site] = "#{proto}://#{host}:#{port}"
      web_vuln_info[:path] = path
      web_vuln_info[:query] = query

      # If the URL contains the parameter found to be vulnerable, it is probably a GET;
      # otherwise it is probably a POST.
      web_vuln_info[:method] = url.index(parameter) ? 'GET' : 'POST'

      parameter.split('&').each do |param|
        if param.index('%27') # apostrophe
          web_vuln_info[:pname] = param.split('=')[0] # sql injection
          break
        elsif param.index('alert')
          web_vuln_info[:pname] = param.split('=')[0] # xss
        end
      end

      web_vuln_info[:host] = host
      web_vuln_info[:port] = port
      web_vuln_info[:ssl] = (proto =~ /https/)
      web_vuln_info[:proof] = ''
      web_vuln_info[:risk] = ''
      web_vuln_info[:params] = parameter
      web_vuln_info[:category] = 'imported'
      web_vuln_info[:confidence] = 90
      web_vuln_info[:name] = @state[:info].to_s
      web_vuln_info[:pname] ||= ''

      db.emit(:web_vuln, web_vuln_info[:name], &block) if block
      db_report(:web_vuln, web_vuln_info)
    end

    # Reports a Wapiti 3.x `<entry>` finding to the database.
    #
    # @yieldparam type [Symbol] Event type emitted to db callbacks.
    # @yieldparam data [Object] Event payload.
    # @return [Object, nil] Reported web_vuln object or nil if target/host cannot be resolved or is blacklisted.
    def report_entry_vuln(&block)
      target = extract_entry_target
      return unless target

      address = resolve_address(target[:vhost])
      return if address.nil? || address.empty? || address_blacklisted?(address)

      site = ensure_web_site(address, target[:port], target[:vhost], target[:ssl], &block)
      pname = @state[:parameter].to_s.strip
      method = normalize_http_method(@state[:method] || target[:req_method])
      proof = [@state[:info], @state[:http_request], @state[:curl_command]].reject { |val| val.nil? || val.strip.empty? }.join("\n\n")
      name = [@state[:vuln_category_name], @state[:info], @state[:module_name]].find { |val| val && !val.strip.empty? } || 'Wapiti Finding'

      web_vuln_info = {
        host: address,
        port: target[:port],
        ssl: target[:ssl],
        path: target[:path],
        query: target[:query],
        method: method,
        pname: pname,
        params: pname.empty? ? [] : [[pname, '']],
        proof: proof,
        risk: @state[:level].to_i.clamp(0, 5),
        name: name.strip,
        description: @state[:vuln_description].to_s,
        category: 'imported',
        confidence: 90
      }
      web_vuln_info[:web_site] = site if defined?(::Mdm::WebSite) && site.is_a?(::Mdm::WebSite)

      db.emit(:web_vuln, web_vuln_info[:name], &block) if block
      db_report(:web_vuln, web_vuln_info)
    end

    private

    def reset_legacy_bug_state
      @state[:timestamp] = nil
      @state[:url] = nil
      @state[:host] = nil
      @state[:port] = nil
      @state[:parameter] = nil
      @state[:info] = nil
    end

    def reset_entry_state
      @state[:method] = nil
      @state[:path] = nil
      @state[:level] = nil
      @state[:parameter] = nil
      @state[:info] = nil
      @state[:http_request] = nil
      @state[:curl_command] = nil
      @state[:module_name] = nil
    end

    def extract_entry_target
      target_uri = parse_endpoint_uri(@state[:target_url])
      curl_uri = parse_curl_uri(@state[:curl_command])
      req_method, req_target, host_header = parse_http_request(@state[:http_request])
      req_uri = parse_endpoint_uri(req_target) if req_target&.match?(%r{\Ahttps?://}i)

      base_uri = curl_uri || req_uri || target_uri
      ssl = base_uri&.scheme == 'https'
      header_uri = parse_uri("#{ssl ? 'https' : 'http'}://#{host_header}") if host_header && !host_header.empty?

      vhost = header_uri&.hostname || base_uri&.hostname
      return nil if vhost.nil? || vhost.empty?

      port = if host_header&.match?(/(?:\A[^:]+|\A\[[^\]]+\]):\d+\z/) && header_uri&.port
               header_uri.port
             else
               base_uri&.port || header_uri&.port || (ssl ? 443 : 80)
             end

      entry_path = @state[:path] unless @state[:path].nil? || @state[:path].empty?
      raw_path = entry_path || (req_target unless req_target.nil? || req_target.empty?)
      used_base_resource = raw_path.nil?
      raw_path = base_uri&.path if used_base_resource
      raw_path = '/' if raw_path.nil? || raw_path.empty?

      raw_path = extract_path_and_query(raw_path)
      path, query = raw_path.split('?', 2)
      path = "/#{path}" unless path.start_with?('/')
      if (query.nil? || query.empty?) && req_target&.include?('?')
        _, query = extract_path_and_query(req_target).split('?', 2)
      elsif (query.nil? || query.empty?) && (req_target.nil? || req_target.empty?)
        if curl_uri&.query && !curl_uri.query.empty?
          query = curl_uri.query
        elsif used_base_resource && base_uri&.query && !base_uri.query.empty?
          query = base_uri.query
        end
      end

      {
        vhost: vhost,
        port: port,
        ssl: ssl,
        path: path,
        query: query.to_s,
        req_method: req_method
      }
    end

    def parse_curl_uri(curl_command)
      return nil if curl_command.nil? || curl_command.strip.empty?

      raw_url = if (match = curl_command.match(%r{"(https?://(?:\\.|[^"\s\\])+)"}))
                  match[1].gsub(/\\(.)/, '\1')
                elsif (match = curl_command.match(%r{'(https?://[^'\s]+)'}))
                  match[1]
                elsif (match = curl_command.match(%r{https?://(?:\\.|[^\s"'\\])+}))
                  match[0].gsub(/\\(.)/, '\1')
                end
      parse_endpoint_uri(raw_url)
    end

    def parse_http_request(raw_request)
      return [nil, nil, nil] if raw_request.nil? || raw_request.strip.empty?

      lines = raw_request.split(/\r?\n/).drop_while { |line| line.strip.empty? }
      request_line = lines.shift.to_s.strip
      req_method, req_target = request_line.split(/\s+/, 3)
      header_lines = lines.take_while { |line| !line.strip.empty? }.map(&:lstrip)
      host_line = header_lines.find { |line| line.match?(/\Ahost:\s*/i) }
      host_header = host_line&.sub(/\Ahost:\s*/i, '')&.strip
      [req_method, req_target, host_header]
    end

    def parse_endpoint_uri(raw)
      uri = parse_uri(raw)
      return nil if uri.nil? || uri.hostname.nil? || uri.hostname.empty?

      uri
    end

    def parse_uri(raw)
      return nil if raw.nil? || raw.strip.empty?

      URI.parse(raw.strip)
    rescue URI::InvalidURIError, URI::InvalidComponentError
      nil
    end

    def normalize_http_method(raw_method)
      meth = raw_method.to_s.strip.upcase
      %w[GET POST PATH].include?(meth) ? meth : 'GET'
    end

    def ensure_web_site(address, port, vhost, ssl, &block)
      key = [address, port, vhost, ssl]
      return @reported_sites[key] if @reported_sites.key?(key)

      db.emit(:address, address, &block) if block
      site_result = db_report(:web_site, { host: address, port: port, vhost: vhost, ssl: ssl })
      site = site_result.is_a?(Hash) ? site_result[:web_site] : site_result
      @reported_sites[key] = site
      site
    end

    def resolve_address(host)
      return @resolv_cache[host] if @resolv_cache.key?(host)

      address = begin
        Rex::Socket.resolv_to_dotted(host)
      rescue StandardError
        nil
      end
      @resolv_cache[host] = address if address && !address.empty?
      address
    end

    def extract_path_and_query(raw_target)
      return '/' if raw_target.nil? || raw_target.empty?

      if raw_target.match?(%r{\Ahttps?://}i)
        uri = parse_uri(raw_target)
        return uri.request_uri if uri.respond_to?(:request_uri)
      end
      raw_target
    end

    def address_blacklisted?(address)
      blacklist = @args[:blacklist]
      return false unless blacklist

      entries = blacklist.is_a?(String) ? blacklist.split : Array(blacklist)
      return false if entries.empty?

      target_ip = IPAddr.new(address)
      entries.any? do |entry|
        next true if entry == address
        next false unless entry.to_s.include?(':') == target_ip.ipv6?

        walker = Rex::Socket::RangeWalker.new(entry)
        walker.valid? && walker.include?(address)
      rescue StandardError
        false
      end
    rescue IPAddr::InvalidAddressError
      false
    end
  end
  end
end
