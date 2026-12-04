require 'securerandom'

module Msf::WebServices::LootServlet

  def self.api_path
    '/api/v1/loots'
  end

  def self.api_path_with_id
    "#{self.api_path}/?:id?"
  end

  def self.registered(app)
    app.get self.api_path, &get_loot
    app.get self.api_path_with_id, &get_loot
    app.post self.api_path, &report_loot
    app.put self.api_path_with_id, &update_loot
    app.delete self.api_path, &delete_loot
  end

  # @param path [String] Client-supplied path or filename
  # @return [String] A new path under the web service's loot directory
  # @raise [ArgumentError] If the path does not contain a filename
  def self.server_loot_path(path)
    filename = File.basename(path)
    if ['', '.', '..', File::SEPARATOR, File::ALT_SEPARATOR].include?(filename)
      raise ArgumentError, 'A loot filename is required'
    end

    File.absolute_path("#{SecureRandom.hex(10)}-#{filename}", Msf::Config.loot_directory)
  end

  #######
  private
  #######

  def self.get_loot
    lambda {
      warden.authenticate!
      begin
        sanitized_params = sanitize_params(params, env['rack.request.query_hash'])
        data = get_db.loots(sanitized_params)
        includes = [:host]
        data = encode_loot_data(data)
        data = data.first if is_single_object?(data, sanitized_params)
        set_json_data_response(response: data, includes: includes)
      rescue ActiveRecord::RecordNotFound => e
        create_error_response(error: e, message: 'Loot record was not found', code: 404)
      rescue StandardError => e
        print_error_and_create_response(error: e, message: 'There was an error retrieving the loot:', code: 500)
      end
    }
  end

  def self.report_loot
    lambda {
      warden.authenticate!
      job = lambda { |opts|
        opts[:path] = Msf::WebServices::LootServlet.server_loot_path(opts[:path])
        if opts[:data]
          process_file(opts[:data], opts[:path])
          opts[:data] = Base64.urlsafe_decode64(opts[:data])
        end

        data = get_db.report_loot(opts)
        encode_loot_data(data)
      }
      exec_report_job(request, &job)
    }
  end

  def self.update_loot
    lambda {
      warden.authenticate!
      begin
        opts = parse_json_request(request, false)
        tmp_params = sanitize_params(params)
        opts[:id] = tmp_params[:id] if tmp_params[:id]
        opts[:path] = Msf::WebServices::LootServlet.server_loot_path(opts[:path]) unless opts[:path].nil?
        data = get_db.update_loot(opts)
        data = encode_loot_data(data)
        set_json_data_response(response: data)
      rescue StandardError => e
        print_error_and_create_response(error: e, message: 'There was an error updating the loot:', code: 500)
      end
    }
  end

  def self.delete_loot
    lambda {
      warden.authenticate!
      begin
        opts = parse_json_request(request, false)
        data = get_db.delete_loot(opts)
        # The rails delete operation returns a frozen object. We need to Base64 encode the data
        # before converting to JSON. So we'll work with a duplicate of the original if it is frozen.
        data.map! { |loot| loot.dup if loot.frozen? }
        data = encode_loot_data(data)
        set_json_data_response(response: data)
      rescue StandardError => e
        print_error_and_create_response(error: e, message: 'There was an error deleting the loot:', code: 500)
      end
    }
  end
end
