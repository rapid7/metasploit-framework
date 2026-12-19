module Msf::WebServices::DbImportServlet

  def self.api_path
    '/api/v1/db-import'
  end

  def self.registered(app)
    app.post self.api_path, &db_import
  end

  #######
  private
  #######

  def self.db_import
    lambda do
      warden.authenticate!

      job = lambda do |opts|
        # Drop the destination override; import_file selects the directory.
        opts = opts.except(:basedir)

        # Write the uploaded bytes to a unique local path and import that
        # path. The random prefix keeps concurrent requests that share a
        # basename from staging over each other. import_file opens
        # opts[:filename], so point it at the stored file.
        db_filename = "#{SecureRandom.hex(10)}-#{File.basename(opts[:filename].to_s)}"
        db_local_path = File.join(Msf::Config.local_directory, db_filename)
        opts[:filename] = process_file(opts[:data], db_local_path)

        # process_file logs and swallows write errors, returning the path
        # regardless. Only import once the upload is actually on disk.
        raise Msf::DBImportError, 'Failed to store the uploaded file' unless File.file?(opts[:filename])

        get_db.import_file(opts)
      end

      exec_report_job(request, &job)
    end
  end

end
