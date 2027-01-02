# frozen_string_literal: true

require 'spec_helper'
require 'rack/test'
require 'base64'
require 'securerandom'

# Regression specs for the /api/v1/db-import servlet. The servlet must not pass
# caller-controlled keys (e.g. :basedir) through to the importer, and must
# import a server-generated path rather than the client-supplied :filename.
RSpec.describe Msf::WebServices::MetasploitApiApp do
  include Rack::Test::Methods
  include_context 'Msf::DBManager'

  let(:app) { described_class.new }

  let(:local_dir) { Dir.mktmpdir('msf-ws-local-') }
  let(:api_token) { SecureRandom.hex(16) }

  # A minimal, valid MSF ZIP so process_file can decode and write real bytes.
  let(:zip_bytes) do
    io = StringIO.new
    Zip::OutputStream.write_buffer(io) do |zos|
      zos.put_next_entry('msf_export.xml')
      zos.write("<?xml version=\"1.0\"?>\n<MetasploitV4>\n</MetasploitV4>\n")
    end
    io.string
  end

  # Captures the opts the servlet ultimately hands to the importer, so the
  # import itself never runs.
  let(:captured_opts) { {} }

  before(:each) do
    skip('Not supported with remote DB') if ENV['REMOTE_DB']

    # A non-admin user whose persistence_token authenticates the :api scope.
    Mdm::User.create!(
      username: Faker::Internet.username,
      crypted_password: BCrypt::Password.create('test_password'),
      persistence_token: api_token,
      admin: false
    )

    allow(Msf::Config).to receive(:local_directory).and_return(local_dir)
    allow_any_instance_of(Msf::DBManager).to receive(:import_file) do |_instance, opts|
      captured_opts.replace(opts)
      true
    end

    header 'Content-Type', 'application/json'
    header 'Authorization', "Bearer #{api_token}"
  end

  after(:each) { FileUtils.rm_rf(local_dir) }

  def import_body(extra = {})
    {
      workspace: 'default',
      filename: '/home/victim/.msf4/local/poc.zip',
      data: Base64.urlsafe_encode64(zip_bytes)
    }.merge(extra).to_json
  end

  describe 'POST /api/v1/db-import' do
    it 'drops a caller-supplied basedir before importing' do
      post '/api/v1/db-import', import_body(basedir: '/home/victim/.msf4/modules/auxiliary')

      # Guard against a vacuous pass: the request must have reached the
      # importer (not been rejected earlier) for the assertion to mean
      # anything.
      expect(last_response.status).to eq(200)
      expect(captured_opts).not_to be_empty
      expect(captured_opts).not_to have_key(:basedir)
    end

    it 'imports a server-generated path under the local directory' do
      post '/api/v1/db-import', import_body

      expect(File.dirname(captured_opts[:filename])).to eq(local_dir)
    end

    it 'does not import the client-supplied absolute filename' do
      post '/api/v1/db-import', import_body

      expect(captured_opts[:filename]).not_to eq('/home/victim/.msf4/local/poc.zip')
      expect(captured_opts[:filename]).to end_with('poc.zip')
    end

    it 'preserves caller import options such as OpenVAS reference flags' do
      post '/api/v1/db-import', import_body(options: { openvas_dfn: true, openvas_cert: true })

      expect(captured_opts[:options]).to eq(openvas_dfn: true, openvas_cert: true)
    end

    it 'stages each upload under a unique filename' do
      post '/api/v1/db-import', import_body
      first = captured_opts[:filename]
      post '/api/v1/db-import', import_body
      second = captured_opts[:filename]

      expect(first).not_to eq(second)
    end

    it 'does not import when the upload could not be stored' do
      # process_file logs and swallows write errors, returning a path that
      # was never written.
      allow_any_instance_of(described_class).to receive(:process_file).and_return('/tmp/nonexistent-msf-ws-upload')

      post '/api/v1/db-import', import_body

      expect(captured_opts).to be_empty
      expect(last_response.status).to eq(500)
      expect(last_response.body).to include('Failed to store the uploaded file')
    end
  end
end
