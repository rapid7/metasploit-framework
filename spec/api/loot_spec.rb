require 'spec_helper'
require 'rack/test'
require 'tmpdir'

RSpec.describe Msf::WebServices::MetasploitApiApp, 'loot REST API' do
  include Rack::Test::Methods
  include_context 'Msf::Simple::Framework'

  let(:app) { described_class.new }
  let(:db_manager) { framework.db.get_data_service }
  let(:loot_endpoint) { '/api/v1/loots' }
  let(:test_directory) { Dir.mktmpdir('loot-api-spec') }
  let(:loot_directory) { File.join(test_directory, 'loot') }
  let(:workspace) { FactoryBot.create(:mdm_workspace) }
  let(:contents) { 'Disposable loot API test data' }

  before do
    FileUtils.mkdir_p(loot_directory)
    allow(Msf::Config).to receive(:loot_directory).and_return(loot_directory)
    allow(db_manager).to receive(:active).and_return(true)
    proxy = instance_double(Msf::WebServices::DBManagerProxy, db: db_manager)
    allow(Msf::WebServices::DBManagerProxy).to receive(:instance).and_return(proxy)

    user = db_manager.report_user(
      username: "loot_api_#{workspace.id}",
      password: SecureRandom.hex(24),
      admin: false
    )
    token = db_manager.create_new_user_token(id: user.id)
    header 'Content-Type', 'application/json'
    header 'Authorization', "Bearer #{token}"
  end

  after do
    FileUtils.remove_entry(test_directory)
  end

  def json_response(status)
    expect(last_response.status).to eq(status)
    expect(last_response.media_type).to eq('application/json')
    JSON.parse(last_response.body)
  end

  context 'when the loot ID is missing' do
    it 'returns a JSON 400 for a rename' do
      put loot_endpoint, { path: 'renamed.txt' }.to_json

      expect(json_response(400).fetch('error').fetch('message')).to include('A loot ID is required.')
    end

    it 'returns a JSON 400 for a metadata-only update' do
      put loot_endpoint, { info: 'Updated metadata' }.to_json

      expect(json_response(400).fetch('error').fetch('message')).to include('A loot ID is required.')
    end
  end

  context 'when the loot ID does not exist' do
    let(:unknown_id) { Mdm::Loot.maximum(:id).to_i + 1 }

    it 'returns a JSON 404 for a rename' do
      put "#{loot_endpoint}/#{unknown_id}", { path: 'renamed.txt' }.to_json

      expect(json_response(404).fetch('error').fetch('message')).to include('Loot record was not found')
    end

    it 'returns a JSON 404 for a metadata-only update' do
      put "#{loot_endpoint}/#{unknown_id}", { info: 'Updated metadata' }.to_json

      expect(json_response(404).fetch('error').fetch('message')).to include('Loot record was not found')
    end
  end

  it 'lets a non-admin upload, rename, and delete a regular loot file' do
    post loot_endpoint, {
      workspace: workspace.name,
      path: 'capture.txt',
      ltype: 'test.file',
      name: 'capture.txt',
      data: Base64.urlsafe_encode64(contents)
    }.to_json

    uploaded = json_response(200).fetch('data')
    loot_id = uploaded.fetch('id')
    original_path = File.realpath(uploaded.fetch('path'))
    expect(File.dirname(original_path)).to eq(File.realpath(loot_directory))
    expect(File.binread(original_path)).to eq(contents)

    put "#{loot_endpoint}/#{loot_id}", { path: 'renamed.txt' }.to_json

    renamed_path = json_response(200).fetch('data').fetch('path')
    expect(File.dirname(renamed_path)).to eq(File.realpath(loot_directory))
    expect(File.basename(renamed_path)).to end_with('-renamed.txt')
    expect(File.binread(renamed_path)).to eq(contents)
    expect(File.exist?(original_path)).to be(false)

    delete loot_endpoint, { ids: [loot_id] }.to_json

    expect(json_response(200).fetch('data').size).to eq(1)
    expect(Mdm::Loot.exists?(loot_id)).to be(false)
    expect(File.exist?(renamed_path)).to be(false)
  end

  it 'returns a JSON 400 without moving loot when the destination ends in a separator' do
    stored_path = File.join(loot_directory, 'capture.txt')
    File.binwrite(stored_path, contents)
    loot = Mdm::Loot.create!(path: stored_path, ltype: 'test.file', workspace: workspace)

    put "#{loot_endpoint}/#{loot.id}", { path: "renamed.txt#{File::SEPARATOR}" }.to_json

    expect(json_response(400).fetch('error').fetch('message')).to include('cannot end in a path separator')
    expect(loot.reload.path).to eq(stored_path)
    expect(File.binread(stored_path)).to eq(contents)
    expect(Dir.children(loot_directory)).to contain_exactly('capture.txt')
  end

  context 'when a metadata update includes the unchanged path' do
    let(:stored_path) { File.join(loot_directory, 'capture.txt') }
    let(:loot) { Mdm::Loot.create!(path: stored_path, ltype: 'test.file', workspace: workspace) }

    it 'updates metadata without moving the file' do
      File.binwrite(stored_path, contents)

      put "#{loot_endpoint}/#{loot.id}", { path: stored_path, info: 'Updated metadata' }.to_json

      expect(json_response(200).fetch('data')).to include('info' => 'Updated metadata', 'path' => stored_path)
      expect(loot.reload.info).to eq('Updated metadata')
      expect(loot.path).to eq(stored_path)
      expect(File.binread(stored_path)).to eq(contents)
      expect(Dir.children(loot_directory)).to contain_exactly('capture.txt')
    end

    it 'updates metadata even when the file is missing' do
      put "#{loot_endpoint}/#{loot.id}", { path: stored_path, info: 'Updated metadata' }.to_json

      expect(json_response(200).fetch('data')).to include('info' => 'Updated metadata', 'path' => stored_path)
      expect(loot.reload.info).to eq('Updated metadata')
      expect(loot.path).to eq(stored_path)
      expect(Dir.children(loot_directory)).to be_empty
    end
  end

  context 'when an existing record references a file outside the loot directory' do
    let(:external_path) { File.join(test_directory, 'outside.txt') }
    let(:loot) do
      # Seed the legacy record directly; the file is in the temporary test directory.
      File.binwrite(external_path, contents)
      Mdm::Loot.create!(path: external_path, ltype: 'test.file', workspace: workspace)
    end

    it 'returns a JSON 400 and leaves the file and record unchanged on rename' do
      put "#{loot_endpoint}/#{loot.id}", { path: 'renamed.txt' }.to_json

      expect(json_response(400).fetch('error').fetch('message')).to include('regular file in the loot directory')
      expect(loot.reload.path).to eq(external_path)
      expect(File.binread(external_path)).to eq(contents)
      expect(Dir.children(loot_directory)).to be_empty
    end

    it 'deletes the record but does not change the outside file' do
      delete loot_endpoint, { ids: [loot.id] }.to_json

      expect(json_response(200).fetch('data').size).to eq(1)
      expect(Mdm::Loot.exists?(loot.id)).to be(false)
      expect(File.binread(external_path)).to eq(contents)
    end
  end
end
