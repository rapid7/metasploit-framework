# frozen_string_literal: true

require 'spec_helper'

# Regression specs for the db-import arbitrary file write: a caller-supplied
# :basedir option must never redirect where loot/task/report files from an MSF
# ZIP report are written. import_msf_collateral always confines them to
# File.join(Msf::Config.data_directory, "msf").
RSpec.describe Msf::DBManager::Import::MetasploitFramework::Zip do
  include_context 'Msf::DBManager'

  before(:each) do
    skip('Not supported with remote DB') if ENV['REMOTE_DB']
  end

  # Controlled stand-ins so the test never writes into the repository's real
  # data/ directory.
  let(:data_dir) { Dir.mktmpdir('msf-data-dir-') }
  let(:controlled_tmpdir) { Dir.mktmpdir('msf-zip-import-') }

  # The directory an attacker tries to redirect writes into. In the real
  # exploit this is ~/.msf4/modules/auxiliary so msfconsole auto-loads the
  # planted .rb. Here it is simply a directory outside the server-controlled
  # data directory.
  let(:attacker_basedir) { Dir.mktmpdir('attacker-target-dir-') }

  let(:zip_path) { File.join(controlled_tmpdir, 'poc.zip') }
  let(:payload_name) { 'poc_marker.rb' }
  let(:payload_body) { "File.write('/tmp/poc_marker.txt', 'pwned')\n" }

  let(:malicious_xml) do
    <<~XML
      <?xml version="1.0" encoding="UTF-8"?>
      <MetasploitV4>
      <loot>
        <host-id></host-id>
        <content-type>text/plain</content-type>
        <info></info>
        <ltype>poc</ltype>
        <name>poc</name>
        <created-at>2024-01-01 00:00:00 UTC</created-at>
        <updated-at>2024-01-01 00:00:00 UTC</updated-at>
        <path>loot/#{payload_name}</path>
        <service-id></service-id>
      </loot>
      </MetasploitV4>
    XML
  end

  before(:each) do
    allow(Msf::Config).to receive(:data_directory).and_return(data_dir)

    Zip::OutputStream.open(zip_path) do |zos|
      zos.put_next_entry('msf_export.xml')
      zos.write(malicious_xml)
      zos.put_next_entry("loot/#{payload_name}")
      zos.write(payload_body)
    end
  end

  after(:each) do
    FileUtils.rm_rf([data_dir, controlled_tmpdir, attacker_basedir])
  end

  it 'does not write the loot file into a caller-supplied basedir' do
    framework.db.import_file(filename: zip_path, basedir: attacker_basedir)

    expect(File.exist?(File.join(attacker_basedir, 'loot', payload_name))).to be(false)
  end

  it 'writes the loot file under the server-controlled data directory instead' do
    framework.db.import_file(filename: zip_path, basedir: attacker_basedir)

    expect(File.exist?(File.join(data_dir, 'msf', 'loot', payload_name))).to be(true)
  end

  it 'preserves the loot file contents under the data directory' do
    framework.db.import_file(filename: zip_path, basedir: attacker_basedir)

    expect(File.read(File.join(data_dir, 'msf', 'loot', payload_name))).to eq(payload_body)
  end

  it 'ignores a string-keyed basedir as well as a symbol-keyed one' do
    framework.db.import_file(filename: zip_path, 'basedir' => attacker_basedir)

    expect(File.exist?(File.join(attacker_basedir, 'loot', payload_name))).to be(false)
    expect(File.exist?(File.join(data_dir, 'msf', 'loot', payload_name))).to be(true)
  end
end
