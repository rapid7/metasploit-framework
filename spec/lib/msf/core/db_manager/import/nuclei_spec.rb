require 'spec_helper'

RSpec.describe Msf::DBManager::Import::Nuclei do
  let(:workspace) { double('workspace', name: 'default') }
  let(:importer) do
    klass = Class.new do
      include Msf::DBManager::Import::Nuclei

      attr_reader :notes, :vulns

      def initialize(workspace)
        @workspace = workspace
        @notes = []
        @vulns = []
      end

      def framework
        nil
      end

      def validate_ips(ips)
        !ips.nil? && !ips.empty?
      end

      def msf_import_note(note)
        @notes << note
      end

      def msf_import_vuln(vuln)
        @vulns << vuln
      end
    end

    allow(Msf::Util::DBManager).to receive(:process_opts_workspace).and_return(workspace)
    klass.new(workspace)
  end

  describe '#import_nuclei_json' do
    it 'imports a note and vuln from a Nuclei JSON array' do
      payload = [
        {
          'template-id' => 'http-missing-security-headers',
          'matcher-name' => 'x-frame-options',
          'ip' => '192.0.2.10',
          'matched-at' => 'https://app.example.test:8443/login',
          'info' => {
            'name' => 'Missing X-Frame-Options',
            'description' => 'Header is absent',
            'severity' => 'medium',
            'reference' => 'https://example.test/ref'
          },
          'curl-command' => 'curl -i https://app.example.test:8443/login',
          'extracted-results' => ['header']
        }
      ].to_json

      yielded = []
      importer.import_nuclei_json(data: payload) { |type, value| yielded << [type, value] }

      expect(yielded).to eq([[:address, '192.0.2.10']])
      expect(importer.notes.size).to eq(1)
      expect(importer.notes.first).to include(
        host: '192.0.2.10',
        vhost: 'app.example.test',
        port: 8443,
        sname: 'https',
        type: 'host.nuclei.scan'
      )
      expect(importer.vulns.size).to eq(1)
      expect(importer.vulns.first).to include(
        host: '192.0.2.10',
        name: 'Missing X-Frame-Options',
        refs: ['https://example.test/ref']
      )
    end

    it 'does not crash when matched-at is missing or empty and falls back to host' do
      payload = [
        {
          'template-id' => 'dns-check',
          'ip' => '192.0.2.20',
          'matched-at' => '',
          'host' => '2001:db8::1'
        }
      ].to_json

      importer.import_nuclei_json(data: payload)

      expect(importer.notes.size).to eq(1)
      expect(importer.notes.first).to include(host: '192.0.2.20', vhost: '2001:db8::1', port: 0, sname: 'tcp')
      expect(importer.vulns).to be_empty
    end

    it 'disambiguates compressed IPv6 host:port when host matches ip across case differences' do
      payload = [
        {
          'template-id' => 'ssh-banner',
          'ip' => '2001:db8::1',
          'matched-at' => '2001:DB8::1:22',
          'info' => { 'name' => 'SSH Banner', 'severity' => 'info' }
        }
      ].to_json

      importer.import_nuclei_json(data: payload)

      expect(importer.notes.first).to include(vhost: '2001:DB8::1', port: 22, sname: 'tcp')
    end

    it 'raises Msf::DBImportError before writing any records when an entry has an invalid target URI' do
      payload = [
        {
          'template-id' => 'valid-first',
          'ip' => '192.0.2.10',
          'matched-at' => 'http://192.0.2.10:80/',
          'info' => { 'name' => 'Valid', 'severity' => 'low' }
        },
        {
          'template-id' => 'bad-uri',
          'ip' => '192.0.2.11',
          'matched-at' => 'http://bad host/path',
          'info' => { 'name' => 'Bad URI', 'severity' => 'high' }
        }
      ].to_json

      expect { importer.import_nuclei_json(data: payload) }.to raise_error(Msf::DBImportError, /Invalid Nuclei target URI/)
      expect(importer.notes).to be_empty
      expect(importer.vulns).to be_empty
    end

    it 'raises Msf::DBImportError when an entry has an invalid target URI component' do
      payload = [
        {
          'template-id' => 'bad-component',
          'ip' => '192.0.2.11',
          'matched-at' => 'mailto://192.0.2.10',
          'info' => { 'name' => 'Bad Component', 'severity' => 'high' }
        }
      ].to_json

      expect { importer.import_nuclei_json(data: payload) }.to raise_error(Msf::DBImportError, /Invalid Nuclei target URI/)
      expect(importer.notes).to be_empty
      expect(importer.vulns).to be_empty
    end

    it 'raises Msf::DBImportError before writing any records when a reportable vuln is missing a name' do
      payload = [
        {
          'template-id' => 'valid-first',
          'ip' => '192.0.2.10',
          'matched-at' => 'http://192.0.2.10:80/',
          'info' => { 'name' => 'Valid', 'severity' => 'low' }
        },
        {
          'template-id' => 'missing-name',
          'ip' => '192.0.2.11',
          'matched-at' => 'http://192.0.2.11:80/',
          'info' => { 'severity' => 'high' }
        }
      ].to_json

      expect { importer.import_nuclei_json(data: payload) }.to raise_error(Msf::DBImportError, /missing a name/)
      expect(importer.notes).to be_empty
      expect(importer.vulns).to be_empty
    end

    it 'preserves already bracketed IPv6 targets with and without ports' do
      payload = [
        {
          'template-id' => 'bare-bracketed',
          'ip' => '2001:db8::1',
          'matched-at' => '[2001:db8::1]',
          'info' => { 'name' => 'Bare Bracketed', 'severity' => 'info' }
        },
        {
          'template-id' => 'port-bracketed',
          'ip' => '2001:db8::1',
          'matched-at' => '[2001:db8::1]:22',
          'info' => { 'name' => 'Port Bracketed', 'severity' => 'info' }
        }
      ].to_json

      importer.import_nuclei_json(data: payload)

      expect(importer.notes[0]).to include(vhost: '2001:db8::1', port: 0, sname: 'tcp')
      expect(importer.notes[1]).to include(vhost: '2001:db8::1', port: 22, sname: 'tcp')
    end

    it 'handles unbracketed full IPv6 host:port in matched-at' do
      payload = [
        {
          'template-id' => 'ssh-banner',
          'ip' => '2001:db8::1',
          'matched-at' => '2001:0db8:0000:0000:0000:0000:0000:0001:22',
          'info' => { 'name' => 'SSH Banner', 'severity' => 'info' }
        }
      ].to_json

      importer.import_nuclei_json(data: payload)

      expect(importer.notes.first).to include(
        vhost: '2001:0db8:0000:0000:0000:0000:0000:0001',
        port: 22,
        sname: 'tcp'
      )
      expect(importer.vulns).to be_empty
    end

    it 'normalizes bracketed IPv6 URLs in matched-at' do
      payload = [
        {
          'template-id' => 'http-check',
          'ip' => '2001:db8::1',
          'matched-at' => 'https://[2001:db8::1]:8443/login',
          'info' => { 'name' => 'HTTP Check', 'severity' => 'info' }
        }
      ].to_json

      importer.import_nuclei_json(data: payload)

      expect(importer.notes.first).to include(vhost: '2001:db8::1', port: 8443, sname: 'https')
    end

    it 'raises Msf::DBImportError on malformed JSON' do
      expect { importer.import_nuclei_json(data: '{not-json') }.to raise_error(Msf::DBImportError, /Invalid Nuclei JSON/)
    end

    it 'raises Msf::DBImportError when JSON root is not an array' do
      expect { importer.import_nuclei_json(data: '{"ip":"192.0.2.1"}') }.to raise_error(Msf::DBImportError, /expected a JSON array/)
    end
  end

  describe '#import_nuclei_jsonl' do
    it 'imports valid lines and skips blacklisted IPs' do
      lines = [
        { 'template-id' => 't1', 'ip' => '192.0.2.10', 'matched-at' => 'http://192.0.2.10:80/', 'info' => { 'name' => 'One', 'severity' => 'low' } }.to_json,
        { 'template-id' => 't2', 'ip' => '192.0.2.99', 'matched-at' => 'http://192.0.2.99:80/', 'info' => { 'name' => 'Skip', 'severity' => 'high' } }.to_json
      ].join("\n")

      importer.import_nuclei_jsonl(data: lines, blacklist: '192.0.2.99')

      expect(importer.notes.map { |n| n[:host] }).to eq(['192.0.2.10'])
      expect(importer.vulns.map { |v| v[:host] }).to eq(['192.0.2.10'])
    end

    it 'raises Msf::DBImportError before writing any records when a later JSONL line is malformed' do
      lines = [
        { 'template-id' => 't1', 'ip' => '192.0.2.10', 'matched-at' => 'http://192.0.2.10:80/', 'info' => { 'name' => 'One', 'severity' => 'high' } }.to_json,
        '{bad}'
      ].join("\n")

      expect { importer.import_nuclei_jsonl(data: lines) }.to raise_error(Msf::DBImportError, /Invalid Nuclei JSONL/)
      expect(importer.notes).to be_empty
      expect(importer.vulns).to be_empty
    end
  end
end
