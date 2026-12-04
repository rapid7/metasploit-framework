# -*- coding: binary -*-

require 'spec_helper'

RSpec.describe 'WP Rocket Guest Beacon Probe (CVE-2026-125812)' do
  include_context 'Msf::Simple::Framework#modules loading'

  let(:mod) do
    load_and_create_module(
      module_type: 'auxiliary',
      reference_name: 'scanner/http/wp_rocket_beacon_probe'
    )
  end

  def homepage_response(body)
    response = Rex::Proto::Http::Response.new
    response.code = 200
    response.body = body
    response
  end

  def vulnerable_homepage(version = '3.24.1', nonce = 'a1b2c3d4e5f6')
    <<~HTML
      <!DOCTYPE html>
      <html>
      <head>
      <link rel='stylesheet' href='https://example.test/wp-content/plugins/wp-rocket/assets/css/critical.css?ver=#{version}'>
      <script>rocket_beacon_data = {"url":"https://example.test","nonce":"#{nonce}","interval":0};</script>
      <script src='https://example.test/wp-content/cache/wp-rocket/wpr-beacon.js'></script>
      </head>
      <body>
      <!-- This website is like a Rocket, isn't it? Performance optimized by WP Rocket. -->
      </body>
      </html>
    HTML
  end

  describe '#run_host' do
    it 'reports a vulnerability for WP Rocket < 3.24.2 with an available nonce' do
      allow(mod).to receive(:send_request_cgi).and_return(homepage_response(vulnerable_homepage))

      expect(mod).to receive(:report_vuln).with(
        hash_including(host: '192.0.2.55', name: /WP Rocket/, refs: ['CVE-2026-125812'])
      )
      expect(mod).to receive(:report_note).with(hash_including(type: 'wp-rocket.version'))

      mod.run_host('192.0.2.55')
    end

    it 'stores the guest beacon nonce as loot' do
      allow(mod).to receive(:send_request_cgi).and_return(homepage_response(vulnerable_homepage))
      allow(mod).to receive(:report_vuln)
      allow(mod).to receive(:report_note)

      expect(mod).to receive(:store_loot).with(
        'wp-rocket.beacon.nonce', 'text/plain', '192.0.2.55', 'a1b2c3d4e5f6',
        'rocket_beacon_nonce.txt', anything
      )

      mod.run_host('192.0.2.55')
    end

    it 'does not report a vulnerability for patched versions' do
      allow(mod).to receive(:send_request_cgi).and_return(homepage_response(vulnerable_homepage('3.24.2')))

      expect(mod).not_to receive(:report_vuln)

      mod.run_host('192.0.2.55')
    end

    it 'skips hosts without WP Rocket fingerprints' do
      allow(mod).to receive(:send_request_cgi).and_return(homepage_response('<html><body>plain site</body></html>'))

      expect(mod).not_to receive(:report_vuln)
      expect(mod).not_to receive(:store_loot)

      mod.run_host('192.0.2.55')
    end

    it 'handles a target that does not respond' do
      allow(mod).to receive(:send_request_cgi).and_return(nil)

      expect(mod).not_to receive(:report_vuln)

      mod.run_host('192.0.2.55')
    end
  end

  describe 'fingerprint helpers' do
    it 'collects multiple behavioural signals' do
      signals = mod.send(:wp_rocket_signals, vulnerable_homepage)

      expect(signals).to include('html_comment', 'plugin_path_refs', 'beacon_data', 'beacon_script', 'html_cache_refs')
    end

    it 'ignores Unix timestamps in ?ver= cache-busting parameters' do
      html = "<link rel='stylesheet' href='https://example.test/wp-content/plugins/wp-rocket/assets/css/critical.css?ver=1795453635'>"
      expect(mod.send(:wp_rocket_version, html)).to be_nil
    end

    it 'extracts the version from wp-rocket asset URLs' do
      expect(mod.send(:wp_rocket_version, vulnerable_homepage('3.23.9'))).to eq('3.23.9')
    end

    it 'falls back to the readme.txt Stable tag' do
      allow(mod).to receive(:send_request_cgi).and_return(
        homepage_response("=== WP Rocket ===\nStable tag: 3.24.1\n")
      )

      expect(mod.send(:wp_rocket_version, '<html>no assets</html>')).to eq('3.24.1')
    end

    it 'extracts the guest beacon nonce' do
      expect(mod.send(:extract_beacon_nonce, vulnerable_homepage)).to eq('a1b2c3d4e5f6')
    end
  end

  describe 'module metadata' do
    it 'references CVE-2026-125812' do
      expect(mod.references.map(&:to_s).join).to include('CVE-2026-125812')
    end

    it 'discloses the 2026-11-23 publication date' do
      expect(mod.disclosure_date.strftime('%Y-%m-%d')).to eq('2026-11-23')
    end

    it 'only sends read-only GET requests' do
      allow(mod).to receive(:send_request_cgi).and_return(homepage_response(vulnerable_homepage))

      expect(mod).to receive(:send_request_cgi).with(hash_including('method' => 'GET')).exactly(1).times
      allow(mod).to receive(:report_vuln)
      allow(mod).to receive(:report_note)
      allow(mod).to receive(:store_loot)
      mod.run_host('192.0.2.55')
    end

    it 'makes a second read-only GET request for readme.txt when version is not in HTML' do
      html_without_version = vulnerable_homepage.sub(/\?ver=[^'"]+/, '')
      allow(mod).to receive(:send_request_cgi).and_return(
        homepage_response(html_without_version),
        homepage_response("=== WP Rocket ===\nStable tag: 3.24.1\n")
      )
      expect(mod).to receive(:send_request_cgi).with(hash_including('method' => 'GET')).exactly(2).times
      allow(mod).to receive(:report_vuln)
      allow(mod).to receive(:report_note)
      allow(mod).to receive(:store_loot)
      mod.run_host('192.0.2.55')
    end
  end
end
