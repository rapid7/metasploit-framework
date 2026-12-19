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

  # Homepage shaped like the real WP Rocket 3.24.1 output: dotted ?ver=
  # asset versions, the inline beacon config (no trailing semicolon, as
  # printed by Processor::inject_beacon) and the beacon script tag.
  def vulnerable_homepage(version = '3.24.1', nonce = 'a1b2c3d4e5f6')
    <<~HTML
      <!DOCTYPE html>
      <html>
      <head>
      <link rel='stylesheet' href='https://example.test/wp-content/plugins/wp-rocket/assets/css/critical.css?ver=#{version}'>
      <link rel='preload' href='https://example.test/wp-content/cache/wp-rocket/wpr-assets.css?ver=#{version}'>
      <script>var rocket_beacon_data = {"ajax_url":"https:\/\/example.test\/wp-admin\/admin-ajax.php","nonce":"#{nonce}","url":"https://example.test","is_mobile":false,"width_threshold":1600,"height_threshold":700,"delay":500,"debug":false,"status":[]}</script>
      <script data-name="wpr-wpr-beacon" src='https://example.test/wp-content/plugins/wp-rocket/assets/js/wpr-beacon.min.js' async></script>
      </head>
      <body>
      <!-- This website is like a Rocket, isn't it? Performance optimized by WP Rocket. -->
      </body>
      </html>
    HTML
  end

  describe '#run_host' do
    it 'reports a vulnerability for versions inside the affected range with an available nonce' do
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

    it 'does not record a vulnerability when no guest beacon nonce is published' do
      html = vulnerable_homepage.gsub('"nonce":"a1b2c3d4e5f6",', '')
      allow(mod).to receive(:send_request_cgi).and_return(homepage_response(html))

      expect(mod).not_to receive(:report_vuln)
      expect(mod).to receive(:report_note).with(hash_including(type: 'wp-rocket.version'))
      expect(mod).to receive(:report_note).with(hash_including(type: 'wp-rocket.likely-vulnerable'))

      mod.run_host('192.0.2.55')
    end

    it 'does not report a vulnerability for patched versions' do
      allow(mod).to receive(:send_request_cgi).and_return(homepage_response(vulnerable_homepage('3.24.2')))

      expect(mod).not_to receive(:report_vuln)

      mod.run_host('192.0.2.55')
    end

    it 'does not report a vulnerability for versions below the vendor-affected range' do
      allow(mod).to receive(:send_request_cgi).and_return(homepage_response(vulnerable_homepage('3.14.5')))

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
      # No dotted version in HTML; the readme.txt fallback returns no Stable tag either.
      allow(mod).to receive(:send_request_cgi).and_return(
        homepage_response("=== WP Rocket ===\nSome notes without a stable tag.\n")
      )
      html = "<link rel='stylesheet' href='https://example.test/wp-content/plugins/wp-rocket/assets/css/critical.css?ver=1795453635'"
      expect(mod.send(:wp_rocket_version, html)).to be_nil
    end

    it 'extracts the version from wp-rocket asset URLs' do
      expect(mod.send(:wp_rocket_version, vulnerable_homepage('3.23.9'))).to eq('3.23.9')
    end

    it 'extracts the version from unquoted asset URLs' do
      allow(mod).to receive(:send_request_cgi).and_return(nil)
      html = '<link rel=stylesheet href=/wp-content/plugins/wp-rocket/assets/css/critical.css?ver=3.23.9>'

      expect(mod.send(:wp_rocket_version, html)).to eq('3.23.9')
    end

    it 'ignores asset versions from similarly named plugins such as wp-rocket-addon' do
      html = "<link rel='stylesheet' href='https://example.test/wp-content/plugins/wp-rocket-addon/assets/foo.css?ver=1.0'>\n" + vulnerable_homepage('3.24.2')

      expect(mod.send(:wp_rocket_version, html)).to eq('3.24.2')
    end

    it 'falls back to the readme.txt Stable tag' do
      allow(mod).to receive(:send_request_cgi).and_return(
        homepage_response("=== WP Rocket ===\nStable tag: 3.24.1\n")
      )

      expect(mod.send(:wp_rocket_version, '<html>no assets</html>')).to eq('3.24.1')
    end

    it 'extracts the guest beacon nonce from the real beacon data format' do
      expect(mod.send(:extract_beacon_nonce, vulnerable_homepage)).to eq('a1b2c3d4e5f6')
    end

    it 'ignores generic nonce values from unrelated components' do
      html = '<script>var cfg = {"nonce":"fallback123"};</script>'
      expect(mod.send(:extract_beacon_nonce, html)).to be_nil
    end
  end

  describe 'module metadata' do
    it 'references CVE-2026-125812' do
      expect(mod.references.map(&:to_s).join).to include('CVE-2026-125812')
    end

    it 'declares the required Notes block' do
      expect(mod.notes['Stability']).to include('crash-safe')
      expect(mod.notes['SideEffects']).to include('ioc-in-logs')
      expect(mod.notes).to have_key('Reliability')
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

    it 'makes a second read-only GET request for readme.txt when the version is not in HTML' do
      html_without_version = vulnerable_homepage.gsub(/\?ver=[^'"]+/, '')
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
