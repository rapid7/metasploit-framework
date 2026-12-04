##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
##

#
# WP Rocket guest beacon probe for CVE-2026-125812.
#
# Module author: Majid Mousavian Nezhadsadeghi
#

class MetasploitModule < Msf::Auxiliary

  include Msf::Exploit::Remote::HttpClient
  include Msf::Auxiliary::Scanner
  include Msf::Auxiliary::Report

  PATCHED_VERSION = '3.24.2'

  # WP Rocket releases use dotted version numbers (x.y or x.y.z...).
  # Cache-busting timestamps such as ?ver=1795453635 contain no dots,
  # so requiring at least one dotted component filters them out and
  # prevents the module from mis-reading a timestamp as a version.
  VERSION_REGEX = '[0-9]+\.[0-9]+(?:\.[0-9]+)*'

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'WP Rocket Guest Beacon Probe (CVE-2026-125812)',
        'Description' => %q{
          This auxiliary module fingerprints WordPress installations running
          WP Rocket and reports whether the preconditions for CVE-2026-125812
          (unauthenticated path traversal to arbitrary file write / RCE,
          patched in WP Rocket 3.24.2) are met.

          For each RHOSTS entry the probe:
          1. Detects behavioural WP Rocket fingerprints on the homepage
          (footer comment, cache asset paths, beacon script markers).
          2. Determines the installed version from ?ver= asset URLs with
          a wp-rocket readme.txt "Stable tag" fallback.
          3. Extracts the public guest beacon nonce published as
          rocket_beacon_data in the homepage HTML.

          A host is reported vulnerable when WP Rocket < 3.24.2 is detected
          and the guest beacon nonce is available. Results are recorded with
          report_vuln / report_note and the beacon nonce is stored as loot.
          The probe sends read-only GET requests only.
        },
        'License' => MSF_LICENSE,
        'Author' => [
          'Majid Mousavian Nezhadsadeghi' # Metasploit module
        ],
        'References' => [
          ['CVE', '2026-125812'],
          ['URL', 'https://wp-rocket.me/docs/wp-rocket-security-advisory-and-mitigation-steps-for-cve-2026-125812'],
          ['URL', 'https://patchstack.com/articles/critical-wp-rocket-rce-cve-2026-125812-under-active-attack']
        ],
        'DisclosureDate' => '2026-11-23',
        'Notes' => {
          'Stability' => [CRASH_SAFE],
          'SideEffects' => [IOC_IN_LOGS],
          'Reliability' => []
        }
      )
    )

    register_options(
      [
        OptString.new('TARGETURI', [true, 'The base path to the WordPress installation', '/'])
      ]
    )
  end

  def run_host(ip)
    res = send_request_cgi(
      'uri' => normalize_uri(target_uri.path),
      'method' => 'GET'
    )

    unless res && res.code == 200
      print_status("#{ip}: no usable homepage reply (#{res ? "HTTP #{res.code}" : 'no reply'})")
      return
    end

    html = res.body.to_s
    signals = wp_rocket_signals(html)

    if signals.empty?
      print_status("#{ip}: WP Rocket fingerprints not found - skipping")
      return
    end

    version = wp_rocket_version(html)
    nonce = extract_beacon_nonce(html)

    print_good("#{ip}: WP Rocket detected (#{signals.join(', ')}#{version ? ", version #{version}" : ''})")

    if nonce
      print_good("#{ip}: guest beacon nonce is published (rocket_beacon endpoint accepts guest reports)")
      store_loot(
        'wp-rocket.beacon.nonce', 'text/plain', ip,
        nonce, 'rocket_beacon_nonce.txt', 'WP Rocket guest beacon nonce'
      )
    else
      print_status("#{ip}: no guest beacon nonce found - beacon gating or a WAF may be in place")
    end

    if version && Rex::Version.correct?(version)
      report_note(
        host: ip,
        type: 'wp-rocket.version',
        data: version,
        update: :unique_data
      )

      if Rex::Version.new(version) < Rex::Version.new(PATCHED_VERSION)
        verdict = nonce ? 'VULNERABLE (version < 3.24.2, guest nonce available)' : 'LIKELY VULNERABLE (version < 3.24.2, nonce not found)'
        print_good("#{ip}: #{verdict} - run the wp_rocket_font_cache_traversal_rce exploit module against an authorized target")
        report_vuln(
          host: ip,
          name: 'WP Rocket preload_fonts Unauthenticated Path Traversal RCE',
          info: "WP Rocket #{version} with CVE-2026-125812 preconditions (#{verdict})",
          refs: ['CVE-2026-125812']
        )
      else
        print_status("#{ip}: WP Rocket #{version} is patched (>= #{PATCHED_VERSION}) for CVE-2026-125812")
      end
    else
      print_status("#{ip}: version could not be fingerprinted - manual verification required")
    end
  end

  private

  # Behavioural WP Rocket fingerprints (footer comment, cache paths, beacon
  # script markers) - mirrors the verified detection logic.
  def wp_rocket_signals(html)
    signals = []
    if html =~ /like a Rocket, isn't it\?|Performance optimized by WP Rocket|<!--\s*Cached by WP Rocket/i
      signals << 'html_comment'
    end
    signals << 'background_css_refs' if html =~ %r{/wp-content/cache/background-css/}i
    signals << 'minified_cache_refs' if html =~ %r{/wp-content/cache/min/}i
    signals << 'fonts_cache_refs' if html =~ %r{/wp-content/cache/(?:fonts|min/1/fonts)/}i
    signals << 'local_woff_refs' if html =~ %r{/wp-content/cache/[^"'\s>]+\.woff2?}i
    signals << 'plugin_path_refs' if html =~ %r{/wp-content/plugins/wp-rocket/}i
    signals << 'beacon_data' if html =~ /rocket_beacon_data/i
    signals << 'beacon_script' if html =~ /wpr-beacon/i
    signals << 'html_cache_refs' if html =~ %r{/wp-content/cache/wp-rocket/}i
    signals
  end

  # Version from ?ver=x.y.z on wp-rocket asset URLs, with a readme.txt
  # "Stable tag" fallback. VERSION_REGEX requires at least one dotted
  # component so cache-busting timestamps (e.g. ?ver=1795453635) are
  # rejected instead of being treated as a very recent patched version.
  def wp_rocket_version(html)
    if (m = html.match(/['"][^'"]*wp-rocket[^'"]+\?ver=(#{VERSION_REGEX})/i))
      return m[1]
    end

    res = send_request_cgi(
      'uri' => normalize_uri(target_uri.path, 'wp-content', 'plugins', 'wp-rocket', 'readme.txt'),
      'method' => 'GET'
    )
    return nil unless res && res.code == 200 && res.body.to_s.downcase.include?('wp rocket')

    if (m = res.body.to_s.match(/Stable tag:\s*(#{VERSION_REGEX})/i))
      return m[1]
    end

    nil
  end

  # Guest beacon nonce extraction (multi-strategy, mirrors the verified
  # logic): rocket_beacon_data JSON object first, then a generic quoted
  # nonce, then a rocket_beacon_nonce fallback.
  def extract_beacon_nonce(html)
    html = html.to_s
    return nil if html.empty?

    if (m = html.match(/rocket_beacon_data\s*=\s*(\{.*?\})\s*;/m))
      begin
        data = JSON.parse(m[1])
        nonce = data['nonce']
        return nonce if data.is_a?(Hash) && nonce.is_a?(String) && !nonce.empty?
      rescue JSON::ParserError
        # fall through to the next strategy
      end
    end

    if (m = html.match(/"nonce"\s*:\s*"([^"]+)"/))
      return m[1]
    end

    if (m = html.match(/rocket_beacon_nonce["']?\s*[:=]\s*["']([^"']+)["']/i))
      return m[1]
    end

    nil
  end

end
