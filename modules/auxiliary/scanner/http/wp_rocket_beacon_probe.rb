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
  # First release listed as affected in the vendor security advisory.
  FIRST_AFFECTED_VERSION = '3.15'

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
          WP Rocket and reports whether the version preconditions for
          CVE-2026-125812 (unauthenticated path traversal to arbitrary file
          write / RCE, vendor-affected range 3.15 - 3.24.1, patched in
          WP Rocket 3.24.2) are met.

          For each RHOSTS entry the probe:
          1. Detects behavioural WP Rocket fingerprints on the homepage
          (footer comment, cache asset paths, beacon script markers).
          2. Determines the installed version from ?ver= asset URLs on
          genuine WP Rocket plugin paths (similarly named plugins such
          as wp-rocket-addon are ignored), with a wp-rocket readme.txt
          "Stable tag" fallback; cache-busting timestamps are rejected.
          3. Extracts the public guest beacon nonce published in the
          rocket_beacon_data object in the homepage HTML.

          A vulnerability is recorded with report_vuln only when BOTH
          preconditions are observed: a WP Rocket version inside
          3.15 - 3.24.1 and a published guest beacon nonce. When the
          version is affected but no nonce is published, the probe only
          prints a likely-vulnerable verdict and records a note. The
          beacon nonce is stored as loot. The probe sends read-only GET
          requests only.

          Note: the actual exploit chain additionally requires the Auto
          Preload Fonts and Host Fonts Locally options to be enabled;
          these server-side settings cannot be confirmed remotely, so a
          "vulnerable" report from this probe still needs a validated
          run of the wp_rocket_font_cache_traversal_rce exploit module
          against an authorized target.
        },
        'License' => MSF_LICENSE,
        'Author' => [
          'Majid Mousavian Nezhadsadeghi' # Metasploit module
        ],
        'References' => [
          ['CVE', '2026-125812'],
          ['URL', 'https://wp-rocket.me/docs/wp-rocket-security-advisory-and-mitigation-steps-for-cve-2026-125812'],
          ['URL', 'https://patchstack.com/articles/critical-wp-rocket-rce-cve-2026-125812-under-active-attack'],
          ['GHSA', 'GHSA-hgwq-x88p-q8gj']
        ],
        'DisclosureDate' => '2026-11-23',
        'Notes' => {
          'Stability' => [CRASH_SAFE],
          'SideEffects' => [IOC_IN_LOGS],
          # A read-only probe creates no sessions, so no reliability
          # guarantee applies; the key is present as the module Notes
          # contract requires.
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
      print_good("#{ip}: guest beacon nonce is published in the homepage HTML (required by the exploit module)")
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

      detected = Rex::Version.new(version)
      if detected >= Rex::Version.new(PATCHED_VERSION)
        print_status("#{ip}: WP Rocket #{version} is patched (>= #{PATCHED_VERSION}) for CVE-2026-125812")
      elsif detected < Rex::Version.new(FIRST_AFFECTED_VERSION)
        print_status("#{ip}: WP Rocket #{version} predates the vendor-affected range (#{FIRST_AFFECTED_VERSION} - 3.24.1)")
      else
        verdict = nonce ? 'VULNERABLE (version in 3.15 - 3.24.1, guest nonce available)' : 'LIKELY VULNERABLE (version in 3.15 - 3.24.1, nonce not found)'
        print_good("#{ip}: #{verdict} - run the wp_rocket_font_cache_traversal_rce exploit module against an authorized target")
        if nonce
          report_vuln(
            host: ip,
            name: 'WP Rocket preload_fonts Unauthenticated Path Traversal RCE',
            info: "WP Rocket #{version} with CVE-2026-125812 preconditions (#{verdict})",
            refs: ['CVE-2026-125812']
          )
        else
          report_note(
            host: ip,
            type: 'wp-rocket.likely-vulnerable',
            data: "WP Rocket #{version} is in the CVE-2026-125812 affected range but no guest beacon nonce was published",
            update: :unique_data
          )
        end
      end
    else
      print_status("#{ip}: version could not be fingerprinted - manual verification required")
    end
  end

  private

  # Behavioural WP Rocket fingerprints (footer comment, cache paths,
  # beacon script markers), kept identical to
  # exploits/unix/webapp/wp_rocket_font_cache_traversal_rce.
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

  # Version from ?ver=x.y.z on genuine WP Rocket asset URLs - the
  # plugin directory or the plugin's own cache directory only, so a
  # similarly named plugin such as wp-rocket-addon cannot supply the
  # version - with a readme.txt "Stable tag" fallback. Dotted versions
  # only: cache-busting timestamps (no dots) are rejected. The pattern
  # matches the plugin path directly with no leading quote anchor (which
  # would miss unquoted href values), and the path segment stops at
  # quotes, whitespace and tag closes.
  def wp_rocket_version(html)
    if (m = html.match(%r{/wp-content/(?:plugins|cache)/wp-rocket/[^'"\s>]+\?ver=(#{VERSION_REGEX})}i))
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

  # `var rocket_beacon_data = {json}</script>` - no trailing semicolon in
  # the real plugin output; the JSON is flat so the non-greedy capture to
  # the first closing brace is sufficient.
  def parse_beacon_data(html)
    html = html.to_s
    return nil if html.empty?

    if (m = html.match(/rocket_beacon_data\s*=\s*(\{.*?\})/m))
      begin
        data = JSON.parse(m[1])
        return data if data.is_a?(Hash)
      rescue JSON::ParserError
        # fall through
      end
    end

    nil
  end

  # WP-Rocket-specific nonce extraction only: the rocket_beacon_data
  # object first, then a rocket_beacon_nonce attribute/variable. A
  # generic "nonce" JSON pair from unrelated components must not be
  # returned as a WP Rocket nonce.
  def extract_beacon_nonce(html)
    data = parse_beacon_data(html)
    if data && data['nonce'].is_a?(String) && !data['nonce'].empty?
      return data['nonce']
    end

    html = html.to_s
    if (m = html.match(/rocket_beacon_nonce["']?\s*[:=]\s*["']([^"']+)["']/i))
      return m[1]
    end

    nil
  end

end
