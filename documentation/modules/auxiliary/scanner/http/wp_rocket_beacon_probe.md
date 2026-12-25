## Vulnerable Application

WP Rocket (WordPress plugin by WP Media) versions **3.15 through 3.24.1** are
vulnerable to an unauthenticated path traversal (**CVE-2026-125812**, CVSS 9.8),
fixed in **3.24.2** (released 2026-11-19). Exploitation is active in the wild.

This auxiliary scanner is the read-only companion of the
`exploit/unix/webapp/wp_rocket_font_cache_traversal_rce` module. For each host
in `RHOSTS` it:

1. Detects behavioural WP Rocket fingerprints on the homepage (footer comment,
   cache asset paths, beacon script markers).
2. Determines the installed version from `?ver=` asset URLs on genuine WP
   Rocket plugin paths (similarly named plugins such as `wp-rocket-addon` are
   ignored, and quoted and unquoted `href` values both match) with a
   `readme.txt` "Stable tag" fallback; cache-busting timestamps (no dots) are
   rejected so they cannot be misread as a version.
3. Extracts the public guest beacon nonce published in the
   `rocket_beacon_data` object in the homepage HTML (only WP-Rocket-specific
   locations are used; generic `nonce` JSON pairs from other components are
   ignored).

A vulnerability is recorded with `report_vuln` only when both preconditions
are observed: the version lies inside 3.15 - 3.24.1 **and** the guest beacon
nonce is published. When the version is affected but no nonce is published the
probe only prints a `LIKELY VULNERABLE` verdict and records a note (the
exploit chain needs the nonce). Patched versions (>= 3.24.2) and versions
predating the vendor-affected range (< 3.15) are reported as not vulnerable.
The beacon nonce is stored as loot.

Note: the actual exploit chain additionally requires the **Auto Preload
Fonts** and **Host Fonts Locally** options to be enabled; these server-side
settings cannot be confirmed remotely. A "vulnerable" report from this probe
should be confirmed with a validated run of the exploit module against an
authorized target.

### Setting up a test environment

Any WordPress installation with WP Rocket active can serve as a target; the
probe only issues read-only GET requests against the homepage and the
plugin's `readme.txt`.

1. Install WordPress (any recent PHP 8 + Apache/Nginx stack) and the WP
   Rocket version under test (`wp-media/wp-rocket` GitHub tags: `v3.24.1`
   for an affected version, `v3.24.2` for a patched one).
2. Load the site once in an uncached browser session so the homepage carries
   the WP Rocket footer comment and, with an active licence, the inline
   `rocket_beacon_data` script publishing the guest nonce.
3. Keep the default WP Rocket asset URLs in the HTML so `?ver=x.y.z`
   fingerprinting works, or leave the plugin `readme.txt` readable for the
   "Stable tag" fallback.

For quick offline verification, the scenarios below were produced against a
small local harness that serves the three homepage shapes covered by the
module specs: an affected version with a published nonce, a patched version,
and an affected version without a published nonce.

## Verification Steps

1. Start `msfconsole`.
2. `use auxiliary/scanner/http/wp_rocket_beacon_probe`
3. `set RHOSTS <targets>`
4. `set TARGETURI <wp-base-path>`
5. `run`

Expected outcome per host:

- **VULNERABLE** - WP Rocket 3.15 - 3.24.1 detected and the guest beacon
  nonce is published: the nonce is stored as loot and a `report_vuln` record
  is created (first scenario below).
- **LIKELY VULNERABLE** - version in the affected range but no nonce
  published: a `wp-rocket.likely-vulnerable` note is recorded instead of a
  `report_vuln`, because the exploit chain cannot start without the nonce
  (third scenario below).
- **Patched (>= 3.24.2) / predates the affected range (< 3.15)** -
  informational status only, no vulnerability record (second scenario below).
- **No WP Rocket fingerprints** - the host is skipped.

## Options

### TARGETURI
Base path of the WordPress installation. Default `/`.

## Scenarios

Output from a verification run against a local harness that simulates the
WP Rocket homepage output for each version (authorized lab; read-only GET
requests only).

### WordPress with WP Rocket 3.24.1 and a published beacon nonce

```
msf6 > use auxiliary/scanner/http/wp_rocket_beacon_probe
msf6 auxiliary(scanner/http/wp_rocket_beacon_probe) > set RHOSTS 127.0.0.1
RHOSTS => 127.0.0.1
msf6 auxiliary(scanner/http/wp_rocket_beacon_probe) > set RPORT 8090
RPORT => 8090
msf6 auxiliary(scanner/http/wp_rocket_beacon_probe) > run

[+] 127.0.0.1: WP Rocket detected (html_comment, plugin_path_refs, beacon_data, beacon_script, html_cache_refs, version 3.24.1)
[+] 127.0.0.1: guest beacon nonce is published in the homepage HTML (required by the exploit module)
[+] 127.0.0.1: VULNERABLE (version in 3.15 - 3.24.1, guest nonce available) - run the wp_rocket_font_cache_traversal_rce exploit module against an authorized target
[*] Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
```

### WordPress with WP Rocket 3.24.2 (patched)

```
msf6 auxiliary(scanner/http/wp_rocket_beacon_probe) > set RPORT 8091
RPORT => 8091
msf6 auxiliary(scanner/http/wp_rocket_beacon_probe) > run

[+] 127.0.0.1: WP Rocket detected (html_comment, plugin_path_refs, beacon_data, beacon_script, html_cache_refs, version 3.24.2)
[+] 127.0.0.1: guest beacon nonce is published in the homepage HTML (required by the exploit module)
[*] 127.0.0.1: WP Rocket 3.24.2 is patched (>= 3.24.2) for CVE-2026-125812
[*] Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
```

### WordPress with WP Rocket 3.24.1 but no published beacon nonce

```
msf6 auxiliary(scanner/http/wp_rocket_beacon_probe) > set RPORT 8092
RPORT => 8092
msf6 auxiliary(scanner/http/wp_rocket_beacon_probe) > run

[+] 127.0.0.1: WP Rocket detected (html_comment, plugin_path_refs, beacon_data, beacon_script, html_cache_refs, version 3.24.1)
[*] 127.0.0.1: no guest beacon nonce found - beacon gating or a WAF may be in place
[+] 127.0.0.1: LIKELY VULNERABLE (version in 3.15 - 3.24.1, nonce not found) - run the wp_rocket_font_cache_traversal_rce exploit module against an authorized target
[*] Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
```

In the last scenario no `report_vuln` is recorded (a note is stored instead),
because the exploit chain cannot start without the guest beacon nonce.
