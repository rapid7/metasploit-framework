## Vulnerable Application

WP Rocket (WordPress plugin by WP Media) versions **3.15 through 3.24.1** are
vulnerable to an unauthenticated path traversal (**CVE-2026-125812**, CVSS 9.8),
fixed in **3.24.2** (released 2026-11-19). Exploitation is active in the wild.

This auxiliary scanner is the read-only companion of the
`exploit/unix/webapp/wp_rocket_font_cache_traversal_rce` module. For each host
in `RHOSTS` it:

1. Detects behavioural WP Rocket fingerprints on the homepage (footer comment,
   cache asset paths, beacon script markers).
2. Determines the installed version from `?ver=` asset URLs with a
   `readme.txt` "Stable tag" fallback; cache-busting timestamps (no dots) are
   rejected so they cannot be misread as a version.
3. Extracts the public guest beacon nonce published in the
   `rocket_beacon_data` object in the homepage HTML (only WP-Rocket-specific
   locations are used; generic `nonce` JSON pairs from other components are
   ignored).

A host is reported with `report_vuln` when the detected version lies inside
3.15 - 3.24.1. Patched versions (>= 3.24.2) and versions predating the
vendor-affected range (< 3.15) are reported as not vulnerable. The beacon
nonce is stored as loot.

Note: the actual exploit chain additionally requires the **Auto Preload
Fonts** and **Host Fonts Locally** options to be enabled; these server-side
settings cannot be confirmed remotely. A "vulnerable" report from this probe
should be confirmed with a validated run of the exploit module against an
authorized target.

## Verification Steps

1. Start `msfconsole`.
2. `use auxiliary/scanner/http/wp_rocket_beacon_probe`
3. `set RHOSTS <targets>`
4. `set TARGETURI <wp-base-path>`
5. `run`

## Options

### TARGETURI
Base path of the WordPress installation. Default `/`.

## Scenarios

### WordPress with WP Rocket 3.24.1

```
[+] 192.0.2.55:80    - WP Rocket detected (html_comment, plugin_path_refs, beacon_data, beacon_script, version 3.24.1)
[+] 192.0.2.55:80    - guest beacon nonce is published in the homepage HTML (required by the exploit module)
[+] 192.0.2.55:80    - VULNERABLE (version in 3.15 - 3.24.1, guest nonce available) - run the wp_rocket_font_cache_traversal_rce exploit module against an authorized target
```

### WordPress with WP Rocket 3.24.2 (patched)

```
[+] 192.0.2.56:80    - WP Rocket detected (html_comment, plugin_path_refs, beacon_data, version 3.24.2)
[*] 192.0.2.56:80    - WP Rocket 3.24.2 is patched (>= 3.24.2) for CVE-2026-125812
```
