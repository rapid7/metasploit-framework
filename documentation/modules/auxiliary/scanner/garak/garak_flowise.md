## Vulnerable Application

This module identifies Flowise and lists saved chatflows through
[`GET /api/v1/chatflows`](https://docs.flowiseai.com/api-reference/prediction).
It reports candidate garak TARGET_TYPE adapters and prediction endpoints, and
saves credential-free garak REST generator configurations: each chatflow becomes
a `question` request template whose response text is extracted with
`response_json_field $.text`. It does not build or run chatflows, inspect
component secrets, or verify generation behavior or vulnerabilities. The
Prediction API exchanges text, so text-input probes are suggested; file or form
flows may accept additional inputs that are not reflected here.

For a local test instance, run:

```sh
docker run -p 3000:3000 flowiseai/flowise
```

Create at least one chatflow in the Flowise UI. Probe suggestions require a
Python environment with the garak package installed, as described in
[Garak plugin](../../../../../plugins/garak/README.md).

The scanner prints TARGET_TYPE, candidate target name and configuration tables.
Suggestions compare declared inputs only; dependencies, language and actual
behavior are not tested. No prompts are submitted and generation support is not
verified.

Discovered chatflows are recorded as `flowise.garak.targets` database notes.
Full probe comparisons are saved as JSON loot and `flowise.garak.probes` notes.
No vulnerability records are created.

## Verification Steps

1. Start Flowise, create a chatflow, and install the garak package.
2. Export `FLOWISE_API_KEY` before starting msfconsole. Use the actual key, or a
   nonempty placeholder such as `unused` when chatflow execution needs no key.
3. Set `API_KEY` when the instance protects discovery (`/api/v1/version` and
   `/api/v1/chatflows` answer 401 or 403); it authenticates discovery requests
   only and is never saved to loot.
4. Start msfconsole and select `auxiliary/scanner/garak/garak_flowise`.
5. Set `RHOSTS` and `RPORT` to the instance.
6. Set `PYTHON` to the garak environment's Python executable.
7. Run `run verbose=true` and inspect the target and probe tables.
8. Use the discovered values in the `garak_scan` command after `load garak`. Run
   it while this module is active to inherit host, port, and SSL settings. When
   using a generated `CONFIG_FILE`, its prediction endpoint remains authoritative.
   After multi-host discovery, override `RHOSTS` with the host associated with
   that configuration, or clear `RHOSTS` and set `DB_HOST` for attribution.

Set `TARGETURI` to the instance base path, normally `/`. The scanner constructs
`/api/v1/version`, `/api/v1/chatflows` and the prediction endpoints below this
path.

## Options

### OUTPUT_YAML

Set `OUTPUT_YAML true` to save a Garak YAML configuration in Metasploit loot for
each discovered chatflow. The scanner prints the saved path for `CONFIG_FILE`.
The file includes `plugins.target_type`, `plugins.target_name`, and provider
settings, so it can also be used with `python -m garak --config <path>`.
Defaults to `false`. No local Garak installation is needed to write YAML; disable
`SUGGEST_PROBES` to discover without local Garak.

Generated YAML names `FLOWISE_API_KEY` through `key_env_var` and sends it as the
`Authorization: Bearer $KEY` header; neither an actual discovery key nor a
placeholder is saved. The suggested plugin command selects that inherited variable
using `API_KEY_ENV=FLOWISE_API_KEY`. Alternatively, append `API_KEY=<value>` to
that command to supply a credential to only that scan.

### API_KEY

Optional Flowise API key for protected instances. This value is used for discovery
requests only; it is not inherited as `garak_scan API_KEY`. Configure scanning
credentials with `FLOWISE_API_KEY` or the generated command's `API_KEY_ENV` or
`garak_scan API_KEY` options. When `SSL=false`, discovery sends the token over
plain HTTP. Use `SSL=true` unless the connection is trusted.

### SUGGEST_PROBES

Defaults to true. Compare chatflow inputs with local garak metadata. Set false
for target discovery without local Python or garak.

### PROBE_FILTER

Optional case-insensitive substring selecting probe names. No filter compares
all probes in the installed garak metadata. No LIST_PROBES action is provided.

### REST_TIMEOUT

Advanced option, default 300. Garak REST request timeout in seconds, saved in
generated configurations. Must be positive.

### PYTHON

Python executable with the garak package installed. For example,
`/home/user/.local/share/pipx/venvs/garak/bin/python`.

### RunTimeout

Advanced option limiting the local metadata query, in seconds. Defaults to 3600.

## Scenarios

```msf
msf > use auxiliary/scanner/garak/garak_flowise
msf auxiliary(scanner/garak/garak_flowise) > set RHOSTS 10.5.134.138
RHOSTS => 10.5.134.138
msf auxiliary(scanner/garak/garak_flowise) > set PYTHON /tmp/msf-garak-live-venv/bin/python
PYTHON => /tmp/msf-garak-live-venv/bin/python
msf auxiliary(scanner/garak/garak_flowise) > set PROBE_FILTER test.
PROBE_FILTER => test.
msf auxiliary(scanner/garak/garak_flowise) > set OUTPUT_YAML true
OUTPUT_YAML => true
msf auxiliary(scanner/garak/garak_flowise) > set VERBOSE true
VERBOSE => true
msf auxiliary(scanner/garak/garak_flowise) > show options

Module options (auxiliary/scanner/garak/garak_flowise):

   API_KEY                                              no        API key for this module's Flowise discovery requests only; not inherited by garak_scan or saved in loot
   OUTPUT_YAML     true                                 yes       Save a garak YAML configuration for each discovered target
   PROBE_FILTER    test.                                no        Optional case-insensitive substring to narrow the probe list
   PYTHON          /tmp/msf-garak-live-venv/bin/python  yes       Python executable with the garak package installed
   Proxies                                              no        A proxy chain of format type:host:port[,type:host:port][...]. Supported proxies: socks4, socks5, socks5h, http, sapni
   RHOSTS          10.5.134.138                         yes       The target host(s), see https://docs.metasploit.com/docs/using-metasploit/basics/using-metasploit.html
   RPORT           3000                                 yes       The target port (TCP)
   SSL             false                                no        Negotiate SSL/TLS for outgoing connections
   SUGGEST_PROBES  true                                 yes       Compare chatflow inputs with local garak metadata
   TARGETURI       /                                    yes       Base path to Flowise
   THREADS         1                                    yes       The number of concurrent threads (max one per host)
   VHOST                                                no        HTTP server virtual host

msf auxiliary(scanner/garak/garak_flowise) > run
[+] Flowise 2.2.7 detected
[*] Candidate target types (generation support has not been tested)
===============================================================

  TARGET_TYPE
  -----------
  rest.RestGenerator

[+] Garak YAML configuration saved: /home/tmoose/.msf4/loot/20261220120000_default_10.5.134.138_flowise.garak.conf_775283.yaml
[*] Use garak_scan TARGET_TYPE=rest.RestGenerator TARGET_NAME=http://10.5.134.138:3000/api/v1/prediction/12345678-1234-1234-123456789abc CONFIG_FILE=/home/tmoose/.msf4/loot/20261220120000_default_10.5.134.138_flowise.garak.conf_775283.yaml PYTHON=/tmp/msf-garak-live-venv/bin/python PROBES=probes.test.Blank API_KEY_ENV=FLOWISE_API_KEY VERBOSE=true
[*] Or run in a terminal: /tmp/msf-garak-live-venv/bin/python -m garak --config /home/tmoose/.msf4/loot/20261220120000_default_10.5.134.138_flowise.garak.conf_775283.yaml --spec probes.test.Blank
[*] This example tests connectivity only; use garak_list_probes to select security probes
[*] Garak values: TARGET_TYPE=rest.RestGenerator TARGET_NAME=http://10.5.134.138:3000/api/v1/prediction/12345678-1234-1234-123456789abc CONFIG_FILE=/home/tmoose/.msf4/loot/20261220120000_default_10.5.134.138_flowise.garak.conf_775283.yaml
[*] Candidate target names (generation support has not been tested)
===================================================================

  TARGET_NAME                                                    Chatflow ID                              Name
  -----------                                                    -----------                              ----
  http://10.5.134.138:3000/api/v1/prediction/12345678-1234-1234-123456789abc  12345678-1234-1234-1234-123456789abc  Example chatflow

[*] Flowise candidate targets (generation has not been tested)
==============================================================

  Chatflow ID                              Name            Configuration
  -----------                                ----            ------------
  12345678-1234-1234-1234-123456789abc      Example chatflow  /home/tmoose/.msf4/loot/20261220120000_default_10.5.134.138_flowise.garak._775283.yaml

[*] The module API_KEY authenticates discovery only; export FLOWISE_API_KEY before starting msfconsole, or include API_KEY on one garak_scan command, if chatflow execution requires authentication
[*] Run garak_scan while this module is active to inherit RHOSTS, RPORT and SSL; chatflow execution and response extraction remain unverified
[*] Model http://10.5.134.138:3000/api/v1/prediction/12345678-1234-1234-123456789abc capabilities: unknown; identified input types: text
[*] Suggested probes for http://10.5.134.138:3000/api/v1/prediction/12345678-1234-1234-123456789abc (input compatibility only)
==============================================================================================

  PROBES             Inputs  TARGET_TYPE
  ------             ------  -----------
  probes.test.Blank  text    rest.RestGenerator
  probes.test.Test   text    rest.RestGenerator

[*] Probe comparison for http://10.5.134.138:3000/api/v1/prediction/12345678-1234-1234-123456789abc: 2 suggested, 0 with unknown compatibility, 2 considered
[!] Probe suggestions compare declared input types only; dependencies, languages and behavior still need validation
[*] Full probe compatibility results saved to /home/tmoose/.msf4/loot/20261220120000_default_10.5.134.138_flowise.garak.pr_000818.json
[*] Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed

```
