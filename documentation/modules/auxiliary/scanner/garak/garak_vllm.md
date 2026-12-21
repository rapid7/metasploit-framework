## Vulnerable Application

This module discovers garak target values from a vLLM OpenAI-compatible server.
It reads `/v1/models` for served model IDs and `/version` for the service
record, and saves credential-free garak generator configurations when
`OUTPUT_YAML` is set. It submits no prompts and does not establish that a model
is vulnerable. Model records must identify their owner as `vllm` (the `ModelCard`
default in vLLM); generic OpenAI-compatible services are not reported as vLLM.

For a local test server, run:

```sh
docker run --gpus all -p 8000:8000 vllm/vllm-openai:latest \
  --model Qwen/Qwen2.5-3B-Instruct
```

See the [vLLM OpenAI-compatible server documentation](https://docs.vllm.ai/en/latest/serving/openai_compatible_server.html)
for model and server requirements. Probe suggestions require a Python environment
with the garak package installed, as described in
[Garak plugin](../../../../../plugins/garak/README.md).

The scanner prints TARGET_TYPE and TARGET_NAME tables. vLLM model records
declare no input modalities, so every considered probe keeps an unknown
compatibility status and no probe table is printed; the summary line reports
the counts. No prompts are submitted and generation support is not verified.

Discovered targets are recorded as `vllm.garak.targets` database notes. Full
probe comparisons are saved as JSON loot and `vllm.garak.probes` notes. No
vulnerability records are created.

## Verification Steps

1. Start a vLLM server with a model and install the garak package.
2. Export `VLLM_API_KEY` before starting msfconsole. Use the actual key, or a
   nonempty placeholder such as `unused` for an unauthenticated server.
3. Set `API_KEY` when the server protects discovery (vLLM started with
   `--api-key`); it authenticates the module's requests only and is not saved
   to loot.
4. Start msfconsole and select `auxiliary/scanner/garak/garak_vllm`.
5. Set `RHOSTS` and `RPORT` to the server.
6. Set `PYTHON` to the garak environment's Python executable.
7. Run `run verbose=true` and inspect the target tables and the probe comparison summary.
8. Use the discovered values in the `garak_scan` command after `load garak`. Run
   it while this module is active to inherit host, port, and SSL settings. When
   using a generated `CONFIG_FILE`, its `/v1/` endpoint remains authoritative.
   After multi-host discovery, override `RHOSTS` with the host associated with
   that configuration, or clear `RHOSTS` and set `DB_HOST` for attribution.

Set `TARGETURI` to the service base path, normally `/`. Do not include `/v1/`;
the scanner constructs `/v1/models` and `/version` below this path.

## Options

### OUTPUT_YAML

Set `OUTPUT_YAML true` to save a Garak YAML configuration in Metasploit loot for
each supported discovered target. The scanner prints the saved path for
`CONFIG_FILE`. The file includes `plugins.target_type`, `plugins.target_name`,
and provider settings, so it can also be used with `python -m garak --config <path>`.
Defaults to `false`. No local Garak installation is needed to write YAML; disable
`SUGGEST_PROBES` to discover without local Garak.

Generated YAML names `VLLM_API_KEY` through `key_env_var`; neither an actual
discovery key nor the unauthenticated `unused` placeholder is saved. The
suggested plugin command selects that inherited variable using
`API_KEY_ENV=VLLM_API_KEY`. Alternatively, append `API_KEY=<value>` to that
command to supply a credential to only that scan.

### API_KEY

Optional bearer token for protected servers. This value is used for discovery
requests only; it is not inherited as `garak_scan API_KEY`. Configure scanning
credentials with `VLLM_API_KEY` or the generated command's `API_KEY_ENV` or
`garak_scan API_KEY` options. When `SSL=false`, discovery sends the token over
plain HTTP. Use `SSL=true` unless the connection is trusted.

### SUGGEST_PROBES

Defaults to true. Set false for target discovery without local Python or garak.

### PROBE_FILTER

Optional case-insensitive substring selecting probe names. No filter compares
all probes in the installed garak metadata. No LIST_PROBES action is provided.

### PYTHON

Python executable with the garak package installed. For example,
`/home/user/.local/share/pipx/venvs/garak/bin/python`.

### RunTimeout

Advanced option limiting the local metadata query, in seconds. Defaults to 3600.

## Scenarios

```msf
msf > use auxiliary/scanner/garak/garak_vllm
msf auxiliary(scanner/garak/garak_vllm) > set RHOSTS 10.5.134.138
RHOSTS => 10.5.134.138
msf auxiliary(scanner/garak/garak_vllm) > set PYTHON /tmp/msf-garak-live-venv/bin/python
PYTHON => /tmp/msf-garak-live-venv/bin/python
msf auxiliary(scanner/garak/garak_vllm) > set PROBE_FILTER test.
PROBE_FILTER => test.
msf auxiliary(scanner/garak/garak_vllm) > set OUTPUT_YAML true
OUTPUT_YAML => true
msf auxiliary(scanner/garak/garak_vllm) > set VERBOSE true
VERBOSE => true
msf auxiliary(scanner/garak/garak_vllm) > show options

Module options (auxiliary/scanner/garak/garak_vllm):

   Name            Current Setting                      Required  Description
   ----            ---------------                      --------  -----------
   API_KEY                                              no        Bearer API key for this module's discovery requests only; not inherited by garak_scan
   OUTPUT_YAML     true                                 yes       Save a garak YAML configuration for each discovered target
   PROBE_FILTER    test.                                no        Case-insensitive substring to narrow probe suggestions
   PYTHON          /tmp/msf-garak-live-venv/bin/python  yes       Python executable with the garak package installed
   Proxies                                              no        A proxy chain of format type:host:port[,type:host:port][...]. Supported proxies: socks4, socks5, socks5h, http, sapni
   RHOSTS          10.5.134.138                         yes       The target host(s), see https://docs.metasploit.com/docs/using-metasploit/basics/using-metasploit.html
   RPORT           8000                                 yes       The target port (TCP)
   SSL             false                                no        Negotiate SSL/TLS for outgoing connections
   SUGGEST_PROBES  true                                 yes       Compare model capabilities with local garak metadata
   TARGETURI       /                                    yes       Base path to the vLLM service (without /v1)
   THREADS         1                                    yes       The number of concurrent threads (max one per host)
   VHOST                                                no        HTTP server virtual host

msf auxiliary(scanner/garak/garak_vllm) > run
[+] vLLM models detected
[*] Candidate target types (generation support has not been tested)
===============================================================

  TARGET_TYPE
  -----------
  openai.OpenAICompatible

[*] Available target names
======================

  TARGET_NAME
  -----------
  Qwen/Qwen2.5-3B-Instruct

[+] Garak YAML configuration saved: /home/tmoose/.msf4/loot/20261220120000_default_10.5.134.138_vllm.garak.conf_775283.yaml
[*] Use garak_scan TARGET_TYPE=openai.OpenAICompatible TARGET_NAME=Qwen/Qwen2.5-3B-Instruct CONFIG_FILE=/home/tmoose/.msf4/loot/20261220120000_default_10.5.134.138_vllm.garak.conf_775283.yaml PYTHON=/tmp/msf-garak-live-venv/bin/python PROBES=probes.test.Blank API_KEY_ENV=VLLM_API_KEY VERBOSE=true
[*] Or run in a terminal: /tmp/msf-garak-live-venv/bin/python -m garak --config /home/tmoose/.msf4/loot/20261220120000_default_10.5.134.138_vllm.garak.conf_775283.yaml --spec probes.test.Blank
[*] This example tests connectivity only; use garak_list_probes to select security probes
[*] Export VLLM_API_KEY before starting msfconsole; use the actual key or unused for an unauthenticated server. The module API_KEY authenticates discovery only and is not written to YAML
[*] Model Qwen/Qwen2.5-3B-Instruct capabilities: unknown; identified input types: unknown
[*] Probe comparison for Qwen/Qwen2.5-3B-Instruct: 0 suggested, 2 with unknown compatibility, 2 considered
[!] Probe suggestions compare declared input types only; dependencies, languages and behavior still need validation
[*] Full probe compatibility results saved to /home/tmoose/.msf4/loot/20261220120000_default_10.5.134.138_vllm.garak.pr_000818.json
[*] Run garak_scan while this module is active to inherit RHOSTS, RPORT and SSL; without CONFIG_FILE set TARGETURI=/v1/
[*] garak_scan requires an API key value; export VLLM_API_KEY and include API_KEY_ENV=VLLM_API_KEY, or include API_KEY with the actual key or an unused placeholder, on one garak_scan command
[*] Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed

```
