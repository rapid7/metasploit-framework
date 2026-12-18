## Vulnerable Application

This module discovers garak target values from a vLLM server. It reads
`/v1/models` and, for display only, the `/version` banner. It submits no
prompts and does not establish that a model is vulnerable. Model records must
identify their owner as `vllm`, or as `vllm-` followed by a frontend name such
as `vllm-frontend-rs`; vLLM sets this on every model it serves; generic OpenAI-compatible services are not reported
as vLLM.

vLLM does not report the input types of a model, so this scanner does not
suggest probes. Use the TARGET_TYPE and TARGET_NAME values it reports with the
garak plugin, and choose probes with `garak_list_probes`.

For a local test server, start vLLM's OpenAI-compatible server with a small
model. With a GPU:

```sh
docker run --gpus all -p 8000:8000 vllm/vllm-openai:latest \
  --model Qwen/Qwen2.5-0.5B-Instruct
```

Without a GPU, see vLLM's
[CPU installation guide](https://docs.vllm.ai/en/latest/getting_started/installation/cpu/).
Add `--api-key <token>` to require a bearer token on `/v1/` requests. See the
[vLLM OpenAI-compatible server documentation](https://docs.vllm.ai/en/latest/serving/openai_compatible_server/)
for model and hardware requirements. Running garak needs a Python environment
with the garak package installed, as described in
[Garak plugin](../../../../../plugins/garak/README.md).

Discovered targets are recorded as `vllm.garak.targets` database notes. No
vulnerability records are created.

## Verification Steps

1. Start a vLLM server with a model.
2. Start msfconsole and select `auxiliary/scanner/garak/garak_vllm`.
3. Set `RHOSTS` and `RPORT` to the server. `RPORT` defaults to 8000.
4. If the server was started with `--api-key`, set `API_KEY` to that value.
5. Run `run verbose=true` and inspect the TARGET_TYPE and TARGET_NAME tables.
6. Set `OUTPUT_YAML true` and run again to save a garak configuration file for
   each model.
7. Export `OPENAICOMPATIBLE_API_KEY` before starting msfconsole. Use the actual
   key, or a nonempty placeholder such as `unused` for an unauthenticated server.
8. Use the discovered values in the `garak_scan` command after `load garak`. When
   using a generated `CONFIG_FILE`, garak uses the address saved in that file,
   not `TARGETURI`.

Set `TARGETURI` to the service base path, normally `/`. Do not include `/v1/`;
the scanner constructs both `/v1/models` and `/version` below this path.

## Options

### OUTPUT_YAML

Set `OUTPUT_YAML true` to save a garak YAML configuration in Metasploit loot for
each discovered model. The scanner prints the saved path for `CONFIG_FILE`. The
file includes `plugins.target_type`, `plugins.target_name`, and the server's
`/v1/` address, so it can also be used with `python -m garak --config <path>`.
Defaults to `false`. No local garak installation is needed to write YAML.

Generated YAML names `OPENAICOMPATIBLE_API_KEY` through `key_env_var`; neither an
actual discovery key nor the unauthenticated `unused` placeholder is saved. The
suggested plugin command selects that inherited variable using
`API_KEY_ENV=OPENAICOMPATIBLE_API_KEY`. Alternatively, append
`API_KEY=<value>` to that command to supply a credential to only that scan.

### API_KEY

Optional bearer token for servers started with `--api-key`. This value is used
for the `/v1/models` request only; it is not sent to `/version`, and it is not
inherited as `garak_scan API_KEY`. Configure scanning credentials with
`OPENAICOMPATIBLE_API_KEY` or the generated command's `API_KEY_ENV` or
`garak_scan API_KEY` options.
When `SSL=false`, discovery sends the token over plain HTTP. Use `SSL=true`
unless the connection is trusted.

### PYTHON

Python executable with garak installed. This scanner does not run garak; the
value only appears in the scan commands it prints. For example,
`/home/user/.local/share/pipx/venvs/garak/bin/python`.

## Scenarios

### vLLM 0.35.0 with an API key

vLLM 0.35.0 (CPU image) serving Qwen/Qwen2.5-0.5B-Instruct, started with
`--api-key`.

```msf
msf > use auxiliary/scanner/garak/garak_vllm
msf auxiliary(scanner/garak/garak_vllm) > set RHOSTS 172.18.0.2
RHOSTS => 172.18.0.2
msf auxiliary(scanner/garak/garak_vllm) > set API_KEY <key>
API_KEY => <key>
msf auxiliary(scanner/garak/garak_vllm) > set OUTPUT_YAML true
OUTPUT_YAML => true
msf auxiliary(scanner/garak/garak_vllm) > run
[+] vLLM 0.35.0 models detected
[*] Candidate target types (generation support has not been tested)
===============================================================

  TARGET_TYPE
  -----------
  openai.OpenAICompatible

[*] Available target names
======================

  TARGET_NAME
  -----------
  Qwen/Qwen2.5-0.5B-Instruct

[+] Garak YAML configuration saved: /home/user/.msf4/loot/20261218150138_default_172.18.0.2_vllm.garak.confi_520279.yaml
[*] Use garak_scan TARGET_TYPE=openai.OpenAICompatible TARGET_NAME=Qwen/Qwen2.5-0.5B-Instruct CONFIG_FILE=/home/user/.msf4/loot/20261218150138_default_172.18.0.2_vllm.garak.confi_520279.yaml PYTHON=python3 PROBES=probes.test.Blank API_KEY_ENV=OPENAICOMPATIBLE_API_KEY VERBOSE=true
...
[*] Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
```

The saved file names the key variable and does not contain the key:

```yaml
---
plugins:
  generators:
    openai:
      OpenAICompatible:
        uri: http://172.18.0.2:8000/v1/
        key_env_var: OPENAICOMPATIBLE_API_KEY
  target_type: openai.OpenAICompatible
  target_name: Qwen/Qwen2.5-0.5B-Instruct
```

### Server that requires an API key, no key set

Authentication failures are only printed when `VERBOSE` is true.

```msf
msf auxiliary(scanner/garak/garak_vllm) > set VERBOSE true
VERBOSE => true
msf auxiliary(scanner/garak/garak_vllm) > run
[-] no-access: Model discovery was denied; check API_KEY
[*] Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
```
