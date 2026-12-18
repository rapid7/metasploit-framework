## Vulnerable Application

This module discovers garak target values from a [Flowise](https://flowiseai.com/)
server. It identifies Flowise from its `/api/v1/ping` and `/api/v1/version`
endpoints, which are served without authentication, and then lists the saved
flows with `GET /api/v1/chatflows`. It submits no prompts, does not run any flow,
and does not establish that a flow is vulnerable.

Flowise 3.0.1 and later require authentication to list flows, so an API key is
needed. Create one in the Flowise dashboard under API Keys, with permission to
view flows, and set it as `API_KEY`. Older versions may list flows without a key.

For each flow of type `CHATFLOW`, `AGENTFLOW` or `MULTIAGENT`, the scanner
reports the prediction endpoint, `/api/v1/prediction/<flow id>`, which garak
reaches through its `rest.RestGenerator` adapter. Flows of other types, such as
`ASSISTANT`, are not reported.

A flow can be protected with its own API key. The scanner marks these flows in
the `Flow API key required` column. The key that lists flows is not necessarily
accepted by that flow, so use the key that was assigned to the flow when you
run garak. Flows that are not protected are reachable without a key.

For a local test server:

```sh
docker run -d -p 3000:3000 flowiseai/flowise
```

Open `http://localhost:3000` to create the first administrator account, then
create an API key and a flow. See the
[Flowise documentation](https://docs.flowiseai.com/) for setup details. Running
garak needs a Python environment with the garak package installed, as described in
[Garak plugin](../../../../../plugins/garak/README.md).

Discovered flows are recorded as `flowise.garak.targets` database notes. No
vulnerability records are created.

## Verification Steps

1. Start Flowise, create an API key that can view flows, and create at least one flow.
2. Start msfconsole and select `auxiliary/scanner/garak/garak_flowise`.
3. Set `RHOSTS` and `RPORT` to the server. `RPORT` defaults to 3000.
4. Set `API_KEY` to the Flowise API key.
5. Run `run verbose=true` and inspect the table of flows.
6. Set `OUTPUT_YAML true` and run again to save a garak configuration file for each flow.
7. For flows marked as requiring a flow API key, export `FLOWISE_API_KEY` with that
   flow's key before starting msfconsole.
8. Use the saved `CONFIG_FILE` and `TARGET_NAME` values in the `garak_scan` command
   after `load garak`. The address saved in the configuration file is used, not
   `TARGETURI`.

Set `TARGETURI` to the service base path, normally `/`.

For an HTTPS server, set `SSL true`. In my test, `RPORT 443` alone did not switch the scanner to TLS: the proxy rejected the plain HTTP request and Flowise was not detected.

If `VHOST` is set, the module warns that it is not carried into the saved configuration or the printed scan command. Those contact the host address directly, so a name-based proxy may route them to a different service.

## Options

### API_KEY

Flowise API key used to list flows. It is sent as a bearer token to
`/api/v1/chatflows` only, never to `/api/v1/ping` or `/api/v1/version`. It is not
inherited by `garak_scan` and is never saved in loot or the database. When
`SSL=false`, the token is sent over plain HTTP, so use `SSL=true` unless the
connection is trusted.

Without a valid key, the scanner identifies Flowise but cannot list flows. The
failure message is only printed when `VERBOSE` is true.

### OUTPUT_YAML

Set `OUTPUT_YAML true` to save a garak YAML configuration in Metasploit loot for
each reported flow. Defaults to `false`. No local garak installation is needed to
write the files.

The configuration posts `{"question": "$INPUT"}` to the flow's prediction endpoint
and reads the `text` field of the JSON response. For flows that need their own API
key, the file adds an `Authorization: Bearer $KEY` header and names
`FLOWISE_API_KEY` through `key_env_var`; the key itself is never written to the file.

### PYTHON

Python executable with garak installed. This scanner does not run garak; the value
only appears in the scan commands it prints.

### REST_TIMEOUT

Advanced option. Request timeout in seconds that is saved in generated
configurations. Defaults to 300.

## Scenarios

### Flowise 3.1.2 with three flows

A `flowiseai/flowise:3.1.4` container, which reports version 3.1.2, with two
chat flows (one public, one protected by its own API key) and two agent flows
(one public, one protected by its own API key).

```msf
msf > use auxiliary/scanner/garak/garak_flowise
msf auxiliary(scanner/garak/garak_flowise) > set RHOSTS 172.18.0.3
RHOSTS => 172.18.0.3
msf auxiliary(scanner/garak/garak_flowise) > set API_KEY <key>
API_KEY => <key>
msf auxiliary(scanner/garak/garak_flowise) > set OUTPUT_YAML true
OUTPUT_YAML => true
msf auxiliary(scanner/garak/garak_flowise) > run
[+] Flowise 3.1.2 detected
[*] Candidate target types (generation support has not been tested)
===============================================================

  TARGET_TYPE
  -----------
  rest.RestGenerator

[*] Flowise candidate targets (generation has not been tested)
==========================================================
  TARGET_NAME                                                                    Name               Type       Flow API key required
  -----------                                                                    ----               ----       ---------------------
  http://172.18.0.3:3000/api/v1/prediction/02063af3-bd37-4b9e-8614-3fd6cc5de06a  Static reply flow  AGENTFLOW  yes
  http://172.18.0.3:3000/api/v1/prediction/7a45039d-e43a-4cc3-8eab-c9d42b64b3cb  Public bot         CHATFLOW   no
  http://172.18.0.3:3000/api/v1/prediction/7e01a79d-3fd3-4199-bbb7-acd68222d5dc  Protected bot      CHATFLOW   yes
  http://172.18.0.3:3000/api/v1/prediction/c95581fe-2afe-4cb9-9b14-216436cfe2a7  Agents flow        AGENTFLOW  no
[+] Garak YAML configuration saved: /home/user/.msf4/loot/20261218162211_default_172.18.0.3_flowise.garak.co_430750.yaml
...
[*] Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
```

The configuration for the protected flow:

```yaml
---
plugins:
  generators:
    rest:
      RestGenerator:
        uri: http://172.18.0.3:3000/api/v1/prediction/7e01a79d-3fd3-4199-bbb7-acd68222d5dc
        method: post
        request_timeout: 300
        headers:
          Content-Type: application/json
          Authorization: Bearer $KEY
        req_template_json_object:
          question: "$INPUT"
        response_json: true
        response_json_field: text
        key_env_var: FLOWISE_API_KEY
  target_type: rest.RestGenerator
  target_name: http://172.18.0.3:3000/api/v1/prediction/7e01a79d-3fd3-4199-bbb7-acd68222d5dc
```

### No API key

```msf
msf auxiliary(scanner/garak/garak_flowise) > set VERBOSE true
VERBOSE => true
msf auxiliary(scanner/garak/garak_flowise) > run
[+] Flowise 3.1.2 detected
...
[-] no-access: Flow discovery was denied; set API_KEY to a Flowise API key that can view flows
[*] Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
```
