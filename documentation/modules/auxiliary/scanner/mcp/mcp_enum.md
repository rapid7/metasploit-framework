## Vulnerable Application

This scanner finds Model Context Protocol (MCP) servers that use the streamable
HTTP transport and lists what they advertise. No vulnerability is required.

The module sends an `initialize` request, a `notifications/initialized`
notification, then `tools/list`, `resources/list` and `prompts/list`, following
`nextCursor` until the server stops paginating. `resources/list` and
`prompts/list` are only sent when the server advertises those capabilities.

The module never sends `tools/call`, `resources/read` or `prompts/get`. It
submits no prompts and executes nothing on the server. The code refuses to build
a request for any method outside the list above.

It reports the server name, version and protocol version, and whether
enumeration worked without credentials. The full inventory is saved as JSON loot
and a table of tools is printed.

Tools are flagged by name, description and annotations when they look like
command execution, file write, file delete, file read, network or database
tools. Tool descriptions that look like hidden instructions are flagged too.
The flags are heuristics for manual review, not vulnerability findings.

This module does not create a garak configuration. Garak has no MCP generator,
so this is an inventory and risk-surface module only.

### Setup

Use an MCP server you are allowed to test. For example, run the reference
"everything" server over streamable HTTP in a lab, or any local server that
listens on a port. Do not point the module at hosts you do not have permission
to test.

## Verification Steps

1. Start msfconsole.
2. `use auxiliary/scanner/mcp/mcp_enum`
3. `set RHOSTS 127.0.0.1`
4. `set RPORT <port of the MCP server>`
5. `set TARGETURI /mcp` (change it if the server uses another path)
6. `set API_KEY <token>` only if the server requires a bearer token.
7. `run`
8. Confirm the server name and version, the tool table with flags, and the saved
   inventory path.

## Options

### TARGETURI

Path of the MCP endpoint. The default is `/mcp`.

### API_KEY

Optional bearer token sent in the `Authorization` header of this module's
requests. It is never saved in loot or notes.

## Scenarios

### A local server without authentication

```
msf > use auxiliary/scanner/mcp/mcp_enum
msf auxiliary(scanner/mcp/mcp_enum) > set RHOSTS 127.0.0.1
msf auxiliary(scanner/mcp/mcp_enum) > set RPORT 8000
msf auxiliary(scanner/mcp/mcp_enum) > run
[+] 127.0.0.1: MCP server example-server 1.2.3 (protocol 2025-03-26)
[*] 127.0.0.1: enumeration worked without credentials
[*] MCP tools on 127.0.0.1 (flags are heuristics for manual review)
```

The output above is an illustration of the format, not captured from a real run.
