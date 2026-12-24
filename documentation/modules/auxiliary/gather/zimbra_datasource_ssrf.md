## Vulnerable Application

CVE-2026-93632 permits an ordinary Zimbra mailbox user to make the mailbox
server test an attacker-selected external datasource host and port. The
[published advisory][advisory] confirms ZCS 10.1.16 and 10.1.20 through 10.1.23;
the first affected release is unknown and no public fix is available. The
account must have account options enabled (`zimbraFeatureOptionsEnabled`). No
stored datasource, administrator access, or victim interaction is needed.

Obtain Zimbra Network Edition from the [vendor download page][download], install
it on a supported host, activate a V10.1 license, and apply the
[10.1.23 patch instructions][release]. Create an ordinary mailbox and record its
login credentials. The module was also tested against the existing licensed ZCS
`10.1.16.GA.4655.UBUNTU22_64 NETWORK` appliance. An older package snapshot is
needed only when reproducing that exact historical build.

Select a destination that the mailbox server can reach. `PORTSCAN` sends an IMAP
or POP3 connection test; it can attempt authentication using the supplied probe
credentials. `PATHPROBE` uses CalDAV and may first request
`/.well-known/caldav`. A returned principal URL or redirect can select a
subsequent destination. Its result is an HTTP status or protocol error, not an
HTTP response body. The separate datasource SMTP-injection finding is outside
this module's scope.

The module creates no persistent datasource. It closes its own mailbox session
and saves structured JSON containing the destination, Zimbra's network
viewpoint, and the returned evidence. It does not create Framework services for
remote loopback or split-DNS names. If IMAP or POP3 accepts the probe
credentials, the JSON loot records the accepted username and the credential
store saves the password with its Zimbra origin. Known supplied passwords are
redacted from error text and are not duplicated into the JSON loot. It does not
create a misleading login record for the remote destination. A successful CalDAV
discovery does not prove that Basic credentials were checked.

[download]: https://www.zimbra.com/product/download/zimbra-collaboration-network-edition/
[release]: https://wiki.zimbra.com/wiki/Zimbra_Releases/10.1.23
[advisory]: https://github.com/jburgess-r7/zimbra-vulnerability-tracker/blob/main/vulnerabilities/CVE-2026-93632.md

The Framework loot directory must already exist. Before starting Framework
processes that share it, provision its full path on durable storage and finish
synchronizing that creation. On GNU/Linux, the default path can be prepared
with:

```sh
mkdir -p -m 700 ~/.msf4/loot
chmod go-w ~/.msf4 ~/.msf4/loot
sync -f ~/.msf4/loot
```

Substitute the configured loot directory when using a different Framework
configuration root. On non-Windows hosts, the directory must be readable,
writable, and searchable; its ancestors must also be readable and searchable.
The canonical path and ancestors must be owned by the operator or root. Group-
or other-writable searchable directories must protect their entries with the
sticky bit. `check` and execution verify these protections, private file
creation, and synchronization before contacting Zimbra. This access test cannot
establish whether an earlier directory creation was durably provisioned. File
synchronization is required; directory synchronization is skipped on Windows and
when the filesystem reports that it is unsupported. On macOS, the directory, its
ancestors, and newly created files must have no extended ACL allow entries.
Deny-only ACLs are accepted only when a fresh read of the empty private file
succeeds.

On native Windows, configure the loot directory ACL before running the module.
The operator also needs directory-listing access on every resolved ancestor.
Use a responsive local filesystem; a stalled kernel filesystem operation can delay job cancellation.
Only the operator and required system administrators should be able to list,
read, remove, or replace its entries or rename its ancestors. Saved results,
filenames, sizes, and timestamps inherit that protection; POSIX mode `0600` does
not establish Windows ACL privacy. The access probe checks the directory owner
and DACL; the writer also checks each empty file before storing data. Grants
must be limited to the effective operator, SYSTEM, and Administrators. The
module rejects unfamiliar ACE types and does not repair ACLs. The writer holds
the resolved directory and its ancestors open
without delete sharing while saving, so Windows refuses rotation of those
directories. An unresolved reparse point or a directory that cannot be locked
causes the save to fail before data is written. The writer verifies each saved
file's identity before returning its path. Windows cleanup deletes through a
retained handle to that file; a replacement at its old pathname is preserved.

Retrieved data remains in private local files. With an explicit
`set WORKSPACE <name>`, a connected local Framework database can record its path
and metadata. The database record contains no copy of the file bytes, and remote
HTTP data services do not receive them. Without a resolvable explicit workspace,
the private file is still saved. A local inventory failure prints the saved path
and does not repeat the remote operation. Other reporting uses the Framework
APIs described below.

## Verification Steps

Before entering credentials, inspect `db_status` and disconnect any data service
that is not authorized to retain raw console commands and module-run options.
See `WebCAFile` below for the transport and reporting requirements.

For HTTPS, configure `VHOST` and, if needed, `WebCAFile` as described below.

1. Start a Zimbra target with the account and destination described above.
2. Start Metasploit Framework from the source checkout.
3. Run: `use auxiliary/gather/zimbra_datasource_ssrf`
4. Run: `set RHOSTS <zimbra-host>`
5. Run: `set USERNAME <ordinary-mailbox-address>`
6. Run: `set PASSWORD <mailbox-password>`
7. Run: `set SSRF_HOST <destination-from-zimbra>`
8. Run: `set PORTS <authorized-port-list>`
9. Run: `check`
10. Run: `run`
11. Inspect the result table and JSON loot. Distinguish a protocol response from
    a timeout, refused connection, or unknown result.
12. For an HTTP endpoint, set `ACTION PATHPROBE`, `SSRF_PORT`, `SSRF_PATH`, and
    the appropriate `CONN_TYPE`, then run again.
13. Confirm that no datasource was added to the account's external-account
    settings.

## Options

### WebCAFile

HTTPS verifies the certificate chain, TLS server purpose, and hostname before
sending SOAP requests. Set `VHOST` to the certificate hostname when `RHOSTS` is
an IP address; `SSLServerNameIndication` can select a different TLS name. For a
private CA, set `WebCAFile` to a trusted PEM CA file obtained through an
authenticated channel. System trust remains enabled. Mailbox authentication
and SOAP requests require `SSL true`; plaintext HTTP is rejected before a
password or authentication token is sent.
HTTP Basic authentication also requires verified HTTPS.
Raw `HttpTrace` output is suppressed for these requests because it
can expose those credentials.

When the accepting SOAP peer address is available, successful mailbox
authentication can store the supplied `USERNAME` and
`PASSWORD` as a verified Zimbra SOAP credential. This also applies during
`check`, before vulnerability confirmation. A later failure or mailbox logout
does not delete a stored credential. A credential-reporting failure can mean the
password was stored but its login record was not. Check the captured data
service and workspace named in the warning before retrying. Remote context setup
and each credential-reporting transaction have a 30-second deadline.
Module-issued remote API responses are limited to 4 MiB before JSON decoding.
Authenticated proxies are not used for these reports because the selected
origin's TLS settings do not authenticate the proxy connection.

Use `db_status` to inspect the destination and `set WORKSPACE <name>` to select
the reporting workspace. An effective `WORKSPACE` value, including one inherited
from `setg`, enables credential storage. Before authentication, the module
prints the resolved data service and workspace ID that would retain the
password. A remote data service must also use HTTPS with certificate
verification enabled. The remote service's certificate pin, when configured, is
honored as loaded when Framework connected. Reconnect the data service to adopt
a replaced pin file. The module resolves that workspace on the selected service
before authenticating. An insecure or unresolved destination, or a service
switch before reporting, skips credential storage with a warning; the mailbox
operation continues. A switch during reporting cannot redirect the credential or
login record. Remote credential storage also requires an existing service for
the exact SOAP URI in that workspace. The module checks its stable service and
workspace IDs before sending a password. If it is absent or ambiguous,
identification can populate ordinary service inventory first; confirm the
destination and retry.

Framework can still edit an existing remote service's URI without changing its ID.
Do not change the selected SOAP service's endpoint metadata during credential
reporting; the remote API cannot make the resource check and write atomic.

Module-issued service and vulnerability reports require an explicit
`WORKSPACE`; an implicit console selection can be stale after a data-service
change. Remote reports also require verified HTTPS
and have a 30-second deadline. Local reports use the captured database and
workspace, the connection pool's configured checkout timeout, and PostgreSQL
statement and lock limits of 30 seconds. These are per-statement limits, not a
total local-operation deadline; a stalled PostgreSQL connection can outlast them.
Framework's remote inventory API resolves
workspace names again when it writes; it cannot enforce the client's captured
workspace ID atomically. Avoid renaming or reassigning workspaces while reports
are running. Authorized inventory edits, including moving a host to another
workspace, can later change credential-origin and login associations without
moving the stored credential.

Framework forwards raw console commands as UI events before dispatch and also
records module-run events containing datastore options.
These can include `PASSWORD` before the module's credential-reporting checks.
Framework can also report console-check results and completed or failed runs.
Those requests use its live data service, workspace, and transport settings;
they do not use the module's 30-second deadline or 4 MiB response limit.
Before entering `PASSWORD` or any other secret, disconnect the remote data
service if it must not receive that value. Disconnecting only before `check`
or `run` is too late for a secret already entered as a console command. Otherwise, authorize that service and workspace
to retain them, and require verified HTTPS. The module's guarded reporting
path does not secure these separate Framework requests. The receiving
data service controls its own retention and log access; a failed database insert
can include the password in that service's error output. Enabled local Framework
SQL debug logging can also include credential values. Use a destination and
logging configuration authorized to retain them. The same rules apply to
IMAP/POP3 credentials accepted during a datasource probe; those are stored
without a direct-target login. To avoid database persistence, disconnect until
`db_status` shows no active connection; disconnecting a remote service can first
return Framework to its local database.

### ACTION

`PORTSCAN`, the default, tests every port in `PORTS` against one `SSRF_HOST`.
`PATHPROBE` tests `SSRF_PORT` using CalDAV and supplies `SSRF_PATH` as its
fallback principal. A successful CalDAV discovery response can override the
fallback, so the returned status alone does not prove the exact path requested.
See the [advisory][advisory] for the response-selected principal behavior.

### SSRF_HOST, PORTS, SSRF_PORT and SSRF_PATH

`SSRF_HOST` is one hostname or IP address resolved by Zimbra, not by the
Framework host. `PORTS` accepts comma-separated ports and inclusive ranges. Its
default is `22,25,80,110,143,443,993,995,7071,8080`. `SSRF_PORT` defaults to 80;
`SSRF_PATH` defaults to `/` and must be an absolute path. It does not accept a
full URL.

### DS_TYPE and CONN_TYPE

`DS_TYPE` selects `imap` or `pop3` for `PORTSCAN`. The default is `imap`.
`CONN_TYPE` accepts `cleartext`, `ssl`, or `tls`, where `tls` means STARTTLS.
`PATHPROBE` accepts only `cleartext` or `ssl`.

### DsUsername and DsPassword

Optional credentials offered to the selected destination. If omitted, the module
generates a username and password for the run. Repeated authentication attempts
can affect a destination's lockout policy. These credentials are separate from
the Zimbra mailbox credentials.

### ProbeTimeout

The per-request timeout in seconds, from 1 through 300. The default is 30. The
inherited `HttpClientTimeout`, when explicitly set, takes precedence. A timeout
is inconclusive; it is not reported as a closed or filtered port.

## Scenarios

### ZCS 10.1.22 Network Edition on Ubuntu 22.04 x64

The December 10 tests passed on ZCS 10.1.16 and 10.1.22. The December 11 tests
repeated both actions and real IMAP authentication on 10.1.22 with HTTPS peer
verification enabled. Its JSON files were mode 0600, and the datasource
inventory remained unchanged.

The following December 10 console capture is from 10.1.22; its SOAP mailbox
version is 10.1.21 because the 10.1.22 release updates proxy packages. The
capture predates the private-loot helper, which now creates randomly named
`zimbra_*.json` files. The original paths are preserved below. The scan selected
only the mailbox server's loopback ports 22, 25, 7306, and 65500. The second run
selected the internal SOAP HTTP endpoint.

```text
msf auxiliary(gather/zimbra_datasource_ssrf) > check
[+] 192.168.80.136:443 - The target appears to be vulnerable. Zimbra 10.1.21 is in the confirmed affected releases

msf auxiliary(gather/zimbra_datasource_ssrf) > run
[*] Running module against 192.168.80.136
[*] Running automatic check ("set AutoCheck false" to disable)
[+] The target appears to be vulnerable. Zimbra 10.1.21 is in the confirmed affected releases
Destinations observed by Zimbra
===============================

 Destination      Result     Evidence
 -----------      ------     --------
 127.0.0.1:22     responded  Unexpected character '\\r' (expecting ' ')
 127.0.0.1:25     responded  Invalid tagged response code: mail.lab.local
 127.0.0.1:65500  refused    Connection refused
 127.0.0.1:7306   responded  Unexpected character '\\0' while reading TEXT string

[+] Datasource results saved to /tmp/msf-ssrf-console-axvwmrc1/loot/20261210135604_default_192.168.80.136_zimbra.datasourc_431544.json
[*] Auxiliary module execution completed

msf auxiliary(gather/zimbra_datasource_ssrf) > set ACTION PATHPROBE
ACTION => PATHPROBE

msf auxiliary(gather/zimbra_datasource_ssrf) > set SSRF_PORT 8080
SSRF_PORT => 8080

msf auxiliary(gather/zimbra_datasource_ssrf) > set SSRF_PATH /service/soap/
SSRF_PATH => /service/soap/

msf auxiliary(gather/zimbra_datasource_ssrf) > set AutoCheck false
AutoCheck => false

msf auxiliary(gather/zimbra_datasource_ssrf) > run
[*] Running module against 192.168.80.136
[!] AutoCheck is disabled, proceeding with exploitation
Destinations observed by Zimbra
===============================

 Destination     Result    Evidence
 -----------     ------    --------
 127.0.0.1:8080  HTTP 501  DAV server returned an error: 501

[+] Datasource results saved to /tmp/msf-ssrf-console-axvwmrc1/loot/20261210135605_default_192.168.80.136_zimbra.datasourc_757475.json
[*] Auxiliary module execution completed
```

The account's datasource inventory was empty before and after both runs.
Separate retained tests exercised POP3, IMAP over TLS, and IMAP STARTTLS.
