## Vulnerable Application

CVE-2026-93644 affects the OnlyOffice DocumentServer embedded in Zimbra
Collaboration Network Edition. An editor JWT identifies a document but does
not bind the DownloadAs `savefromorigin` operation to its source URL. The
converter issues an HTTP(S) GET from its own network context and exposes the
converted result through `/printfile`.

The [advisory][advisory] confirms ZCS 10.1.16 through 10.1.23. The first
affected release is unknown, and no public fix is available. OnlyOffice /
Document Editing and the public `/zdocument` proxy must be enabled. The
ordinary-account mode creates one temporary owned Briefcase document. The
guest mode needs an existing public office document and either its encoded
locator or its exact owner's mailbox address.

Obtain Network Edition from the [vendor download page][download], install it
on a supported host, activate a V10.1 license, and follow the
[10.1.23 patch instructions][release]. Enable Document Editing, create an
ordinary mailbox, and verify that it can upload and open a DOCX in Briefcase.
For guest testing, create a dedicated Briefcase folder, grant public read-only
access, and upload a DOCX. Remove that folder after testing. The existing
licensed ZCS `10.1.16.GA.4655.UBUNTU22_64 NETWORK` appliance was also used;
an old package snapshot is needed only to reproduce that exact build.

The selected source must return HTTP 200 content understood by the requested
input format. The output is a converted PDF, not a byte-for-byte HTTP fetch.
The primitive follows source-side redirects but cannot choose a request body,
HTTP method, or authorization header. Conversion jobs and their cache remain
until normal OnlyOffice expiry. The module removes its own temporary Briefcase
document and closes its own mailbox session; it never modifies an existing
public document.

Before uploading, authenticated mode saves a private document-recovery
receipt with the original mailbox UUID, unique filename, and content hash.
It stages the DOCX in Zimbra's temporary-upload store, saves the upload ID,
and creates a new Briefcase item with `SaveDocumentRequest`. If another item
already has that name, creation fails without adding a revision to it. The
module saves the returned item ID in another receipt before contacting the
editor or converter. Without a returned item ID, cleanup remains pending; a
matching name and content hash cannot distinguish the upload from a later copy.
Keep all receipts for the original mailbox and document. A failed
receipt save prevents the next mutation or leaves cleanup pending. Cleanup retries an
acknowledged item-ID receipt before checking whether deletion is safe.
Successful creation consumes the staged upload. If creation is withheld or
rejected, cleanup retries a failed upload-ID receipt and keeps manual recovery
pending; it does not discard the staged-upload identity. If the staging reply is
lost or incomplete, no Briefcase create is sent, but cleanup stays pending because
Zimbra may still hold the upload. Settle the request and allow an unidentified
staged upload to expire before starting a fresh run. An abandoned staged upload
expires in Zimbra; after outstanding requests settle, the original account can
retrieve and remove a recorded `staged_upload` using
`/service/content/proxy?aid=<upload-id>&expunge=true`.
Automatic removal requires document version 1 and an exact native-content
match. A conditional SOAP delete also rejects any edit made after that check.
Revised or unverified documents remain pending for manual recovery.
For manual recovery, settle outstanding module requests, authenticate to the
original mailbox, and verify its UUID against the receipt. Find the original
item by its recorded ID. If no durable receipt contains that ID, including
when Zimbra acknowledged creation but local storage failed, use independent
mailbox audit evidence or leave the item untouched. An earlier receipt cannot
prove whether Zimbra returned an ID. A matching name and hash alone are
insufficient. Fetch `/service/home/~/?id=<item-id>&fmt=native` and verify
the content hash, `X-Zimbra-ItemId`, and `X-Zimbra-Version: 1`. Preserve the
`X-Zimbra-Change` value from that same response. After the download finishes,
use `GetItemRequest` for that exact ID and require version 1 again. Leave the
item untouched if that lookup fails or shows a later revision. Delete the verified ID using
`DocumentActionRequest` with `<change token="..." type="mod"/>` in the
`urn:zimbra` SOAP header context. A `mail.MODIFY_CONFLICT` means the item changed
and must be left untouched. If this conditional delete or its metadata is
unavailable, leave the item untouched unless all mailbox writers can be excluded
throughout a fresh verification and deletion. Settling the module's requests
alone does not exclude other writers.

The module attempts mailbox logout after automatic artifact recovery finishes,
including when a revised or unverified document must be left for manual
recovery. Pending artifacts still block reuse of that module instance. A fresh
Framework run does not recover an earlier run automatically. If logout fails,
restore the original target settings and retry cleanup, or revoke the session
through supported account or administrator controls; otherwise it remains valid
until expiry.

[download]: https://www.zimbra.com/product/download/zimbra-collaboration-network-edition/
[release]: https://wiki.zimbra.com/wiki/Zimbra_Releases/10.1.23
[advisory]: https://github.com/jburgess-r7/zimbra-vulnerability-tracker/blob/main/vulnerabilities/CVE-2026-93644.md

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
The canonical path and ancestors must be owned by
the operator or root. Group- or other-writable searchable directories must
protect their entries with the sticky bit. `check` and execution verify these
protections, private file creation, and synchronization before contacting Zimbra.
This access test cannot establish whether an earlier directory creation
was durably provisioned. File synchronization is required; directory
synchronization is skipped on Windows and when the filesystem reports that it
is unsupported. On macOS, the directory, its ancestors, and newly created
files must have no extended ACL allow entries. Deny-only ACLs are accepted
only when a fresh read of the empty private file succeeds.

On native Windows, configure the loot directory ACL before running the module.
The operator also needs directory-listing access on every resolved ancestor.
Use a responsive local filesystem; a stalled kernel filesystem operation can delay job cancellation.
Only the operator and required system administrators should be able to list,
read, remove, or replace its entries or rename its ancestors. Saved PDFs, recovery records, filenames, sizes, and timestamps inherit
that protection; POSIX mode `0600` does not establish Windows ACL privacy. The
access probe checks the directory owner and DACL; the writer also checks each
empty file before storing data. Grants must be limited to the effective
operator, SYSTEM, and Administrators. The module rejects unfamiliar ACE types
and does not repair ACLs. The writer holds the resolved directory and its
ancestors open without delete sharing while saving,
so Windows refuses rotation of those directories. An unresolved reparse point
or a directory that cannot be locked causes the save to fail before data is
written. The writer verifies each saved file's identity before returning its
path. Windows cleanup deletes through a retained handle to that file; a
replacement at its old pathname is preserved.

Recovery receipts remain private local files and are never registered as loot,
so the loot-update API cannot move them away from their printed paths.
Retrieved data remains in private local files. With an explicit
`set WORKSPACE <name>`, a connected local Framework database can record its path
and metadata. The database record contains no copy of the file bytes, and
remote HTTP data services do not receive them. Without a resolvable explicit
workspace, the private file is still saved. A local inventory failure prints
the saved path and does not repeat the remote operation. Other reporting uses
the Framework APIs described below.

## Verification Steps

Before entering credentials, inspect `db_status` and disconnect any data service
that is not authorized to retain raw console commands and module-run options.
See `WebCAFile` below for the transport and reporting requirements.

For HTTPS, configure `VHOST` and, if needed, `WebCAFile` as described below.

1. Start a Zimbra target with the prerequisites above.
2. Start Metasploit Framework from the source checkout.
3. Run: `use auxiliary/gather/zimbra_onlyoffice_downloadas_ssrf`
4. Run: `set RHOSTS <zimbra-host>`
5. Run: `set USERNAME <ordinary-mailbox-address>`
6. Run: `set PASSWORD <mailbox-password>`
7. Run: `set SOURCE_URL <authorized-http-or-https-url>`
8. Run: `set INPUT_FORMAT <converter-input-format>`
9. Run: `check`
10. Run: `run`
11. Open the saved PDF and confirm that it contains the selected internal response.
12. Verify removal of the module's temporary Briefcase document and repeat the run.
13. To exercise the anonymous path, set `MODE GUEST`, unset the mailbox credentials, and set exactly one of `PUBLIC_DOC` or `PUBLIC_OWNER`.

## Options

### WebCAFile

HTTPS verifies the certificate chain, TLS server purpose, and hostname before
sending credentials or editor tokens. Set `VHOST` to the certificate hostname
when `RHOSTS` is an IP address; `SSLServerNameIndication` can select a different
TLS name. For a private CA, set `WebCAFile` to a trusted PEM CA file obtained
through an authenticated channel. System trust remains enabled. Authenticated
mailbox operations require `SSL true`; plaintext HTTP is rejected before a
password or mailbox cookie is sent. In `GUEST` mode, an explicit `SSL false`
uses plaintext HTTP and exposes the public editor capability in transit.
HTTP Basic authentication also requires verified HTTPS.
Raw `HttpTrace` output is suppressed for
these requests because it can expose passwords, cookies, and editor tokens.

When the accepting SOAP peer address is available, successful mailbox
authentication can store the supplied `USERNAME` and
`PASSWORD` as a verified Zimbra SOAP credential. This also applies during
`check`, before vulnerability confirmation. A later failure or mailbox logout
does not delete a stored credential. A credential-reporting failure can mean
the password was stored but its login record was not. Check the captured data
service and workspace named in the warning before retrying. Remote context
setup and each credential-reporting transaction have a 30-second deadline.
Module-issued remote API responses are limited to 4 MiB before JSON decoding.
Authenticated proxies are not used for these reports because the selected
origin's TLS settings do not authenticate the proxy connection.

Use `db_status` to inspect the destination and `set WORKSPACE <name>` to select
the reporting workspace. An effective `WORKSPACE` value, including one inherited
from `setg`, enables credential storage. Before authentication, the module prints
the resolved data service and workspace ID that would retain the password.
A remote data service must also use HTTPS with certificate verification enabled. The remote service's certificate pin, when
configured, is honored as loaded when Framework connected. Reconnect the data
service to adopt a replaced pin file. The module resolves that workspace on the selected
service before authenticating. An insecure or unresolved destination, or a
service switch before reporting, skips credential storage with a warning;
the mailbox operation continues. A switch during reporting cannot redirect
the credential or login record. Remote credential storage also requires an existing service for the exact SOAP
URI in that workspace. The module checks its stable service and workspace IDs
before sending a password. If it is absent or ambiguous, identification can
populate ordinary service inventory first; confirm the destination and retry.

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
Framework's remote inventory API resolves workspace names again when
it writes; it cannot enforce the client's captured workspace ID atomically.
Avoid renaming or reassigning workspaces while reports are running. Authorized inventory edits, including
moving a host to another workspace, can later change credential-origin and
login associations without moving the stored credential.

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
path does not secure these separate Framework requests.
The receiving data service controls its own
retention and log access; a failed database insert can include the password in
that service's error output. Enabled local Framework SQL debug logging can
also include credential values. Use a destination and logging configuration
authorized to retain them.
To avoid database persistence, disconnect until `db_status` shows no active
connection; disconnecting a remote service can first return Framework to its
local database.

### MODE, USERNAME and PASSWORD

`AUTHENTICATED`, the default, uses the ordinary account's credentials and a
new temporary DOCX. `GUEST` obtains a JWT from an existing public document
without sending a mailbox cookie. No administrator or OnlyOffice service
credential is required.

### PUBLIC_DOC

The encoded component after `/service/extension/doc/` in a public editor URL.
Supply only this component so Zimbra-facing requests stay on the configured
origin. It is mutually exclusive with `PUBLIC_OWNER`.

### PUBLIC_OWNER and SCAN_MAX

`PUBLIC_OWNER` selects one exact mailbox containing a public supported office
document. The module reads public item metadata and derives a guest locator.
`SCAN_MAX`, default 1000, is the highest mailbox-local item ID inspected; IDs
1–20 and 256 through `SCAN_MAX` are checked. The allowed range is 256 through
1,000,000.

### SOURCE_URL and INPUT_FORMAT

`SOURCE_URL` is the HTTP(S) URL fetched by FileConverter. URLs containing
credentials or a fragment are rejected. `INPUT_FORMAT` selects the converter's
source extension and defaults to `html`; `txt` and `docx` are other useful
choices when the endpoint returns those formats. The module always saves PDF
output. PDFs larger than 64 MiB are rejected. Retrieval is also limited to
64 MiB plus 64 KiB of HTTP framing, and incomplete transfers are rejected.

### CONVERSION_TIMEOUT

The PDF-polling deadline in seconds, from 1 through 600. The default is
90. An in-flight HTTP request may finish later if the inherited
`HttpClientTimeout` overrides its timeout. A missing result does not prove
that the source GET was never sent. Settle an outstanding conversion before repeating a request whose GET has side effects.
The module prints an acknowledged conversion key for investigation.

## Scenarios

### ZCS 10.1.22 Network Edition on Ubuntu 22.04 x64

The retained December 10 tests passed the authenticated and guest paths on
ZCS 10.1.16 and 10.1.22. The December 11 tests repeated
all four access paths on 10.1.22 with HTTPS peer verification enabled. All four
PDF files were created with mode 0600 and contained the expected OnlyOffice
build information. The temporary documents and public fixture were removed.

This December 10 console capture uses 10.1.22, an ordinary mailbox, and
`SOURCE_URL https://127.0.0.1:7084/info/info.json`. It predates the private-loot
helper and temporary-document recovery receipts. The helper now creates
randomly named `zimbra_*.pdf` files; the original paths are preserved below.
The SOAP mailbox banner remains 10.1.21 because
the 10.1.22 release updates proxy packages. Both captured PDFs contained
`serverInfo.buildVersion` equal to `7.2.1`. The selected internal route is denied
by the public Zimbra proxy.

```text
msf auxiliary(gather/zimbra_onlyoffice_downloadas_ssrf) > check
[+] 192.168.80.136:443 - The target appears to be vulnerable. The authenticated editor route is registered on affected 10.1.21

msf auxiliary(gather/zimbra_onlyoffice_downloadas_ssrf) > run
[*] Running module against 192.168.80.136
[*] Running automatic check ("set AutoCheck false" to disable)
[+] The target appears to be vulnerable. The authenticated editor route is registered on affected 10.1.21
[*] Waiting for conversion d68887701_9982
[+] Saved 24127 converted bytes to /tmp/msf-ssrf-console-p6q4azj_/loot/20261210135650_default_192.168.80.136_zimbra.onlyoffic_176526.pdf
[*] Conversion d68887701_9982 remains until normal OnlyOffice expiry
[*] Deleted temporary Briefcase document 404
[*] Auxiliary module execution completed

msf auxiliary(gather/zimbra_onlyoffice_downloadas_ssrf) > set AutoCheck false
AutoCheck => false

msf auxiliary(gather/zimbra_onlyoffice_downloadas_ssrf) > run
[*] Running module against 192.168.80.136
[!] AutoCheck is disabled, proceeding with exploitation
[*] Waiting for conversion 7e41cd7c1_1882
[+] Saved 24127 converted bytes to /tmp/msf-ssrf-console-p6q4azj_/loot/20261210135654_default_192.168.80.136_zimbra.onlyoffic_849661.pdf
[*] Conversion 7e41cd7c1_1882 remains until normal OnlyOffice expiry
[*] Deleted temporary Briefcase document 405
[*] Auxiliary module execution completed
```

Independent SOAP lookups confirmed that both temporary Briefcase documents
were removed. The same source also retrieved this response through an explicit
public-document locator and public-owner discovery. The public test folder and
its DOCX were removed after validation.
