## Vulnerable Application

CVE-2026-93647 is a stored cross-site scripting vulnerability in the Zimbra
Collaboration Classic web client. Zimbra accepts an iCalendar `COUNTER` email
from an unauthenticated SMTP sender without binding the message sender to the
attendee inside the calendar component. Classic later formats the message's
decoded RFC `From` address into an invitation banner without HTML encoding it.

The module keeps the malicious From address short and stores the longer
JavaScript stage in the same message's HTML body. The default `PROBE` action
confirms execution through a browser callback. `CUSTOM` delivers the operator's
JavaScript and leaves verification of its effect to the operator. The bundled
`READ_MAIL`, `SEND_MAIL`, and `GRANT_LOGINAS` actions use the signed-in browser's
CSRF token and authentication cookie to perform specific mailbox operations.

No appointment with the message UID needs to exist. Exploitation requires the
victim to use the Classic client with Calendar enabled and select the message
where the `COUNTER` invitation banner is rendered. The `PROBE` action expects a
right-side reading pane and uses one row selection.

The [published CVE record](https://www.cve.org/CVERecord?id=CVE-2026-93647)
identifies versions before 10.1.21 as affected. Zimbra 10.1.21 fixes the
Classic rendering path. The module was exercised on ZCS 10.1.16 Network
Edition on Ubuntu 22.04 x64; separate browser tests on 10.1.21 and 10.1.22
confirmed that `PROBE` and `CUSTOM` did not execute on the fixed client.

`check` only probes the SMTP service and returns `Unknown` because the banner cannot establish this client-side vulnerability.
AutoCheck defaults to `false`. `PROBE` establishes execution when the recipient selects the delivered message.

### Lab setup

Use the existing [Zimbra 10.1.16 VM setup instructions][zimbra-lab] to install
the Ubuntu 22.04 Network Edition base, activate a trial license, and install
the archived release's exact package manifest. The tested package set includes:

```text
zimbra-patch                10.1.16.1770142646-2.u22
zimbra-mbox-webclient-war   10.1.16.1770139981-1.u22
```

The [10.1.16 release page][zimbra-release] lists the release's package versions.
The [base installer][zimbra-base] and the tested [Classic webclient package][zimbra-classic]
are available from Zimbra. The contributor also retains the complete package
manifest and reviewer bundle. Use the release-specific repository described in
the shared setup; an unrestricted upgrade installs the fixed web client.

Confirm the installed release and the Classic package before testing:

```bash
sudo -iu zimbra zmcontrol -v
dpkg-query -W -f='${Package}\t${Version}\n' zimbra-patch zimbra-mbox-webclient-war
```

Create an ordinary recipient account on the VM, substituting the lab's actual
mail domain and a password chosen for that account:

```bash
sudo -iu zimbra zmprov ca victim@lab.example '<victim-password>' zimbraFeatureCalendarEnabled TRUE
sudo -iu zimbra zmprov ma victim@lab.example zimbraPrefReadingPaneLocation right zimbraPrefGroupMailBy message
```

Sign into that account in Classic and confirm that the reading pane is on the
right and mail is grouped by message. Verify ordinary SMTP delivery from the
chosen `MAILFROM` address to that account. The exploitation path needs no SMTP
authentication when the MTA accepts inbound delivery, no existing appointment,
and no recipient credentials in Metasploit. The recipient password is used only
to sign into the separate test browser.

[zimbra-lab]: ../http/zimbra_email_impersonation.md#lab-setup
[zimbra-release]: https://wiki.zimbra.com/wiki/Zimbra_Releases/10.1.16#Packages
[zimbra-base]: https://files.zimbra.com/downloads/10.1.0_GA/zcs-NETWORK-10.1.0_GA_4655.UBUNTU22_64.20240819064312.tgz
[zimbra-classic]:
  https://repo.zimbra.com/apt/1010-ne/pool/zimbra/z/zimbra-mbox-webclient-war/zimbra-mbox-webclient-war_10.1.16.1770139981-1.u22_amd64.deb

## Verification Steps

### Independent callback probe

1. Prepare the vulnerable lab above, then start Metasploit Framework from the
   source checkout.
2. Run: `use auxiliary/admin/smtp/zimbra_classic_counter_xss`
3. Run: `set RHOSTS <zimbra-smtp-host>` (one SMTP relay; `RHOST` is an alias).
4. Run: `set MAILTO <victim-mailbox>`
5. Set `MAILFROM` to a sender address that the SMTP server accepts.
6. Set `SRVHOST` to the local address on which the callback listener should
   bind. Set `URIHOST` as well if the browser must use a different address.
7. Run `check`; expect `Unknown` with an explanation that a browser test is required.
8. Run: `run`
9. Have the victim select the delivered message once in Classic's right-side
   reading-pane layout.
10. Verify the module receives the browser callback and stops its background
    job. On a fixed client, no callback arrives; use `jobs` and
    `jobs -k <job-id>` to stop the waiting probe after inspecting the message.

The default callback navigates the affected browser tab to the module's HTTP
listener. This is a top-level HTTP navigation and worked from the test
deployment's HTTPS Classic client without adding a trusted certificate.

### Operator-supplied JavaScript

1. Follow steps 1 through 5 above.
2. Run: `set ACTION CUSTOM`
3. Set exactly one of `JAVASCRIPT` or `JAVASCRIPT_FILE`.
4. Run: `run`
5. Have the victim select the message in Classic and verify the selected
   JavaScript's intended effect independently.

SMTP acceptance is only delivery evidence for `CUSTOM`. It is not reported as
proof that the client-side vulnerability executed.

### Bundled mailbox operations

1. Configure SMTP delivery as above. Set `SRVSSL true`, `URIHOST`, and `SSLCert`
   so the victim browser can reach an HTTPS listener whose certificate it trusts.
   Unlike `PROBE`'s top-level navigation, these actions post results in the
   background. The module requires HTTPS unless `AllowInsecureCallback` is
   explicitly enabled; an HTTPS webmail page will normally block an HTTP receiver.
2. To collect mail, set `ACTION READ_MAIL`, set `QUERY` to a Zimbra search such
   as `in:inbox`, and set `MAX_MESSAGES` to a suitable bound. Run the module,
   select the delivered message, and inspect the reported `.eml` loot files.
3. To send as the victim, set `ACTION SEND_MAIL`, `RECIPIENT`,
   `MESSAGE_SUBJECT`, and `MESSAGE_BODY`. Run the module and select the message.
   The module saves a recovery receipt before permitting the send. Check the
   completion receipt and independently confirm delivery to the intended recipient.
4. To establish persistent delegation, set `ACTION GRANT_LOGINAS` and
   `GRANTEE` to an existing account you control. Before a new grant is attempted,
   the module saves a recovery receipt containing the resolved account IDs.
   After the browser reports the grant, use
   `auxiliary/admin/http/zimbra_loginas_delegation` with the grantee's
   credentials and `ACTION LIST` or `READ` to verify access from a fresh session.
   If the result reports a newly changed grant, confirm it belongs to this test
   before using `REVOKE` with owner credentials. Preserve pre-existing or unchanged access.

The result receiver authorizes one browser execution per run. The stage first
confirms that the signed-in account is the configured `MAILTO` mailbox, including
when `MAILTO` is an alias. A forwarded copy opened by another account is refused
without consuming the run. After the intended account claims it, another tab
cannot repeat the operation. The stage never retries Zimbra writes.

The receiver acknowledges an identical retried result without storing it twice
and remains available for two seconds after a terminal result is saved. A retry
that arrives after shutdown may still fail. The browser preserves a completed
mailbox operation separately from an unconfirmed collector receipt. If the
receiver rejects a terminal result after approving a write, the job ends with an
uncertain outcome and directs the operator to the recovery receipt. Stopping
the job cancels acknowledgements that have not begun transmission and waits for
any acknowledgement already being transmitted. That response may still reach the
browser and start a mailbox write after stopping was requested; it cannot be
recalled. Direct cancellation also releases a waiting collector with an interrupted
result. Partial mail collection remains in loot if a later item fails.
There is no automatic receipt deadline. If the browser closes or every receipt
acknowledgement is lost, stop the job manually. Follow the recovery steps below
for any approved send or grant before retrying.

If a send is interrupted, first establish that the browser-approved request has
completed or otherwise settled. A missing Sent copy or a fixed delay cannot prove
this. If settlement cannot be established, retain the receipt and keep the outcome
unresolved. Once it has settled, use the receipt to inspect Sent, the recipient
mailbox, or administrator mail logs before starting another run. The receipt
records the canonical sender account, recipient, subject, SHA-256 of the configured
UTF-8 plain-text body, and Zimbra send UID. It records an intended send, not proof
of acceptance or delivery. Zimbra's recent-send UID cache is not a durable
exactly-once guarantee, and a successful send may have no retained Sent copy.

If a new grant's final response is lost or the browser closes, wait for the
request to settle, inspect the owner's `loginAs` permissions, and use the saved
recovery receipt to identify the owner and grantee. Remove the permission only
when that is the intended final state. Zimbra supplies no per-grant ownership
identifier, so the module does not automatically revoke an uncertain grant.

The companion delegation module is proposed in [PR 22223][loginas-pr]. If it is
not installed, a Zimbra administrator can inspect and remove the same allow
entry using the UUIDs in the recovery receipt. First confirm that both UUIDs
still identify the intended accounts. Run the revoke only when the desired
final state is that the grantee has no `loginAs` access:

```bash
sudo -iu zimbra zmprov ga '<owner-uuid>' zimbraId zimbraMailDeliveryAddress zimbraACE
sudo -iu zimbra zmprov ga '<grantee-uuid>' zimbraId zimbraMailDeliveryAddress
sudo -iu zimbra zmprov rvr account '<owner-uuid>' usr '<grantee-uuid>' loginAs
sudo -iu zimbra zmprov ckr account '<owner-uuid>' '<grantee-uuid>' loginAs
```

The final rights check should deny access. Compare the owner's complete ACL
with its intended state and confirm denial from a fresh grantee session.

[loginas-pr]: https://github.com/rapid7/metasploit-framework/pull/22223

If the SMTP connection ends without a final delivery response, the result is
unconfirmed. The message may already be stored. Inspect the recipient mailbox
for the printed UID or unique subject before retrying, and include any matching
message in cleanup.

## Options

### MAILFROM

The SMTP envelope sender. It remains an ordinary address and is distinct from
the malicious RFC `From` address generated by the module. `USERNAME` and
`PASSWORD` are needed only if this SMTP server requires authentication.
There is no default; set an address accepted by the target SMTP service.
`MAILFROM` and `MAILTO` accept unquoted ASCII addresses with a hostname domain.
Display names, quoted local parts, and IP address literals are not supported.

### MAILTO

The target mailbox. It is also placed in the iCalendar `ORGANIZER` property.

### USERNAME, PASSWORD, SmtpCAFile, and SSLServerNameIndication

The inherited `USERNAME` and `PASSWORD` configure SMTP AUTH. Authentication
requires STARTTLS or implicit TLS with a trusted relay certificate and matching
hostname. For a private CA, set `SmtpCAFile` to its PEM certificate file. When
`RHOST` is an IP address, set `SSLServerNameIndication` to the relay's certificate
hostname. Credential-free delivery remains available when the relay permits it.
No Zimbra mailbox credentials are used by the exploit.

### SUBJECT

The email subject. The default is `Proposed new meeting time`. Set a unique
subject when testing so the stored message can be identified and removed.
The value must be single-line UTF-8 text of at most 512 bytes.

### FROM_DOMAIN

Domain used after the quoted malicious local part in the RFC `From` address.
It defaults to the domain in `MAILFROM`. It must be a valid fully qualified
domain name.

### UID

The iCalendar UID. An empty value generates a fresh UUID. A supplied value must
be single-line UTF-8 text of at most 512 bytes. A matching appointment is neither
required nor created.

### SEQUENCE

The iCalendar COUNTER sequence from 0 through 2,147,483,647. The default is 1.

### JAVASCRIPT and JAVASCRIPT_FILE

The UTF-8 JavaScript stage for `CUSTOM`. Set exactly one. The entire stage is stored
in an HTML textarea and is not constrained by the RFC From-address length.

### EXIT_ON_CALLBACK

The default is true. `PROBE` finishes after the first callback containing the run's random token.
Its HTTP resource is removed when the job finishes.
Set it false to keep the listener available until the background job is stopped manually.

### QUERY, MAX_MESSAGES, and MAX_ITEM_BYTES

`READ_MAIL` searches with `QUERY` (default `is:anywhere`) and collects at most
`MAX_MESSAGES` messages (default 25, range 1–1000). Each raw message is limited
to `MAX_ITEM_BYTES` (default 16 MiB, maximum 64 MiB). The complete MIME message
includes attachments. Collection leaves each message's read state unchanged.
The search is paginated; it is not a mailbox snapshot.

### RECIPIENT, MESSAGE_SUBJECT, and MESSAGE_BODY

These values are required by `SEND_MAIL`. `RECIPIENT` is one ordinary ASCII
email address. The subject and body are XML-compatible text; the body is sent
as `text/plain`. Zimbra sends the message from the signed-in account and may
retain its usual Sent copy. If the result is uncertain, first establish that
the original request has settled, then inspect the receipt, Sent, the recipient
mailbox, or administrator mail logs before another run. A missing Sent copy
does not prove that the message was not sent.

### GRANTEE

The existing Zimbra account receiving the `loginAs` right. The stage resolves
its canonical address and account ID before inspecting or changing permissions.
`GRANT_LOGINAS`
preserves a matching allow entry and refuses to replace an explicit denial.
The action verifies the permission through `GetPermissionRequest`; fresh
grantee-session access is a separate check. A successful grant persists until
the mailbox owner or an administrator revokes it. The completion receipt records
both the preflight state and whether `GrantPermissionResponse` acknowledged a
changed entry. The earlier `zimbra.xss.recovery` loot file survives an interrupted
operation and contains no credentials or authentication tokens. Recovery files,
collected messages, and completion receipts are created with owner-only permissions.

### AllowInsecureCallback

Defaults to false. Set it true only when plaintext HTTP is acceptable for the
selected mailbox operation. This sends collected messages, result details, and
the receiver's capability over HTTP. It does not override the browser's mixed
content restrictions.

### SRVHOST, SRVPORT, SRVSSL, URIHOST, URIPORT, and URIPATH

These inherited HTTP server options control the callback/result listener and the
URL placed in the message. Each job requires an unused `SRVPORT` and owns a
dedicated listener. Other HTTP or RPC jobs cannot share it. The receiver bounds
request headers to 32 KiB before buffering them. After the headers are parsed,
only the exact capability-bearing POST receives the configured body allowance;
other requests and `PROBE` have a zero body allowance. An oversized request
closes the connection. The collector checks the capability again before
processing or saving a result.
`URIHOST` and `URIPORT` describe the browser-visible address when it differs
from the listener. If `SRVSSL` is enabled, use a certificate that the target
browser accepts.

## Actions

### PROBE

Starts the listener, delivers the staged message, and waits for an exact token-bearing request.
The JavaScript constructs the token at runtime after checking for the Classic client.
The module records the callback client and reports the vulnerability after receiving that request.

### CUSTOM

Delivers the same stored XSS carrier with operator-supplied JavaScript and
exits after SMTP acceptance. This action does not create a vulnerability record.

### READ_MAIL

Searches for matching messages and retrieves their raw content through the
victim's browser. Each message is saved as `message/rfc822` loot, followed by a
JSON completion receipt. This action does not modify the mailbox.

### SEND_MAIL

Uses `SendMsgRequest` and records the recipient and any saved-copy message ID
as JSON loot. A recovery receipt is saved before the request, and the completion
receipt identifies the same send UID. A successful response without an item ID
means no Sent copy was retained. The SOAP response confirms server acceptance;
recipient delivery should be verified separately.

### GRANT_LOGINAS

Uses the legacy mail-namespace permission handler, reads back the selected
allow entry, and records whether it was already present. The separate
delegation module can then use the grantee's credentials outside the victim's
browser session. The relevant authorization flaw is distinct from COUNTER XSS.

## Scenarios

### ZCS 10.1.16 Network Edition on Ubuntu 22.04 x64 - PROBE

The following December 1, 2026 output was captured on the licensed ZCS
`10.1.16.GA.4655.UBUNTU22_64 NETWORK` lab. It predates the randomized carrier
identifiers, PRODID, and escaped User-Agent display; the UID and listener path shown were supplied by the
test harness. Account credentials and network addresses are redacted.

The module used no SMTP or mailbox credentials. A separate victim browser
selected the exact delivered message in the Classic right-side reading pane.

```text
msf auxiliary(admin/smtp/zimbra_classic_counter_xss) > check

[*] <target-host>:25 - Cannot reliably check exploitability. SMTP is reachable; a stored-message browser test is needed to identify Zimbra COUNTER XSS
msf auxiliary(admin/smtp/zimbra_classic_counter_xss) > run

[*] Auxiliary module running as background job 0.

[!] <target-host>:25 - AutoCheck is disabled, proceeding with exploitation
[*] <target-host>:25 - Using URL: http://<listener-host>:41733/msf-ce93f06bd7dfaede
[*] <target-host>:25 - Delivering malicious COUNTER UID MSF-COUNTER-20261201T173128Z-15bd1596@lab.local to <victim>
[*] <target-host>:25 - Starting tls
[+] <target-host>:25 - SMTP accepted the stored COUNTER message (250 2.0.0 Ok: queued as A5C20168DA3)
[*] <target-host>:25 - Waiting for the recipient to select the message in the Classic right-side reading pane
[+] <target-host>:25 - Classic COUNTER JavaScript callback received from <listener-host> with Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0
[*] <target-host>:25 - Server stopped.
```

The browser callback was observed independently. Cleanup removed the exact test
message and restored the original display preferences. Permissions, filters,
and mountpoints were unchanged.

## Side Effects

The stored email and transport activity remain in Zimbra logs, and any
downstream forwarding rule can create additional copies. `PROBE` navigates the
affected browser tab away from Zimbra after JavaScript executes. The module
does not have mailbox credentials and cannot remove delivered messages; delete
the exact test subject or UID and any forwarded copies after validation.
For the account created above, locate the test message by its unique subject
and delete only the returned message ID:

```bash
sudo -iu zimbra zmmailbox -z -m victim@lab.example s -t message 'is:anywhere subject:"<exact-test-subject>"'
sudo -iu zimbra zmmailbox -z -m victim@lab.example dm <message-id>
```

Repeat the search to confirm removal. Stop any waiting Metasploit job and
restore the account's original reading-pane and grouping preferences.
For `SEND_MAIL`, also remove the test-owned Sent and recipient copies as
appropriate. For `GRANT_LOGINAS`, revoke only a grant created for the test and
confirm that a fresh grantee session can no longer access the victim mailbox.
