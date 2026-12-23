## Vulnerable Application

CVE-2026-50054 and CVE-2026-137843 are Zimbra SOAP authorization failures
that turn temporary control of an account's authenticated origin into
persistent mailbox access.
An account owner can grant the registered `loginAs` user right to another local
account. The grantee can subsequently reauthenticate with only its own
credential and select the owner account in the SOAP context to read the entire
mailbox.

Before Zimbra 10.1.20, account-namespace `GrantRightsRequest` accepts
`loginAs`. The 10.1.20 correction rejects that right locally in this handler,
but the separately registered mail-namespace `GrantPermissionRequest` still
accepts it and reaches the same ACL writer. This second flaw is
[CVE-2026-137843](https://github.com/jburgess-r7/zimbra-vulnerability-tracker/blob/main/vulnerabilities/CVE-2026-137843.md),
affected from 10.1.0 through 10.1.22 and fixed in 10.1.23. That release removes
the legacy grant and revoke handlers; an existing grant may still need
administrator removal. The module was
tested on 10.1.16, 10.1.21, and
[10.1.22](https://wiki.zimbra.com/wiki/Zimbra_Releases/10.1.22#Security_Fixes). On 10.1.22, the
account handler denied the grant, while the legacy grant, mailbox access, and
revocation were independently verified.

The vulnerability does not independently obtain owner-session authority. In an
attack, authenticated-origin XSS or another session primitive can supply it.
The module's `GRANT` action models that stage with owner credentials. `LIST`
and `READ` then require only the grantee credential.

The grant is stored as a `zimbraACE`, survives owner password and session
changes, and was not shown in the owner's Delegates page during assessment.
Administrative directory or permission queries can still identify it.

### Lab setup

Use ZCS 10.1.22 Network Edition on Ubuntu 22.04 x64 to reproduce the legacy
handler flaw and the fixed account-handler control. Follow Zimbra's
[single-server installation guide][zimbra-install], obtain a trial activation
ID or valid license, and install the [10.1.22 patch][zimbra-patch]. Confirm the
installed release with `sudo -iu zimbra /opt/zimbra/bin/zmcontrol -v` and the
license with `sudo -iu zimbra /opt/zimbra/bin/zmlicense -c`.

To compare both vulnerable handlers on 10.1.16, use the
[archived 10.1.16 setup][zimbra-lab]. That older release is useful for the
account-handler comparison; the legacy flaw can be reproduced on 10.1.22.

Create dedicated ordinary owner and grantee accounts, or obtain their
credentials from the lab administrator:

```bash
sudo -iu zimbra /opt/zimbra/bin/zmprov ca owner@lab.local '<owner-password>'
sudo -iu zimbra /opt/zimbra/bin/zmprov ca grantee@lab.local '<grantee-password>'
sudo -iu zimbra /opt/zimbra/bin/zmprov ga owner@lab.local zimbraACE
sudo -iu zimbra /opt/zimbra/bin/zmprov ckr account owner@lab.local grantee@lab.local loginAs
```

The rights check must deny access initially. Put a test message in the owner's
Inbox using webmail or normal mail delivery. Record the owner's complete
`zimbraACE` list so it can be compared after cleanup. SOAP must be reachable
from the Metasploit workstation; set `VHOST` if its address differs from the
Zimbra hostname.

[zimbra-install]: https://zimbra.github.io/documentation/zimbra-10/single-server-install.html
[zimbra-patch]: https://wiki.zimbra.com/wiki/Zimbra_Releases/10.1.22#Patch_Installation
[zimbra-lab]: zimbra_email_impersonation.md#lab-setup

Coordinate exclusive access to the owner's ACL while testing; dedicated lab
accounts are recommended. The module refuses allow or deny entries visible at
preflight and checks whether the grant response reports an actual change.
Zimbra has no conditional grant/revoke or per-write ACE identifier. Concurrent
ACL edits can therefore invalidate the preflight result, and a later revoke
cannot distinguish the acknowledged grant from an identical replacement by
another actor.

Before submitting a grant or revoke, the module saves a JSON recovery receipt as
`zimbra.loginas.recovery` loot. It contains the target settings, account names
and UUIDs, selected handler, and intended cleanup policy, without credentials
or authentication tokens. The receipt records an attempt, not its final result.
The authenticated owner's GetInfo response must contain a valid account UUID;
otherwise the module refuses permission operations before creating a receipt or
submitting a mutation.
An acknowledged new grant is cleaned up after a later failure even when
`REVOKE_AFTER` is false. If the grant response is lost or malformed, its outcome
remains indeterminate: an absent ACE could still appear later, while an existing
ACE could belong to another actor. Automatic cleanup does not revoke that
ambiguous entry or declare the attempt complete.

Owner and grantee sessions created by the module are logged out after their
final use. For GRANT, logout follows the permitted grant-recovery attempts;
an unresolved grant still requires the receipt-based recovery below. A check's
sessions end before execution authenticates again. Early failures and
cancellation after authentication also attempt logout.

An unconfirmed logout warning identifies the account, server and creation time.
The module instance retains the token for cleanup retry without printing it.
Restore the original target settings before retrying cleanup. If the instance
is no longer available, revoke that session through account or administrator
controls, or allow it to expire. Ending a session does not revoke a loginAs grant.

Automatic cleanup belongs to the GRANT execution that created the entry. A
subsequent check, LIST, or READ cannot authorize that cleanup. When an acknowledged
grant still needs cleanup, direct reuse of that execution instance refuses actions
other than REVOKE. That REVOKE must match the stored target settings and both
original account UUIDs, even if no expected UUID options were supplied. Normal
console runs use fresh module instances, so this guard
cannot prevent a later LIST or READ while the grant remains. Follow the receipt-based recovery procedure below
before taking another action; if removal is intended, use a fresh instance with
`ACTION REVOKE` and both expected UUIDs from the receipt.

A lost or malformed revoke acknowledgement also leaves an indeterminate
operation, even if an ACL read currently shows no allow entry. The original
request may still be running. The module retains its recovery receipt and
blocks automatic retries and reuse of that instance.

After an interruption or indeterminate result, ask the Zimbra administrator to
establish from server-side request-completion evidence that the original SOAP
operation finished. An ACL read, repeated polling, or an arbitrary delay cannot
prove this. If completion cannot be established, retain the receipt and keep
the outcome unresolved. Once completion is established, inspect the owner's
`zimbraACE` list and compare the account UUIDs with the receipt. If removal is
intended, use a fresh module instance, select `ACTION REVOKE`, configure the recorded
target/accounts and `GRANT_API`, and supply the owner password. Pin the original
account identities before running:

```text
set EXPECTED_OWNER_UUID <owner.id from the receipt>
set EXPECTED_GRANTEE_UUID <grantee.id from the receipt>
```

The module refuses revocation if either freshly resolved UUID differs, including
when an account name has been reassigned. Both options must be set together.
If an account was renamed, look up its current name using the recorded UUID and
update `VICTIM` or `USERNAME` while keeping the expected UUID unchanged.
Confirm the complete ACL matches its intended state and fresh delegated access
is denied. A fresh instance cannot determine whether an earlier request is still
running, and its successful revoke does not resolve that earlier uncertainty.
The receipt also survives termination of the Metasploit process.

## Verification Steps

### Grant with automatic cleanup

1. Start Metasploit Framework from the source checkout.
2. Run: `use auxiliary/admin/http/zimbra_loginas_delegation`
3. Run: `set RHOSTS <zimbra-host>`
4. Set `USERNAME` to a dedicated local grantee.
5. Set `PASSWORD` to the grantee password for fresh-session verification.
6. Set `VICTIM` and `VICTIM_PASSWORD` to the dedicated owner account.
7. Run: `set REVOKE_AFTER true`
8. Run: `check`
9. Run: `run`
10. Confirm that the exact grant was created, delegated access succeeded, and
    the grant was removed.

### Persistent grant, mailbox access, and explicit revocation

1. Complete steps 1 through 6 above.
2. Leave `REVOKE_AFTER` false and run `run` with `ACTION` set to `GRANT`.
3. Run: `set ACTION LIST`
4. Run: `run`
5. Select a composite message ID printed by `LIST`.
6. Run: `set ACTION READ`
7. Run: `set ITEM_ID <listed-composite-id>`
8. Run: `run`
9. Run: `set ACTION REVOKE`
10. Set `EXPECTED_OWNER_UUID` to `owner.id` from the saved grant receipt and
    `EXPECTED_GRANTEE_UUID` to its `grantee.id`.
11. Run: `run`
12. Confirm an administrative `zimbraACE` query has returned to its baseline.

The legacy route can also be tested explicitly with `set GRANT_API
LEGACY_MAIL`. On 10.1.20 through 10.1.22, select `GRANT_API ACCOUNT` for the
fixed-handler control. On 10.1.23, both supported handlers are fixed and
AutoCheck returns `Safe`. Recover any pre-existing grant through an
administrator using the owner and grantee UUIDs in the saved receipt.

## Options

### USERNAME

Local account receiving `loginAs`. This is the authenticated grantee for
`LIST` and `READ`.

### PASSWORD

Grantee password. It is required for `LIST` and `READ`. It is optional for
`GRANT`; when present, the module starts a fresh grantee session and proves
delegated mailbox access after reading back the new ACE. Successfully validated
credentials are stored in the Metasploit workspace when credential storage is
available, even if a later prerequisite or action fails.

### VICTIM

Account that owns the grant and delegated mailbox.

### VICTIM_PASSWORD

Owner password required by `GRANT` and `REVOKE`. It models temporary authority
that a real authenticated-origin client exploit could exercise without knowing
the password. Successfully validated owner credentials are also stored in the
Metasploit workspace when credential storage is available.

### GRANT_API

Selects the matched grant and revoke handlers:

* `AUTO` uses `GrantRightsRequest` before 10.1.20 and
  `GrantPermissionRequest` on 10.1.20 and later. AutoCheck identifies that
  legacy handler as fixed from 10.1.23.
* `ACCOUNT` uses `GrantRightsRequest` and `RevokeRightsRequest`. The grant is
  known to be affected from 10.1.16 through 10.1.19 and fixed in 10.1.20.
* `LEGACY_MAIL` uses `GrantPermissionRequest` and `RevokePermissionRequest`.
  This is CVE-2026-137843, affected from 10.1.0 through 10.1.22. Both legacy
  handlers were removed in 10.1.23.

### EXPECTED_OWNER_UUID

For receipt-based `REVOKE` recovery, set this to the receipt's `owner.id` and
set `EXPECTED_GRANTEE_UUID` as well. The authenticated owner must still have
this UUID before the module reads or changes the selected permission. A mismatch
returns `Unknown` from `check` and prevents `run` from submitting a revoke.

### EXPECTED_GRANTEE_UUID

For receipt-based `REVOKE` recovery, set this to the receipt's `grantee.id`.
Both expected UUID options must be supplied together. They prevent reassigned
account names from selecting a different grant. On a fresh instance without a
pending grant, omitting both retains ordinary revocation of the accounts currently
identified by `VICTIM` and `USERNAME`. A retained grant's target and UUIDs always
remain binding; setting these options cannot retarget its recovery.
For a grant receipt from either Zimbra XSS module, use `permission.mailboxId`
for `EXPECTED_OWNER_UUID` and `permission.granteeId` for `EXPECTED_GRANTEE_UUID`.

### QUERY

Zimbra mailbox search used by `LIST`. It defaults to `in:inbox` and is scoped
to the `VICTIM` context.

### MAX_ITEMS

Maximum message summaries for `LIST`, from 1 through 1,000. The default is 20.

### ITEM_ID

Owner message selected by `READ`. Use the UUID-prefixed composite ID returned
by `LIST`. A numeric input is also accepted and normalized to the resolved
owner UUID before the response is validated.

### REVOKE_AFTER

When true, `GRANT` attempts to revoke an acknowledged new allow ACE and checks
that it is absent. The default is false because persistence is the module's
intended effect. An acknowledged no-op is left alone. Lost replies, process
termination, and concurrent ACL edits require the recovery procedure above;
this option cannot provide transactional rollback across those cases.

### AutoCheck

For `GRANT`, authenticates as the owner, resolves the grantee, confirms that no
matching grant exists, and applies the selected handler's version boundary
without changing state. For `LIST` and `READ`, it safely attempts a one-item
search through the existing delegation and returns `Detected` when access works.
That result does not establish how the existing grant was created. For
`REVOKE`, it checks any configured expected UUIDs, confirms the exact allow entry exists, and blocks the fixed
`ACCOUNT` handler on 10.1.20 or later. The legacy revocation handler remains
available on 10.1.20 through 10.1.22 and is removed in 10.1.23. On that release
or later, use administrator recovery for existing grants.

AutoCheck and confirmed grant reports identify the selected CVE. With an active
database, the Framework console may additionally record a generic module finding
for a manual `Appears` check; that record is not proof that both handlers were
exercised.

### ForceExploit

Allows an action after `Safe` or `Unknown`. This is useful for a controlled
`ACCOUNT` handler control on 10.1.20 or later. The module still requires the
product-specific mutation response and exact permission read-back.

## Actions

### GRANT

Creates one owner-to-grantee `loginAs` allow ACE. A matching read-back is
required. If `PASSWORD` is supplied, a new grantee session must also access the
owner mailbox before the module reports the CVE for the selected handler.

### LIST

Lists message IDs, folders, From addresses, and subjects from the owner context
and stores CSV loot. Every returned composite ID must have the resolved owner
UUID prefix. Formula-like CSV cells receive a leading apostrophe so that their
contents are treated as text by spreadsheet readers. This action does not create
a CVE record from an existing grant.

### READ

Retrieves the selected owner message as raw RFC 5322 MIME without marking it read and stores it as loot.
The exact composite response ID and requested same-origin content URL are
validated before the result is accepted. The module rejects inline SOAP content,
which can normalize the original message's line endings.
This action does not create a CVE record from an existing grant.

### REVOKE

Uses owner authority to remove the exact selected allow ACE. Success requires
an acknowledged revoke and an ACL read confirming absence. An unacknowledged
revoke remains indeterminate. It does not report revocation as a vulnerability.

## Scenarios

### ZCS 10.1.21 Network Edition on Ubuntu 22.04 x64 - acknowledged grant and cleanup

The December 4 source-checkout run exercised the revised recovery handling.
The same real lab also passed a duplicate-grant interleaving, an injected late
request completion, and a test-process SIGKILL immediately after the server
committed the grant. The receipt survived, fresh module instances revoked the
selected grants, the complete ACL returned to baseline, and delegated access
was denied afterward. Those fault injections validate the recovery behavior;
they do not establish a maximum server request lifetime.

```text
GRANT_API => LEGACY_MAIL
[+] <target-host>:443 - The target appears to be vulnerable. GrantPermissionRequest is within its known affected range on 10.1.21
[*] Running module against <target-host>
[*] Running automatic check ("set AutoCheck false" to disable)
[+] The target appears to be vulnerable. GrantPermissionRequest is within its known affected range on 10.1.21
[*] Grant recovery receipt saved to <loot-path>
[+] Verified persistent loginAs grant from <victim> to <grantee> via GrantPermissionRequest; fresh grantee session accessed the owner mailbox
[*] Revoking the acknowledged loginAs grant with RevokePermissionRequest
[+] Verified removal of the selected loginAs allow entry
[*] Auxiliary module execution completed
```

The earlier captures below predate the recovery-receipt output.

### ZCS 10.1.16 Network Edition on Ubuntu 22.04 x64 - GRANT

The following output was captured on December 2 from the licensed ZCS
`10.1.16.GA.4655.UBUNTU22_64 NETWORK` lab. The December 3 source rerun also
verified both grant APIs, persistent access, LIST, both READ ID formats,
revocation, and exact ACL/message cleanup. Account credentials and network addresses
are redacted.

The test used the owner and grantee credentials, `REVOKE_AFTER=true`, and no
pre-existing grant. ACCOUNT and LEGACY_MAIL were exercised in the same console.

```text
msf auxiliary(admin/http/zimbra_loginas_delegation) > check

[+] <target-host>:443 - The target appears to be vulnerable. GrantRightsRequest is within its known affected range on 10.1.16
msf auxiliary(admin/http/zimbra_loginas_delegation) > run

[*] Running module against <target-host>
[*] Running automatic check ("set AutoCheck false" to disable)
[+] The target appears to be vulnerable. GrantRightsRequest is within its known affected range on 10.1.16
[+] Verified persistent loginAs grant from <victim> to <attacker> via GrantRightsRequest; fresh grantee session accessed the owner mailbox
[*] Revoking the loginAs grant created by this run with RevokeRightsRequest
[+] Verified cleanup of the loginAs grant created by this run
[*] Auxiliary module execution completed
msf auxiliary(admin/http/zimbra_loginas_delegation) > set GRANT_API LEGACY_MAIL

GRANT_API => LEGACY_MAIL
msf auxiliary(admin/http/zimbra_loginas_delegation) > run

[*] Running module against <target-host>
[*] Running automatic check ("set AutoCheck false" to disable)
[+] The target appears to be vulnerable. GrantPermissionRequest is within its known affected range on 10.1.16
[+] Verified persistent loginAs grant from <victim> to <attacker> via GrantPermissionRequest; fresh grantee session accessed the owner mailbox
[*] Revoking the loginAs grant created by this run with RevokePermissionRequest
[+] Verified cleanup of the loginAs grant created by this run
[*] Auxiliary module execution completed
```

Each grant was verified through a fresh grantee session and revoked before the
next run. The owner permission list matched its starting state afterward.

### ZCS 10.1.22 Network Edition on Ubuntu 22.04 x64 - fixed and legacy handlers

This December 3 capture predates recovery receipts and UUID-pinned recovery.
The host reports
`10.1.22.GA.4655.UBUNTU22_64 NETWORK`; its SOAP mailbox component reports
10.1.21 because the 10.1.22 release updates the proxy packages. The selected
owner/grantee grant was absent initially. `REVOKE_AFTER` was true, and an
independent permission query and fresh grantee session verified cleanup.

```text
GRANT_API => ACCOUNT
[*] <target-host>:443 - The target is not exploitable. GrantRightsRequest rejects loginAs on 10.1.21; select LEGACY_MAIL to assess the incomplete fix
[*] Running module against <target-host>
[*] Running automatic check ("set AutoCheck false" to disable)
[-] Auxiliary aborted due to failure: not-vulnerable: The target is not exploitable. GrantRightsRequest rejects loginAs on 10.1.21; select LEGACY_MAIL to assess the incomplete fix "set ForceExploit true" to override check result.
[*] Auxiliary module execution completed
ForceExploit => true
[*] Running module against <target-host>
[*] Running automatic check ("set AutoCheck false" to disable)
[!] The target is not exploitable. GrantRightsRequest rejects loginAs on 10.1.21; select LEGACY_MAIL to assess the incomplete fix ForceExploit is enabled, proceeding with exploitation.
[-] Auxiliary aborted due to failure: no-access: Unable to apply GrantRightsRequest: Zimbra SOAP fault service.PERM_DENIED
[*] Auxiliary module execution completed
ForceExploit => false
GRANT_API => LEGACY_MAIL
[+] <target-host>:443 - The target appears to be vulnerable. GrantPermissionRequest is within its known affected range on 10.1.21
[*] Running module against <target-host>
[*] Running automatic check ("set AutoCheck false" to disable)
[+] The target appears to be vulnerable. GrantPermissionRequest is within its known affected range on 10.1.21
[+] Verified persistent loginAs grant from <victim> to <grantee> via GrantPermissionRequest; fresh grantee session accessed the owner mailbox
[*] Revoking the loginAs grant created by this run with RevokePermissionRequest
[+] Verified cleanup of the loginAs grant created by this run
[*] Auxiliary module execution completed
```
