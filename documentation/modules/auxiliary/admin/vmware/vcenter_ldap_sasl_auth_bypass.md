## Vulnerable Application

CVE-2026-123903 affects VMware Directory Service (vmdir). A rejected LDAP SASL
SRP bind can leave the claimed SSO identity's access information attached to the
connection. Subsequent LDAP operations on that connection can use those
privileges. This differs from CVE-2026-123890, which uses the vmdir RPC service.

[VMSA-2026-0011](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39626)
lists fixes in vCenter 8.0 U3m, 9.0.2.0300, and 9.1.2. It also lists VMware Cloud
Foundation 5.2.5 and refers affected Telco products to KB463501. The public
[PoC](https://github.com/dinosn/CVE-2026-123903/tree/05b907aea84ea7179dbda772a009e255bbc11a43)
identifies 8.0 U3k and earlier. The module uses an active access comparison,
not a version-range guess. The bypass, administrator creation, credential
verification, and account cleanup have been reproduced over LDAP and LDAPS on
vCenter Server 8.0.2.00400 with an embedded Platform Services Controller. A
fixed-version negative test was not performed because patched installation media
was unavailable.

To reproduce the environment:

1. Obtain the vCenter Server Appliance 8.0.2.00400 installation media from the
   [Broadcom Support Portal](https://support.broadcom.com/).
1. Mount the installer ISO and run the VCSA installer for the workstation's
   operating system. Deploy the appliance to an ESXi lab host.
1. Complete both deployment stages, including network/DNS configuration, time
   synchronization, and SSO initialization. The default SSO domain is
   `vsphere.local`; record the domain if a different one is chosen.
1. Allow the Metasploit host to reach the appliance's TCP port 389 or 636. No
   account password is needed by this module. `CLAIM_UPN` must name an existing
   privileged SSO account.
1. For a patched control, deploy or update a separate appliance to one of the
   fixed versions above. Record its full version and build number.

The default `PROVE` action compares the Administrators group and the claimed
account's security descriptor against a separate anonymous connection. LDAP
success with an empty, access-filtered result does not establish vulnerability.
`ADD_ADMIN` creates an SSO user, adds it to Administrators, reads back membership,
and verifies the password using a separate LDAP connection. With the default
`DELETE_CREDS false`, it records the created credentials in the Framework database
when connected. An incomplete provisioning attempt triggers cleanup of the newly
created account. The initial LDAP Add includes a random `description` value used
to identify this run's entry. The module reads back its `objectGUID` and checks
both values before cleanup. If provisioning is interrupted, including a lost
Add or membership-update response, it reconnects through the bypass and verifies
ownership before attempting removal. If the original connection fails during
cleanup of a verified temporary account, the module retries cleanup once on a
fresh privileged connection. The ownership
reads and LDAP writes are separate operations; concurrent directory changes
after a read cannot be prevented.

The transport defaults are `SSL false` and `RPORT 389`. With these settings,
`ADD_ADMIN` sends the new account's password in plaintext during creation and
again during the separate password-verification bind. Use LDAPS for account
creation:

```text
set SSL true
set RPORT 636
```

LDAPS encrypts these exchanges, but the current Framework LDAP client does not
verify the server certificate or hostname. It therefore protects against passive
capture without authenticating the server against an active intermediary.
`DELETE_CREDS true` removes the account after verification; it does not change
the transport protection.

## Verification Steps

1. Start `msfconsole`.
1. Run `use auxiliary/admin/vmware/vcenter_ldap_sasl_auth_bypass`.
1. Run `set RHOSTS <vcenter-address>`.
1. Run `set SSL true` and `set RPORT 636` to use the recommended LDAPS transport.
1. Set `CLAIM_UPN` if the SSO domain or administrator principal differs from the
   default.
1. Run `check`. On a vulnerable appliance, expect `Vulnerable` and a reason
   describing protected data exposed after a rejected SASL bind.
1. Run `run`. Expect the same proof and a JSON evidence-loot path.
1. Run `set ACTION ADD_ADMIN`, `set DELETE_CREDS true`, and
   `set NEW_USERNAME <unused-test-username>`.
1. Run `run verbose=true`. Expect successful account creation, membership and
   password verification, followed by removal from Administrators and deletion.
   With an active Framework database, confirm that `creds` contains no credential
   records from this run.
1. Run the same action again with the same username. It should succeed again,
   confirming that the prior account was removed.
1. To exercise plaintext LDAP as well, repeat with `set SSL false` and
   `set RPORT 389`.
1. Set `CLAIM_UPN` to a nonexistent principal and repeat `check`. Expect `Unknown`
   because the required SRP exchange cannot be completed. Restore the valid principal.
1. If a patched control is available, repeat `check` against it. It must not report `Vulnerable`.
   A completed SRP exchange without increased directory access returns `Safe`
   for the configured principal; it does not establish that the appliance is patched.

## Options

### ACTION

`PROVE` is the default and performs directory reads only. `ADD_ADMIN` creates
and validates an SSO administrator. Both actions use the failed SASL bind.

### CLAIM_UPN

Existing privileged SSO principal to impersonate. Defaults to
`administrator@vsphere.local`. The principal's password is neither requested nor
recovered. Failed proof attempts can appear in authentication logs and may
interact with the configured account-lockout policy.

### BASE_DN

Optional SSO naming context. By default, the module finds the naming context
matching `CLAIM_UPN`'s domain in root DSE. Set this explicitly if discovery fails.

### NEW_USERNAME

SSO account name for `ADD_ADMIN`. If omitted, the module generates a realistic
username. The module refuses to reuse an account with the same username or UPN.

### NEW_PASSWORD

Password for `ADD_ADMIN`. If omitted, the module generates a 20-character
password containing upper- and lowercase letters, digits, and a special
character. Set this explicitly when the directory uses a customized password
policy.

### DELETE_CREDS

Defaults to `false`. When enabled for `ADD_ADMIN`, the module skips credential
database storage, removes its new account from Administrators, and deletes the
directory entry after verification. JSON evidence of the authentication bypass
is saved in either mode; it contains directory observations, not the newly
created account's credentials. Cleanup checks the account's ownership before changing
membership or deleting it, then reads back the entry and group to confirm removal.
An otherwise successful temporary-account action fails if cleanup cannot be
confirmed. Cleanup failures identify the account DN for manual inspection and
removal; they do not replace an earlier provisioning failure. With the default
setting, the verified account remains available for
use through normal vCenter authentication, and its credentials are recorded in
the Framework database when connected. If an active database returns no login
record, the module warns the operator. The verified credentials are also printed
to the console.

## Scenarios

### vCenter Server 8.0.2.00400 - temporary SSO administrator over LDAPS

This run used an appliance with an embedded Platform Services Controller and
the `vsphere.local` SSO domain. The module verified the bypass, created an SSO
administrator, verified group membership and password authentication, and removed
the temporary account. A second run reused the same username successfully. The
captured output below has terminal colors removed and the lab address replaced
with `192.0.2.235`. The Framework database was disabled, so credential persistence
was not tested.

```text
resource (/tmp/cve-2026-123903-review-retest.rc)> use auxiliary/admin/vmware/vcenter_ldap_sasl_auth_bypass
[*] Setting default action PROVE - view all 2 actions with the show actions command
resource (/tmp/cve-2026-123903-review-retest.rc)> set RHOSTS 192.0.2.235
RHOSTS => 192.0.2.235
resource (/tmp/cve-2026-123903-review-retest.rc)> set SSL true
[!] Changing the SSL option's value may require changing RPORT!
SSL => true
resource (/tmp/cve-2026-123903-review-retest.rc)> set RPORT 636
RPORT => 636
resource (/tmp/cve-2026-123903-review-retest.rc)> check
[+] 192.0.2.235:636 - The target is vulnerable. A rejected SASL bind as administrator@vsphere.local exposed protected vmdir data on the same connection
resource (/tmp/cve-2026-123903-review-retest.rc)> run verbose=true
[*] Running module against 192.0.2.235
[*] Running automatic check ("set AutoCheck false" to disable)
[+] The target is vulnerable. A rejected SASL bind as administrator@vsphere.local exposed protected vmdir data on the same connection
[+] A rejected SASL bind as administrator@vsphere.local exposed protected vmdir data on the same connection
[+] Saved authentication evidence to /tmp/msf-cve-2026-123903/loot/20261223083307_default_192.0.2.235_vmware.vmdir.lda_750874.json
[*] Auxiliary module execution completed
resource (/tmp/cve-2026-123903-review-retest.rc)> set ACTION ADD_ADMIN
ACTION => ADD_ADMIN
resource (/tmp/cve-2026-123903-review-retest.rc)> set DELETE_CREDS true
DELETE_CREDS => true
resource (/tmp/cve-2026-123903-review-retest.rc)> set NEW_USERNAME catherine.hoppe
NEW_USERNAME => catherine.hoppe
resource (/tmp/cve-2026-123903-review-retest.rc)> run verbose=true
[*] Running module against 192.0.2.235
[*] Running automatic check ("set AutoCheck false" to disable)
[+] The target is vulnerable. A rejected SASL bind as administrator@vsphere.local exposed protected vmdir data on the same connection
[+] A rejected SASL bind as administrator@vsphere.local exposed protected vmdir data on the same connection
[+] Saved authentication evidence to /tmp/msf-cve-2026-123903/loot/20261223083307_default_192.0.2.235_vmware.vmdir.lda_895289.json
[*] Creating SSO account catherine.hoppe@vsphere.local
[+] Verified the temporary SSO administrator account
[+] Remove cn=catherine.hoppe,cn=Users,dc=vsphere,dc=local from Administrators completed
[+] Delete cn=catherine.hoppe,cn=Users,dc=vsphere,dc=local completed
[*] Auxiliary module execution completed
```
