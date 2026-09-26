## Vulnerable Application

This module targets an improper authorization vulnerability in Active Directory
Certificate Services (AD CS) known as **Certighost** (CVE-2026-54121). A
low-privileged domain user can nudge the CA into issuing a certificate that
binds a Domain Controller (DC) computer account by injecting attacker-controlled
`cdc` (client DC) and `rmd` (remote domain) request attributes at enrollment
time. Because the CA does not verify that the `cdc` target is a legitimate DC,
it performs an identity lookup ("chases") against an attacker-controlled host
and issues a certificate for the target DC. That certificate is then usable with
PKINIT to obtain a TGT for the DC account, from which the DC's NT hash and an
impersonated TGS can be recovered - the same post-issuance flow as Certifried
(CVE-2022-26923).

The module walks the following steps:

1. Check the current user's `ms-DS-MachineAccountQuota` permits a computer account
1. Create a computer account
1. Start the rogue chase responders that answer the CA's identity lookup (**not
   yet implemented - see "Outstanding work" below**)
1. Request a certificate for the new computer account, injecting the malicious
   `cdc` and `rmd` request attributes so the CA chases to `ROGUE_HOST`
1. Authenticate to the KDC as the DC computer account with the issued cert (PKINIT)
1. Retrieve the DC account's NT hash from the PAC's PAC_CREDENTIAL_INFO buffer
1. Escalate by S4U2Self-requesting a TGS impersonating a privileged domain user
1. Delete the computer account (only if the previous step succeeded, or if the
   current user is an administrator)

### Setup

Standing up a vulnerable AD CS instance follows the same procedure as the
Certifried module documentation (`cve_2022_26923_certifried.md`), with two
additions:

* The CA must be patched _below_ the Certighost fix so it still honours the
  `cdc`/`rmd` request attributes without validating them.
* `ROGUE_HOST` must be an address the CA can reach on `ROGUE_LDAP_PORT` and
  `ROGUE_LSA_PORT`. In a lab, the attacker box on the same subnet is fine; the
  CA must be able to complete the chase lookup against it.

### Outstanding work (scaffolding state)

**This module is currently scaffolding: it does not complete an end-to-end
attack against a vulnerable CA.** `start_rogue_responders` fails with
`Failure::NotFound` and returns pointers to the two listeners that still need
to be built:

* A rogue LDAP server on `ROGUE_LDAP_PORT`
  (`Rex::Proto::LDAP::Server` / `Msf::Exploit::Remote::LDAP::Server`) that
  answers the bind + specific search the CA issues for the chased object,
  returning a computer entry that carries `DC_NAME`'s identity
  (`sAMAccountName`, `objectSid`, `dNSHostName`, `SERVER_TRUST_ACCOUNT` in
  `userAccountControl`).
* A rogue LSA/SMB responder on `ROGUE_LSA_PORT` answering the
  `LsarLookupNames` / `LsarLookupSids` calls the CA makes while resolving
  the chased identity.

The exact query sequence (LDAP filters + attributes requested, and which LSA
calls fire) is under-specified in the public writeup and needs to be captured
against a live, unpatched AD CS lab before the responders can be implemented.
Once the sequence is known, the cleanest home for them is a dedicated mixin
(e.g. `Msf::Exploit::Remote::AdcsChaseResponder`) so they can be unit-tested
apart from the enrollment flow. The full comment block above
`start_rogue_responders` in the module source names the pieces.

## Verification Steps

Until the rogue responders are implemented, only the pre-issuance path is
exercisable:

1. `use admin/dcerpc/cve_2026_54121_certighost`
1. `run rhosts=<remote host> username=<username> password=<user password> domain=<FQDN domain name> dc_name=<DC hostname> ca=<CA Name> rogue_host=<attacker IP>`
1. The module authenticates SMB + LDAP, reads `ms-DS-MachineAccountQuota`,
   creates a computer account, then exits with `Failure::NotFound` from
   `start_rogue_responders`. The computer account is deleted in the `ensure`
   block using the operator's own credentials.

Full end-to-end verification steps will land alongside the responder
implementation.

## Options

### DC_NAME

Hostname of the domain controller to impersonate. Passed to LDAP / Kerberos
lookups and used as the target for the impersonated TGS. Required.

### ROGUE_HOST

Address the rogue directory listeners will bind to. The CA must be able to
reach this host on `ROGUE_LDAP_PORT` and `ROGUE_LSA_PORT`. Required.

### ROGUE_LDAP_PORT / ROGUE_LSA_PORT

Ports for the two rogue chase listeners. Default `389` and `445`. Only override
these when running multiple modules on the same host.

### SPN

Optional. Service Principal Name for an additional TGS request in the `PRIVESC`
action, in `service/host.fqdn` form. Regardless of this option, a
`cifs/<DC_NAME>.<DOMAIN>` TGS is always requested so the module can clean up
the temporary computer account.

### IMPERSONATE

The user whose identity to request via S4U2Self in the `PRIVESC` action.
Defaults to `Administrator`.

## Actions

### PRIVESC (default)

Full attack: request the cert, PKINIT for the DC's TGT, dump the DC NT hash,
S4U2Self a TGS impersonating `IMPERSONATE`.

### AUTHENTICATE

Request the cert and PKINIT to a TGT + dump the NT hash. Stops before the
S4U2Self impersonation.

### REQUEST_CERT

Request the cert only. Does not attempt PKINIT.

## Scenarios

### Current behaviour (scaffolding)

```
msf6 auxiliary(admin/dcerpc/cve_2026_54121_certighost) > run
[*] Requesting the ms-DS-MachineAccountQuota value to see if we can add any computer accounts...
[+] Successfully authenticated to LDAP (dc01.contoso.local:636)
[*] Creating computer account WKSTA-JDX58$
[*] Rogue chase responder would bind LDAP on 10.0.0.5:389 and LSA on 10.0.0.5:445, forging identity for DC01
[-] Auxiliary aborted due to failure: not-found: Rogue chase responder is not yet implemented. Capture the CA chase queries against an unpatched AD CS lab, then implement start_rogue_responders/stop_rogue_responders (see the comment block above this method).
[*] Deleting the computer account WKSTA-JDX58$
[*] Auxiliary module execution completed
```

### Full attack

Documented once the rogue chase responders are implemented.
