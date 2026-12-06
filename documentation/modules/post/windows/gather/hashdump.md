## Vulnerable Application

The post/windows/gather/hashdump module functions similarly to Meterpreter's built-in hashdump command.
It reads the SAM database through the registry, decrypts the local user account hashes and prints them
along with any password hints.

Having this feature as a post module allows it to be used in different penetration testing scenarios.

To be able to use post/windows/gather/hashdump, you must meet these requirements:

* You are on a Meterpreter type session.
* The target is a Windows platform.
* It must be executed under the context of a high privilege account, such as SYSTEM.

### hashdump vs smart_hashdump

On a normal Windows host both modules dump the local account hashes from the SAM database, but they work
differently:

* `hashdump` only reads the SAM through the registry. It needs to already be running as SYSTEM and has
  no options to change that. It prints the hashes and password hints to the console and, if a database
  is connected, saves the hashes as credentials (see `creds`).
* `smart_hashdump` checks the privilege level, OS version and whether the host is a Domain Controller,
  then picks a method. On a Domain Controller it uses the Meterpreter priv extension (`priv.sam_hashes`)
  instead of the registry, because the registry method does not work there, and dumps the domain
  account hashes (NTDS) rather than local ones. Its `GETSYSTEM` option can try to elevate
  to SYSTEM first, and it also saves the hashes to a loot file in John the Ripper format.

Use `smart_hashdump` if you are not SYSTEM yet or the target is a Domain Controller.

## Verification Steps

1. Get a Meterpreter session on a Windows host running as `NT AUTHORITY\SYSTEM`
1. Do: `use post/windows/gather/hashdump`
1. Do: `set SESSION [session id]`
1. Do: `run`
1. You should see any password hints, then one line per local account in the format
   `username:RID:LM hash:NT hash:::`

## Scenarios

**Upgrading to Meterpreter**

To be able to use this module, a Meterpreter session is needed. To upgrade to a Meterpreter session, the
easiest way is to use the post/multi/manage/shell_to_meterpreter module. Or, you can try:

1. Use the exploit/multi/script/web_delivery module.
2. Manually generate a Meterpreter executable, upload it, and execute it.

**High Privilege Account**

Before using post/windows/gather/hashdump, there is a possibility you need to escalate your privileges.

There are a few common options to consider:

* Using a local exploit module. Or use Local Exploit Suggester, which automatically informs you
  which exploits might be suitable for the remote target.
* The getsystem command in Meterpreter.
* Stolen passwords.

If the module is not running as SYSTEM it fails with an error like
`This script requires the use of a SYSTEM user context (hint: migrate into service process)`.

**Hashdump From Multiple Sessions**

One major advantage of having hashdump as a post module is you can run it against multiple hosts easily.
Either set `SESSION` to each session ID and run the module again, or run it on every Meterpreter session
at once from msfconsole:

```
sessions -C "run post/windows/gather/hashdump"
```
