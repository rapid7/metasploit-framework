## Vulnerable Application

The `post/windows/gather/hashdump` module functions similarly to Meterpreter's built-in hashdump command.

Having this feature as a post module allows it to be used in different penetration testing scenarios.

To be able to use `post/windows/gather/hashdump`, you must meet these requirements:

* You are on a Meterpreter type session.
* The target is a Windows platform.
* It must be executed under the context of a high privilege account, such as SYSTEM.

## Verification Steps

1. Obtain a Meterpreter session on Windows with SYSTEM privileges.
2. Use `post/windows/gather/hashdump`.
3. Set `SESSION` to your session number using `set SESSION 1`.
4. Run the module using `run`.

The module prints password hints, followed by one line per user in the format `name:rid:LMhash:NThash:::`.

## Options

This module has no options other than `SESSION`.

## Scenarios

**Upgrading to Meterpreter**

To be able to use this module, a Meterpreter session is needed.
To upgrade to a Meterpreter session, the easiest way is to use the post/multi/manage/shell_to_meterpreter module.
Or, you can try:

1. Use the exploit/multi/script/web_delivery module.
2. Manually generate a Meterpreter executable, upload it, and execute it.

**High Privilege Account**

Before using post/windows/gather/hashdump, there is a possibility you need to escalate your privileges.

There are a few common options to consider:

* Using a local exploit module. Or use Local Exploit Suggester, which automatically informs you
  which exploits might be suitable for the remote target.
* The getsystem command in Meterpreter.
* Stolen passwords.

**Hashdump From Multiple Sessions**

The module accepts a single `SESSION` value.
To use it with multiple sessions, run the module once per session by changing `SESSION`.

**Difference From smart_hashdump**

Both modules dump local account hashes from the SAM database.
This module reads them through the registry, which does not work on a domain controller, and it needs a SYSTEM session.
The post/windows/gather/smart_hashdump module also works on a domain controller, where it dumps the domain account database.
It has a GETSYSTEM option that tries to get SYSTEM privileges first, and it saves the hashes to a loot file in John the Ripper format.
