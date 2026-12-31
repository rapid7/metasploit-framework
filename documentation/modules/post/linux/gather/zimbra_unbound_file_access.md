## Vulnerable Application

CVE-2026-93640 affects Zimbra servers with the optional `zimbra-dnscache` role. Its sudo policy lets
the Unix `zimbra` account run `zmunbound` as root with a caller-selected configuration. The wrapper
passes its arguments to Unbound unchanged. An `include` directive can therefore open a root-readable
file; rejected tokens appear in the configuration parser's error output.

This post module requires an existing Linux shell or Meterpreter session as `zimbra`. The
private-configuration route is affected on ZCS 10.1.16 and 10.1.21 through 10.1.22; runtime testing
confirmed 10.1.16 and 10.1.22. ZCS 10.1.23 blocks all arguments to `zmunbound`, so this module stops
before creating its configuration. The [advisory][advisory] documents an incomplete fix: root
Unbound still reads the replaceable default configuration at `/opt/zimbra/conf/unbound.conf`. This
module does not modify that installed configuration. A mailbox password, administrator token, and
Network Edition license feature are unnecessary.

The configuration ends with an invalid keyword so Unbound exits during parsing. The installed DNS
cache remains running. After validating the parser output, the module saves the raw diagnostics and
a reconstruction, then removes its own temporary configuration. It creates neither loot file if
output exceeds 1 MiB, the forced error marker is missing, a reported source line exceeds 100,000, or
no recoverable tokens are present. This is a token disclosure primitive: whitespace, comments, recognized
Unbound words, and empty fields may be lost. Inspect the diagnostics before using reconstructed
credentials or keys. The module does not implement the separate logfile-append primitive.

Use an existing affected Zimbra installation with its original dnscache package and sudo policy.
Confirm the prerequisite without starting another DNS server:

```shell
sudo -n -u root -l /opt/zimbra/libexec/zmunbound -c /opt/zimbra/data/tmp/example.conf
```

## Verification Steps

1. Obtain a shell or Meterpreter session as the Unix `zimbra` account.
2. Ensure Framework's loot directory already exists and is protected from other users. For the
   default configuration, use `mkdir -p ~/.msf4/loot` and `chmod 700 ~/.msf4 ~/.msf4/loot`. The
   private writer requires creation and synchronization access; on POSIX, the directory and its
   ancestors must also be readable and searchable. On macOS, choose a directory whose resolved
   ancestors have no extended allow ACLs; mode bits alone do not satisfy this check. Avoid changing
   ACLs on shared system directories. On native Windows, provision the directory's
   ACL for the operator, SYSTEM, and Administrators only, and ensure the operator can list every
   resolved ancestor. The module checks its owner and DACL,
   rejects inherited grants to other users and unfamiliar ACE types, and checks each empty file
   before writing. It does not repair ACLs. Use a responsive local filesystem; a stalled kernel
   filesystem operation can delay job cancellation.
3. Run `use post/linux/gather/zimbra_unbound_file_access`.
4. Run `set SESSION <zimbra-session-id>`. For a shell session, approve its local session log and
   every Framework data service that may be selected while collection runs, then set
   `ALLOW_SHELL_RECORDING true`. The default refuses shell collection before contacting the target.
   Use Meterpreter when you require output capture that bypasses command-shell session recording.
5. Run `set FILEPATH /etc/shadow` and `run`.
6. Inspect the two printed loot paths. Confirm that the diagnostics refer to `/etc/shadow` and that
   the reconstruction contains account/hash fields. The module deliberately does not print their
   contents.
7. Confirm the original dnscache process is still running and the temporary configuration directory
   is gone.
8. Repeat with a nonexistent filename; it should fail without producing a vulnerability record or
   leaving a configuration behind.

## Options

### ALLOW_SHELL_RECORDING

Defaults to `false`. A command-shell session records raw process output through Framework
session events and any session log before this module can validate or save it. Framework resolves
its active data service for each event; changing services during a background run can send later
output to the new service. This option approves that live recorder route. Keep service selection
under your control for the entire run. Leave it disabled and use Meterpreter when that cannot be
ensured. Meterpreter process capture does not require this option.

### FILEPATH

One absolute file to include. The default is `/etc/shadow`. Control characters, quotes, backslashes,
and glob metacharacters are rejected because Unbound interprets its include operand as a
configuration value and can expand wildcards. Parser output is limited to 1 MiB before the session
receives it. A result exceeding that limit is rejected. The parser has a ten-second deadline.

### ZIMBRA_BASE

The installation directory. The default is `/opt/zimbra`.

### SUDO_PATH

The path to `sudo`. The default is `/usr/bin/sudo`.

### WRITABLE_DIR

A directory writable by `zimbra` for the private configuration. The default is
`/opt/zimbra/data/tmp`. These three path options accept letters, digits, slashes, dots, underscores,
and hyphens.

## Scenarios

### ZCS 10.1.16 Network Edition on Ubuntu 22.04 x64

The following retained console run used a `zimbra` command shell and the default `/etc/shadow` target.
It predates `ALLOW_SHELL_RECORDING`; current shell runs require that option as described above. Local
loot paths are shortened. The database was disabled, so inventory reporting warned while the two
private files remained available. The current helper skips module-owned inventory unless an
effective `WORKSPACE` is explicitly configured.

```text
msf > use post/linux/gather/zimbra_unbound_file_access
msf > set SESSION 1
SESSION => 1
msf > set FILEPATH /etc/shadow
FILEPATH => /etc/shadow
msf > run
[*] Reading "/etc/shadow" through the privileged configuration parser
[+] Parser diagnostics saved to <loot-directory>/zimbra_7f970cc91114aa3f62ae62089fecdeb5.txt
[+] Recovered tokens from 51 source lines; reconstruction saved to <loot-directory>/zimbra_18c87b1cc4fe5a0a38b0dd8d8d2ee79a
[!] Zimbra vulnerability inventory failed (RuntimeError)
[*] Post module execution completed
```

The command-shell and Meterpreter tests each recovered all 51 account/hash fields in the real shadow
file. A separate run reconstructed `/etc/ssh/ssh_host_ed25519_key` byte for byte. Missing-file and
already-readable-file controls produced no privilege-disclosure record. The original dnscache
process and configuration were unchanged, and every temporary target configuration was removed.

## Side Effects

The module creates and removes a private target-side configuration directory and invokes Unbound
through sudo. The invocation can appear in system logs. Recovered data is written to private local
Framework loot files. The module's loot reporter does not send file contents to a remote data
service. Use `set WORKSPACE <name>` (or `setg`) to enable module-owned inventory. A connected local
database may then record the loot paths and metadata; without that selection, the private files are
still saved. Local reporting uses PostgreSQL statement and lock limits; a stalled database connection
can outlast those limits. Vulnerability reports also require an explicit workspace, and a remote
destination must use verified HTTPS. Framework resolves remote inventory workspaces by name; do not
rename or reassign that workspace during a report. A failed remote report can leave a vulnerability
without its separate audit entry. Inspect the selected workspace before repeating collection.
Registering loot also grants Framework inventory users, including authenticated Web Service API
clients with access to that record, authority to move its file. A successful move changes the
printed path; a failed move may require reconciling the filesystem and database. Leave WORKSPACE
unset when the files must remain outside that movable inventory. Authenticated proxies are not used
for those reports because origin TLS does not
authenticate the proxy connection. Ordinary shell sessions also send raw command output through
Framework's session-event reporting and any configured session log; those records have their own
destination and retention. The active data service is resolved per event, so a service switch can
redirect later output. `ALLOW_SHELL_RECORDING true` approves those separate records for the duration
of collection. Use Meterpreter when that command-shell recording is undesirable. A
vulnerability is recorded only when the selected file was unreadable by the original session and the
privileged parser returned its tokens.

[advisory]: https://github.com/jburgess-r7/zimbra-vulnerability-tracker/blob/main/vulnerabilities/CVE-2026-93640.md
