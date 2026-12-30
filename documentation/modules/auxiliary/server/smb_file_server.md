## Vulnerable Application

This module is not an exploit. It starts a read-only SMB file server that shares a local directory,
the same way `tools/smb_file_server.rb` does, but as a Metasploit job that can be listed and stopped
with the `jobs` command. It is useful for staging files (tools, payloads, scripts) for Windows hosts
that can reach the attacker over SMB, e.g. `copy \\10.0.0.5\share\tool.exe C:\Windows\Temp\`.

The server is built on `RubySMB::Server` and the `RubySMB::Server::Share::Provider::Disk` share
provider. Files and subdirectories are served read-only; writes are rejected by the server.
The `Error in dskattr: NT_STATUS_NOT_SUPPORTED` line printed by `smbclient` after `ls` is expected:
RubySMB does not implement the free disk space query, and it does not affect listing or downloads.
SMBv2 and SMBv3 clients are supported. SMBv1 can be negotiated, but see the note in the Options
section.

Any SMB client can be used to verify it, for example `smbclient` from Samba
(`apt install smbclient`, `brew install samba`) or the Windows Explorer / `net use`.

## Verification Steps

1. Start msfconsole
1. Do: `use auxiliary/server/smb_file_server`
1. Do: `set SHARE_PATH /path/to/a/directory`
1. Do: `run`
1. The module runs as a background job and prints the UNC path of the share
1. Do: `smbclient //<SRVHOST>/share -N -c 'ls'` from another host
1. The contents of `SHARE_PATH` are listed and can be downloaded with `get`
1. Do: `jobs` and confirm the server is listed
1. Do: `jobs -k <id>` and confirm the server stops

## Options

### SHARE

The name of the share. It cannot contain spaces or slashes, and reserved names such as `IPC$`,
`ADMIN$` or `C$` are rejected. (Default: `share`)

Several jobs can listen on the same `SRVHOST`/`SRVPORT` to publish more than one share from one
server, as long as they use the same `SMBUser`, `SMBPass`, `ALLOW_ANONYMOUS`, `SMBDomain` and
dialect settings and their share names differ (case-insensitively). A job with different settings
on a port that is already in use fails with a `bad-config` error instead of changing the running
server.

### SHARE_PATH

The local directory to share. Subdirectories are shared as well. The module fails with a
`bad-config` error if the path is not an existing directory.

### SMBUser

The username clients must authenticate with. When unset (the default), the share can only be
accessed anonymously, matching `tools/smb_file_server.rb`. When set, anonymous access is denied
unless `ALLOW_ANONYMOUS` is enabled.

### SMBPass

The plaintext password for `SMBUser`.

### ALLOW_ANONYMOUS

Allow anonymous access even when `SMBUser` is set. (Default: `false`)

### SMBDomain

Advanced option. The domain name used in the NTLM exchange and the domain `SMBUser` belongs to.
(Default: `WORKGROUP`)

### SMB1, SMB2, SMB3

Advanced options to enable or disable each SMB dialect family. At least one must be enabled.
(Default: SMB2 and SMB3 on, SMB1 off)

Note that with RubySMB 3.3.25, SMBv1 tree connects from Samba's `smbclient` fail with an encoding
error inside RubySMB (`do_tree_connect_smb1`). `tools/smb_file_server.rb` behaves the same way, so
SMBv2/SMBv3 clients should be used.

## Scenarios

### macOS, smbclient 4.25.4, anonymous access on a non-default port

The shared directory contains `file.txt` and a `sub` directory with `nested.txt` and a 200 KB
`blob.bin`.

```
msf > use auxiliary/server/smb_file_server
msf auxiliary(server/smb_file_server) > set SHARE_PATH /tmp/smbtest/share
SHARE_PATH => /tmp/smbtest/share
msf auxiliary(server/smb_file_server) > set SHARE loot
SHARE => loot
msf auxiliary(server/smb_file_server) > set SRVHOST 127.0.0.1
SRVHOST => 127.0.0.1
msf auxiliary(server/smb_file_server) > set SRVPORT 4445
SRVPORT => 4445
msf auxiliary(server/smb_file_server) > run
[*] Auxiliary module running as background job 0.
[*] Server is running. Listening on 127.0.0.1:4445
[*] Sharing /tmp/smbtest/share as \\127.0.0.1\loot
[*] Non-default port, clients must connect to port 4445 (e.g. smbclient //127.0.0.1/loot -p 4445)
[*] Anonymous access is allowed
[*] Server started.
msf auxiliary(server/smb_file_server) > jobs

Jobs
====

  Id  Name                               Payload  Payload opts
  --  ----                               -------  ------------
  0   Auxiliary: server/smb_file_server

[*] Received SMB connection from 127.0.0.1
```

Client side:

```
$ smbclient //127.0.0.1/loot -p 4445 -N -c 'ls; cd sub; ls; get nested.txt got_nested.txt; get blob.bin got_blob.bin; cd ..; get file.txt got_file.txt'
Anonymous login successful
  .                                   D        0  Mon Dec 21 13:58:56 2026
  ..                                  D        0  Mon Dec 21 14:04:46 2026
  file.txt                            N       38  Mon Dec 21 13:58:56 2026
  sub                                 D        0  Mon Dec 21 13:58:56 2026
Error in dskattr: NT_STATUS_NOT_SUPPORTED
  .                                   D        0  Mon Dec 21 13:58:56 2026
  ..                                  D        0  Mon Dec 21 13:58:56 2026
  blob.bin                            N   200000  Mon Dec 21 13:58:56 2026
  nested.txt                          N       12  Mon Dec 21 13:58:56 2026
Error in dskattr: NT_STATUS_NOT_SUPPORTED
getting file \sub\nested.txt of size 12 as got_nested.txt (1.5 KiloBytes/sec) (average 1.5 KiloBytes/sec)
getting file \sub\blob.bin of size 200000 as got_blob.bin (13950.8 KiloBytes/sec) (average 8878.4 KiloBytes/sec)
getting file \file.txt of size 38 as got_file.txt (4.1 KiloBytes/sec) (average 6302.0 KiloBytes/sec)

$ shasum got_blob.bin share/sub/blob.bin
e665537c6db8f2d90c2c0395dbc26d2721a86182  got_blob.bin
e665537c6db8f2d90c2c0395dbc26d2721a86182  share/sub/blob.bin

$ smbclient //127.0.0.1/loot -p 4445 -N -c 'put client.sh x.sh'
Anonymous login successful
NT_STATUS_NOT_SUPPORTED opening remote file \x.sh
```

Stopping the server:

```
msf auxiliary(server/smb_file_server) > jobs -k 0
[*] Stopping the following job(s): 0
[*] Stopping job 0
[*] Server stopped.
msf auxiliary(server/smb_file_server) > jobs

Jobs
====

No active jobs.
```

### Requiring authentication

```
msf auxiliary(server/smb_file_server) > set SMBUser alice
SMBUser => alice
msf auxiliary(server/smb_file_server) > set SMBPass Passw0rd!
SMBPass => Passw0rd!
msf auxiliary(server/smb_file_server) > run
[*] Auxiliary module running as background job 1.
[*] Server is running. Listening on 127.0.0.1:4445
[*] Sharing /tmp/smbtest/share as \\127.0.0.1\loot
[*] Non-default port, clients must connect to port 4445 (e.g. smbclient //127.0.0.1/loot -p 4445)
[*] Authentication required as WORKGROUP\alice
[*] Server started.
```

```
$ smbclient //127.0.0.1/loot -p 4445 -N -c ls
session setup failed: NT_STATUS_LOGON_FAILURE

$ smbclient //127.0.0.1/loot -p 4445 -U 'alice%wrong' -c ls
session setup failed: NT_STATUS_LOGON_FAILURE

$ smbclient //127.0.0.1/loot -p 4445 -U 'alice%Passw0rd!' -c 'ls; get file.txt got_auth.txt'
  .                                   D        0  Mon Dec 21 13:58:56 2026
  ..                                  D        0  Mon Dec 21 14:04:48 2026
  file.txt                            N       38  Mon Dec 21 13:58:56 2026
  sub                                 D        0  Mon Dec 21 13:58:56 2026
Error in dskattr: NT_STATUS_NOT_SUPPORTED
getting file \file.txt of size 38 as got_auth.txt (7.4 KiloBytes/sec) (average 7.4 KiloBytes/sec)
```
