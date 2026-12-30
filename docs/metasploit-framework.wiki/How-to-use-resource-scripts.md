# Using Resource Scripts

Resource scripts automate repetitive `msfconsole` workflows by executing a sequence of console commands (and optional ERB or embedded `<ruby>...</ruby>` blocks) from a file.

## Running a resource script

### On startup with `-r`

Pass one or more resource files when starting `msfconsole` using `-r` (or `--resource`), or `-r -` to read commands from standard input:

```shell
msfconsole -r path/to/script.rc
```

### Inside `msfconsole` with `resource`

Run a resource script at any time from the `msfconsole` prompt using the `resource` command:

```msf
msf > resource path/to/script.rc
```

If a relative filename is given without a local match, `msfconsole` also checks Metasploit's built-in `scripts/resource` and `scripts/resource` under your resolved Metasploit configuration directory (`$MSF_CFGROOT_CONFIG/scripts/resource` when `MSF_CFGROOT_CONFIG` names an existing directory; otherwise `scripts/resource` under `.msf4` in the first existing directory among `HOME`, `LOCALAPPDATA`, `APPDATA`, and `USERPROFILE`—typically `~/.msf4/scripts/resource` on Linux/macOS, or `%LOCALAPPDATA%\.msf4\scripts\resource` on Windows when `HOME` is unset—falling back to expanded `~/.msf4/scripts/resource`, or `<install_root>.msf4/scripts/resource` if `~` cannot be expanded).

## Automatic startup with `msfconsole.rc`

If `msfconsole` is launched **without** `-r` / `--resource`, it automatically checks for `msfconsole.rc` in your Metasploit configuration directory. That directory is `$MSF_CFGROOT_CONFIG` when that variable names an existing directory; otherwise it is `.msf4` under the first of `HOME`, `LOCALAPPDATA`, `APPDATA`, or `USERPROFILE` that names an existing directory (normally `~/.msf4` on Linux and macOS), falling back to expanded `~/.msf4` (or `<install_root>.msf4` if `~` cannot be expanded). `msfconsole` checks for `msfconsole.rc` only in that resolved directory.

When present, `msfconsole.rc` executes every time `msfconsole` starts. This is useful for setting global defaults, loading [[Metasploit Plugins|How-To-Use-Plugins.md]], or starting default handlers automatically.

> Note: Passing `-r` / `--resource` on the command line skips `msfconsole.rc` so that only the explicitly specified resource script(s) execute.

### Example `msfconsole.rc`

Replace the placeholder `LHOST` address (`192.0.2.1`) with an address reachable by your target:

```msf
# Set global defaults
setg VERBOSE true
setg LHOST 192.0.2.1

# Start a background multi/handler listener
use exploit/multi/handler
set PAYLOAD linux/x64/meterpreter/reverse_tcp
set LPORT 4444
run -j
```

You can also use `msfconsole.rc` with `exploit/multi/script/web_delivery` or plugin commands, as described in [[Metasploit Plugins|How-To-Use-Plugins.md]].

## Creating a resource script with `makerc`

To save recent console commands to a resource file, use `makerc` with an explicit path (substituting your configuration directory path — `makerc` does not expand `~`):

```msf
msf > makerc /home/user/.msf4/msfconsole.rc
[*] Saving last 5 commands to /home/user/.msf4/msfconsole.rc ...
```

`makerc` overwrites the destination file if it already exists, and after an initial `makerc` call, each subsequent `makerc` saves only the commands entered since the previous `makerc` (not the full history since startup). Back up an existing `msfconsole.rc` or save to a separate path before merging commands.

## Embedded Ruby and ERB

`msfconsole` evaluates ERB directives across the entire file first, then processes the rendered output line by line—ignoring blank lines and `#` comments and executing console commands or `<ruby>...</ruby>` blocks for conditional or programmatic automation. Because ERB runs before comments are stripped, ERB directives inside `#` comment lines still execute:

```msf
<ruby>
run_single("setg LHOST 192.0.2.1")
</ruby>
```
