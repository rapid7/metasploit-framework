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

If a relative filename is given without a local match, `msfconsole` also checks Metasploit's built-in `scripts/resource` directory and `~/.msf4/scripts/resource`.

## Automatic startup with `msfconsole.rc`

If `msfconsole` is launched **without** `-r` / `--resource`, it automatically checks for `msfconsole.rc` in your Metasploit configuration directory (`~/.msf4/msfconsole.rc` on Linux and macOS, or inside `$MSF_CFGROOT_CONFIG` if set; on Windows, `%HOME%\.msf4\msfconsole.rc`, `%LOCALAPPDATA%\.msf4\msfconsole.rc`, `%APPDATA%\.msf4\msfconsole.rc`, or `%USERPROFILE%\.msf4\msfconsole.rc`).

When present, `msfconsole.rc` executes every time `msfconsole` starts. This is useful for setting global defaults, loading [[Metasploit Plugins|How-To-Use-Plugins.md]], or starting default handlers automatically.

> Note: Passing `-r` / `--resource` on the command line skips `~/.msf4/msfconsole.rc` so that only the explicitly specified resource script(s) execute.

### Example `~/.msf4/msfconsole.rc`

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

To save the commands you have entered since starting `msfconsole` to a resource file, use `makerc`:

```msf
msf > makerc ~/.msf4/msfconsole.rc
[*] Saving last 5 commands to /home/user/.msf4/msfconsole.rc ...
```

## Embedded Ruby and ERB

Resource scripts ignore blank lines and `#` comments, evaluate ERB directives, and support `<ruby>...</ruby>` blocks for conditional or programmatic console automation:

```msf
<ruby>
run_single("setg LHOST 192.0.2.1")
</ruby>
```
