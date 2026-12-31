# Meterpreter YAML Aliases

The `meterpreter_aliases` plugin adds client-side commands to Meterpreter consoles from a versioned YAML configuration.
An alias can invoke a post module or local exploit with structured options, expand a Meterpreter console command, or run
a Meterpreter resource file.

## Loading

Load the bundled aliases:

```text
msf > load meterpreter_aliases
```

Load a custom alias file instead:

```text
msf > load meterpreter_aliases Config=/absolute/path/to/aliases.yml
```

The plugin attaches aliases to existing Meterpreter sessions and sessions opened after the plugin is loaded. Use
`meterpreter_aliases` in the framework console or `aliases` in a Meterpreter console to list configured commands. Use
`meterpreter_aliases_reload` or `aliases_reload` after editing the active YAML file.

A reload validates every live console before installing a replacement. Invalid YAML, an unavailable module, a command
collision, or an interrupted installation leaves the previous configuration active. Built-in commands take precedence if
an extension loaded later introduces a conflicting name; the conflicting alias is disabled in that session.

## Managing Aliases in msfconsole

`meterpreter_alias` follows the standard alias plugin's create, view, force-replace, and clear syntax:

```text
msf > meterpreter_alias info_shortcut sysinfo
msf > meterpreter_alias info_shortcut
msf > meterpreter_alias -f info_shortcut "help sysinfo"
msf > meterpreter_alias -r recon /absolute/path/to/recon.rc
msf > meterpreter_alias -c info_shortcut
msf > meterpreter_alias -c *
```

These edits apply to existing and future sessions and remain in memory until the next reload. Use `meterpreter_alias -e`
to open the active YAML file in `$EDITOR` (default: `vi`) and reload it when the editor exits successfully. Use a custom
configuration file for persistent changes to bundled definitions. `-f` replaces an alias definition; it does not
override an existing Meterpreter command.

## Configuration

The top-level schema has a version and an alias map:

```yaml
version: 1
aliases:
  example:
    description: Run an example module
    platforms: [linux]
    module: post/linux/gather/enum_system
    positional:
      - option: TARGET_PATH
        required: true
    defaults:
      VERBOSE: false
    switches:
      "-x":
        description: Enable an optional behavior
        options:
          EXECUTE: true
```

Alias names must contain lowercase letters, numbers, dashes, and underscores and must begin with a letter. `aliases` and
`aliases_reload` are reserved, as are names that conflict with generated help or completion methods. Modules must exist
and must be post modules or local exploits. Positional arguments are applied in order to the named module options.
Required positional arguments must precede optional ones. Module aliases always run against the invoking Meterpreter
session; a configured `SESSION` value cannot change that binding.

Each configured switch sets one or more module options. Switches are single-letter flags such as `-x`; `-h` is supplied
automatically. Use `--` before positional values that begin with a hyphen. Option names are case-insensitive, and option
values must be strings, integers, booleans, or null.

Use exactly one of `module`, `command`, or `resource` in a definition. A `command` alias forwards its arguments to a
single Meterpreter command. A `resource` alias runs a local `.rc` file through the console's `resource` command.
Resource files can execute ERB and Ruby on the machine running Metasploit. Resource aliases accept no arguments.
The plugin resolves relative resource paths against the directory containing the YAML file, even if you later change
directories in the console. Module options such as `defaults` and `positional` apply only to `module` aliases.
The platform `"*"` makes an alias available on every Meterpreter platform.

```yaml
version: 1
aliases:
  info_shortcut:
    description: Show system information
    platforms: ["*"]
    command: sysinfo
  recon:
    description: Run local reconnaissance commands
    platforms: [linux]
    resource: recon.rc
```

## Architecture Options

An alias can derive module options from the operating-system architecture returned by embedded Linux `stdapi`:

```yaml
architecture_options:
  source: sysinfo
  values:
    x64:
      TARGET: 0
      PAYLOAD: linux/x64/meterpreter/reverse_tcp
    aarch64:
      TARGET: 2
      PAYLOAD: linux/aarch64/meterpreter/reverse_tcp
```

Defaults are applied first, followed by architecture options, selected switch options, and positional values. Later
values override earlier values. Handler options such as `LHOST` are inherited from the exploit that opened the current
session.

## Bundled Backdoor Alias

The bundled configuration contains `backdoor` as a disabled example. Install the prerequisite
`exploit/linux/persistence/elf` module, enable the commented `backdoor` definition in `meterpreter_aliases.yml`, and
reload the configuration before using these commands:

```text
meterpreter > backdoor <remote ELF path>
meterpreter > backdoor <remote ELF path> -x
```

The alias selects the Linux x86, x64, or AArch64 staged Meterpreter payload from `sysinfo`. `-x` enables
`PrependExecOnce` and the required Linux kernel compatibility setting.

## Bundled Execute-Assembly Alias

On Windows Meterpreter sessions, the bundled configuration provides:

```text
meterpreter > execute-assembly <local assembly path> ["assembly arguments"]
```

The alias invokes `post/windows/manage/execute_dotnet_assembly`. The assembly path is local to Metasploit. Pass
command-line arguments as one quoted value when the assembly requires them.

## Bundled Persistence Suggester Alias

The bundled `enum_persistence` alias invokes `post/multi/recon/persistence_suggester` for the current Linux, Windows, or
macOS Meterpreter session:

```text
meterpreter > enum_persistence
```
