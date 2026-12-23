# How to Use Custom Payloads

Most payloads are generated entirely within the framework: Metasploit assembles the payload code, wraps it in whatever format the delivery method needs (shellcode, an executable, a script, or a command), and in most cases a session is opened back to Metasploit. There are also several supported ways to supply your own payload content instead, which is useful when working with artifacts produced by external toolchains, or when none of the built-in payloads fit what you need.

Each interface takes a different kind of input, so it helps to be clear about the categories first:

* **Shellcode** is raw, position-independent machine code with no executable container. It is delivered into a process and executed in memory, so it cannot depend on being loaded at a fixed address.
* **Executable files** are complete binaries with an executable container, such as a Windows PE executable or DLL, or an MSI package.
* **Commands** are strings that a shell on the target executes. Command payloads (`cmd/...`) and command stagers deliver payloads by running commands on the target; see [[How to use Command Stagers|./How-to-use-command-stagers.md]] and [[How to use Fetch Payloads|./How-to-use-fetch-payloads.md]]. None of the custom payload interfaces described here take commands as input.

One thing to keep in mind about all of these interfaces: the framework does not verify that what you supply matches the target. Give it shellcode for the wrong architecture, or an x64 binary for a 32-bit target, and it will deliver it as-is. It simply won't run.

## Interface Summary

| Interface | Accepts | Delivered as |
|-----------|---------|--------------|
| `generic/custom` payload | Raw payload bytes from a file (`PAYLOADFILE`) or a string (`PAYLOADSTR`) | Payload bytes, used as-is |
| `windows/custom` and `windows/x64/custom` stages | Shellcode from a file (`SHELLCODE_FILE`) | Shellcode stage, paired with a stager |
| `EXE::Custom` datastore option | Path to a complete executable file | That file, in place of a generated payload executable or DLL |
| `MSI::Custom` datastore option | Path to a complete MSI file | That file, in place of a generated MSI |

## The generic/custom Payload

`payload/generic/custom` is a generic payload, which means it is independent of platform and architecture. It accepts raw payload content in one of two ways:

* `PAYLOADFILE` - A local file whose contents are read as raw binary and used as the payload.
* `PAYLOADSTR` - A string used directly as the payload.

Set one or the other; if both are set, `PAYLOADSTR` takes precedence. The content is used exactly as provided - the framework does not wrap, encode, or otherwise transform it, and only the `none` encoder is compatible with this payload. Because `generic/custom` has no transport of its own, no payload handler is started and no session is created. You would use it when an exploit simply needs raw payload bytes.

As with other generic payloads, the target platform and architecture come from the `PLATFORM` and `ARCH` options, or from the associated exploit's target.

## Custom Shellcode Stages

`windows/custom` and `windows/x64/custom` are custom shellcode stages built on the `Msf::Payload::Custom` mixin. They read their content from a single option:

* `SHELLCODE_FILE` - A local file containing raw shellcode, read as binary.

Before the handler starts, the framework checks that the file exists and is readable, but it does not inspect the contents.

These stages can be paired with the standard Windows stagers, producing payloads such as `windows/x64/custom/reverse_tcp`. They can also be used as the stage of a fetch payload, which delivers an executable combining a Windows stager with your shellcode. Those payloads are named `cmd/windows/<protocol>/<arch>/custom/<stager>` under the `http`, `https`, `ftp`, `tftp`, and `smb` protocols, and `cmd/windows/powershell/custom/<stager>` under the `powershell` adapter. See [[How to use Fetch Payloads|./How-to-use-fetch-payloads.md]] for how fetch payloads work.

Both the standalone stages and the fetch-payload forms are limited to Windows, x86 and x64.

Stages based on `Msf::Payload::Custom` use the `custom` session type, which exists only to acknowledge delivery. As soon as the stage has been sent, the session cleans itself up, prints `Custom stage sent; session has been closed`, and closes the connection. There is no interactive or post-exploitation session to work with afterwards.

## Custom Executables: EXE::Custom and MSI::Custom

`EXE::Custom` is not a payload module at all. It is an advanced datastore option registered by the `Msf::Exploit::EXE` mixin, which many exploit modules include, so you set it on the exploit rather than on a payload. Command stagers are implemented with `Msf::Exploit::CmdStager`, which includes `Msf::Exploit::EXE`, so command-stager-based exploits accept `EXE::Custom` as well.

When `EXE::Custom` points at a local file, an exploit that would normally generate a payload executable or DLL delivers that file's contents instead. Two things follow from that:

* The framework does not create a handler for the custom binary. Reading the file sets the `DisablePayloadHandler` option and prints `Using custom payload <path>, no handler will be created!`; the framework makes no attempt to wait for a session from the delivered file. Any callback behavior has to be handled outside of the framework.
* The payload you selected for the exploit is not embedded in the delivered file. Matching the file's format and architecture to the target is entirely up to you. A few modules place additional requirements on custom binaries - some of the UAC bypass modules, for example, expect a DLL - and document them in their own module documentation.

`MSI::Custom` works the same way for modules that generate MSI packages: the file at the given path is used in place of a generated MSI.
