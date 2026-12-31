# Linux migration bootstrap

These position-independent stubs are supplied by Framework to Mettle's reusable
Linux injector. The injector starts the stub on a 16-byte-aligned private stack
with one pointer argument: `eax` on x86, `rdi` on x64, `r0` on ARM, `x0` on
AArch64, or `a0` on MIPS. It points to four native-width words containing the
image base, absolute ELF entry point, inherited transport descriptor (or -1),
and readiness/release channel pointer.

The parent stops at a breakpoint with the fork result in the native syscall
return registers. The child constructs the Mettle process-image startup stack
and enters the ELF image. Mettle transfers TCP descriptors with `SCM_RIGHTS`
before executing the stub; HTTP(S) images reconnect using their embedded
configuration. All transports use the same bootstrap.

Build all seven checked-in templates with the same GCC musl toolchains used to
build Mettle:

```sh
python3 external/source/shellcode/linux/migrate/build.py \
  --toolchain-root ../msp-287/build/tools/musl-cross
```

The script rejects unresolved relocations and writes the `.text` sections to
`data/shellcode/linux/migrate_<architecture>.bin`. The assembly sources remain
the authoritative implementation; no assembler is needed at Framework runtime.
