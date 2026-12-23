#!/usr/bin/env python3
"""Build the position-independent Linux migration bootstrap templates."""

import argparse
import os
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[4]
TARGETS = {
    'x86': ('i486-linux-musl', 'x86.S'),
    'x64': ('x86_64-linux-musl', 'x64.S'),
    'armle': ('armv5l-linux-musleabi', 'armle.S'),
    'aarch64': ('aarch64-linux-musl', 'aarch64.S'),
    'mipsle': ('mipsel-linux-muslsf', 'mips.S'),
    'mipsbe': ('mips-linux-muslsf', 'mips.S'),
    'mips64': ('mips64-linux-muslsf', 'mips.S'),
}

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--toolchain-root', type=Path, required=True, help='musl-cross directory containing bin/<triple>-gcc')
args = parser.parse_args()
output = ROOT / 'data/shellcode/linux'
output.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(prefix='msf-migrate-build-') as temporary:
    for architecture, (triple, source) in TARGETS.items():
        prefix = str(args.toolchain_root.resolve() / 'bin' / (triple + '-'))
        obj = Path(temporary) / (architecture + '.o')
        linked = Path(temporary) / (architecture + '.elf')
        subprocess.run([prefix + 'gcc', '-c', '-x', 'assembler-with-cpp', '-nostdlib', '-o', str(obj), str(HERE / source)], check=True)
        linker_options = ['-m', 'elf64btsmip'] if architecture == 'mips64' else []
        subprocess.run([prefix + 'ld', *linker_options, '-Ttext=0', '--entry=_start', '--build-id=none', '-o', str(linked), str(obj)], check=True)
        relocations = subprocess.check_output([prefix + 'readelf', '-r', str(linked)], text=True, env={**os.environ, 'LC_ALL': 'C'})
        if 'There are no relocations' not in relocations:
            raise RuntimeError(f'{architecture} bootstrap contains unresolved relocations: {relocations}')
        destination = output / ('migrate_' + architecture + '.bin')
        subprocess.run([prefix + 'objcopy', '-O', 'binary', '-j', '.text', str(linked), str(destination)], check=True)
        print(f'{architecture}: {destination.stat().st_size} bytes')
