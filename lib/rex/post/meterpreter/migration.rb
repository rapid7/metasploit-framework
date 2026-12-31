# frozen_string_literal: true

module Rex::Post::Meterpreter::Migration
  FORK_STUB = 3

  # Shared with Mettle's mettle/src/base_inject.h. Windows retains IDs 1/2.
  ARCHITECTURES = {
    'x86' => { id: 1, triple: 'i486-linux-musl' }.freeze,
    'x64' => { id: 2, triple: 'x86_64-linux-musl' }.freeze,
    'armle' => { id: 3, triple: 'armv5l-linux-musleabi' }.freeze,
    'aarch64' => { id: 4, triple: 'aarch64-linux-musl' }.freeze,
    'mipsle' => { id: 5, triple: 'mipsel-linux-muslsf' }.freeze,
    'mipsbe' => { id: 6, triple: 'mips-linux-muslsf' }.freeze,
    'mips64' => { id: 7, triple: 'mips64-linux-muslsf' }.freeze
  }.freeze
end
