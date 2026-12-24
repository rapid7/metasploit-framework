require 'rspec'

RSpec.describe 'NTP monlist scanner' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:mod) do
    load_and_create_module(
      module_type: 'auxiliary',
      reference_name: 'scanner/ntp/ntp_monlist'
    )
  end

  # struct info_monitor_1 (ntpd include/ntp_request.h), 72 bytes
  def monitor_entry(addr: 0, daddr: 0, v6_flag: 0, addr6: "\x00" * 16, daddr6: "\x00" * 16)
    [10, 5, 0, 42, addr, daddr, 0, 123, 3, 2].pack('NNNNNNNnCC') + [v6_flag].pack('V') + "\x00" * 4 + addr6 + daddr6
  end

  it 'reads the IPv6 addresses of entries with v6_flag set' do
    entries = [
      monitor_entry(addr: 0xc000020a, daddr: 0xc0000201),
      monitor_entry(v6_flag: 1, addr6: Rex::Socket.addr_aton('2001:db8::10'), daddr6: Rex::Socket.addr_aton('2001:db8::1'))
    ]
    data = [0x97, 0x00, 3, 42, entries.length, 72].pack('CCCCnn') + entries.join

    expect(mod.extract_peer_tuples(data)).to eq([
      ['192.0.2.10', 123, '192.0.2.1'],
      ['2001:db8::10', 123, '2001:db8::1']
    ])
  end

  it 'stops at a truncated entry' do
    entries = [
      monitor_entry(addr: 0xc000020a, daddr: 0xc0000201),
      monitor_entry(v6_flag: 1, addr6: Rex::Socket.addr_aton('2001:db8::10'), daddr6: Rex::Socket.addr_aton('2001:db8::1'))[0, 68]
    ]
    data = [0x97, 0x00, 3, 42, 2, 72].pack('CCCCnn') + entries.join

    expect(mod.extract_peer_tuples(data)).to eq([['192.0.2.10', 123, '192.0.2.1']])
  end
end
