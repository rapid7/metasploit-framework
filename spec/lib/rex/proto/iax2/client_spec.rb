require 'spec_helper'

RSpec.describe Rex::Proto::IAX2::Client do
  subject(:client) { described_class.allocate }

  let(:sock) { instance_double(Rex::Socket::Udp) }
  let(:call) { Struct.new(:oseq).new(5) }

  before do
    client.sock = sock
    client.server_host = '192.0.2.10'
    client.server_port = Rex::Proto::IAX2::Constants::IAX2_DEFAULT_PORT
  end

  describe '#send_data' do
    it 'writes the packet to the connected socket without a peer address' do
      expect(sock).to receive(:write).with('pkt').and_return(3)
      expect(sock).not_to receive(:send)

      expect(client.send_data(call, 'pkt')).to eq(3)
    end

    it 'increments call.oseq modulo 256 by default' do
      allow(sock).to receive(:write).and_return(3)
      call.oseq = 0xff

      client.send_data(call, 'pkt')

      expect(call.oseq).to eq(0)
    end

    it 'leaves call.oseq unchanged when inc_seq is false' do
      allow(sock).to receive(:write).and_return(3)

      client.send_data(call, 'pkt', false)

      expect(call.oseq).to eq(5)
    end
  end
end
