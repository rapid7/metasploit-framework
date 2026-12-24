# frozen_string_literal: true

require 'spec_helper'

RSpec.describe Rex::Proto::MQTT::Client do
  subject(:client) { described_class.new(sock, client_id: 'msftest', read_timeout: 1) }

  let(:sock) { double('sock', put: nil) }

  describe '#connect' do
    it 'raises Timeout::Error when no CONNACK arrives' do
      allow(sock).to receive(:get_once).and_return(nil)

      expect { client.connect }.to raise_error(::Timeout::Error)
    end

    it 'returns the CONNACK the server sent' do
      allow(sock).to receive(:get_once).and_return(::MQTT::Packet::Connack.new(return_code: 5).to_s)

      expect(client.connect.return_code).to eq(5)
    end
  end
end
