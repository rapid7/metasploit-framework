# frozen_string_literal: true

require 'rspec'
require 'mqtt'

RSpec.describe 'auxiliary/scanner/mqtt/connect' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:mod) do
    load_and_create_module(module_type: 'auxiliary', reference_name: 'scanner/mqtt/connect')
  end

  let(:mock_sock) { instance_double(Rex::Socket::Tcp) }
  let(:mock_client) { instance_double(Rex::Proto::MQTT::Client) }

  before(:each) do
    mod.datastore['RHOSTS'] = '127.0.0.1'
    mod.datastore['RPORT'] = 1883
    allow(mod).to receive(:connect)
    allow(mod).to receive(:disconnect)
    allow(mod).to receive(:sock).and_return(mock_sock)
    allow(mod).to receive(:vprint_status)
    allow(mod).to receive(:vprint_error)
    allow(mod).to receive(:print_good)
    allow(Rex::Proto::MQTT::Client).to receive(:new).with(mock_sock, anything).and_return(mock_client)
  end

  describe '#test_login' do
    it 'returns true and disconnects when CONNACK has return code 0' do
      connack = instance_double(MQTT::Packet::Connack, return_code: 0)
      expect(mock_client).to receive(:connect).and_return(connack)
      expect(mock_client).to receive(:disconnect)
      expect(mod).to receive(:disconnect)

      expect(mod.test_login('', '')).to be(true)
    end

    it 'returns false and disconnects when CONNACK has a non-zero return code' do
      connack = instance_double(MQTT::Packet::Connack, return_code: 5)
      expect(mock_client).to receive(:connect).and_return(connack)
      expect(mock_client).to receive(:disconnect)
      expect(mod).to receive(:disconnect)

      expect(mod.test_login('', '')).to be(false)
    end

    [
      ::Timeout::Error.new('No CONNACK received from MQTT server'),
      ::EOFError.new('end of file reached'),
      Errno::ENOTCONN.new,
      Rex::ConnectionTimeout.new('127.0.0.1', 1883),
      ::MQTT::ProtocolException.new('Invalid flags in PUBACK packet header')
    ].each do |error|
      it "rescues #{error.class}, logs the error, disconnects, and returns nil" do
        expect(mock_client).to receive(:connect).and_raise(error)
        expect(mod).to receive(:vprint_error).with(/#{Regexp.escape(error.message)}/)
        expect(mod).to receive(:disconnect)

        expect(mod.test_login('', '')).to be_nil
      end
    end

    it 'logs an error, disconnects, and returns nil when response is not a CONNACK packet' do
      non_connack = instance_double(MQTT::Packet::Disconnect)
      expect(mock_client).to receive(:connect).and_return(non_connack)
      expect(mock_client).to receive(:disconnect)
      expect(mod).to receive(:vprint_error).with(/Unexpected MQTT response/)
      expect(mod).to receive(:disconnect)

      expect(mod.test_login('', '')).to be_nil
    end

    it 'logs an error, disconnects, and returns nil when CONNACK has nil return_code' do
      incomplete_connack = instance_double(MQTT::Packet::Connack, return_code: nil)
      expect(mock_client).to receive(:connect).and_return(incomplete_connack)
      expect(mock_client).to receive(:disconnect)
      expect(mod).to receive(:vprint_error).with(/Unexpected MQTT response/)
      expect(mod).to receive(:disconnect)

      expect(mod.test_login('', '')).to be_nil
    end

    it 'preserves login result when client.disconnect raises Errno::EPIPE or Errno::ECONNRESET' do
      connack = instance_double(MQTT::Packet::Connack, return_code: 5)
      expect(mock_client).to receive(:connect).and_return(connack)
      expect(mock_client).to receive(:disconnect).and_raise(Errno::EPIPE)
      expect(mod).to receive(:vprint_error).with(/Broken pipe/)
      expect(mod).to receive(:disconnect)

      expect(mod.test_login('', '')).to be(false)
    end

    it 'preserves login result when ensure disconnect raises Errno::ENOTCONN or Errno::ECONNRESET' do
      connack = instance_double(MQTT::Packet::Connack, return_code: 0)
      expect(mock_client).to receive(:connect).and_return(connack)
      expect(mock_client).to receive(:disconnect)
      expect(mod).to receive(:disconnect).and_raise(Errno::ENOTCONN)
      expect(mod).to receive(:vprint_error).with(/not connected/i)

      expect(mod.test_login('', '')).to be(true)
    end
  end

  describe '#run_host' do
    it 'skips brute-forcing when test_login encounters a Timeout::Error' do
      expect(mock_client).to receive(:connect).and_raise(::Timeout::Error, 'No CONNACK received from MQTT server')
      expect(mod).not_to receive(:brute)

      expect { mod.run_host('127.0.0.1') }.not_to raise_error
    end

    it 'skips brute-forcing when anonymous login succeeds' do
      connack = instance_double(MQTT::Packet::Connack, return_code: 0)
      expect(mock_client).to receive(:connect).and_return(connack)
      expect(mock_client).to receive(:disconnect)
      expect(mod).to receive(:print_good).with('Does not require authentication')
      expect(mod).not_to receive(:brute)

      mod.run_host('127.0.0.1')
    end

    it 'skips brute-forcing when test_login receives a non-CONNACK packet' do
      non_connack = instance_double(MQTT::Packet::Disconnect)
      expect(mock_client).to receive(:connect).and_return(non_connack)
      expect(mock_client).to receive(:disconnect)
      expect(mod).not_to receive(:brute)

      expect { mod.run_host('127.0.0.1') }.not_to raise_error
    end

    it 'runs brute-forcing when anonymous login is rejected' do
      connack = instance_double(MQTT::Packet::Connack, return_code: 5)
      expect(mock_client).to receive(:connect).and_return(connack)
      expect(mock_client).to receive(:disconnect)
      expect(mod).to receive(:brute)

      mod.run_host('127.0.0.1')
    end
  end
end
