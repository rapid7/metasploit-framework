require 'spec_helper'
require 'metasploit/framework/login_scanner/snmp'

RSpec.describe Metasploit::Framework::LoginScanner::SNMP do
  let(:public) { 'public' }
  let(:private) { nil }

  let(:pub_comm) {
    Metasploit::Framework::Credential.new(
        paired: false,
        public: public,
        private: private
    )
  }

  let(:invalid_detail) {
    Metasploit::Framework::Credential.new(
        paired: true,
        public: nil,
        private: nil
    )
  }

  let(:detail_group) {
    [ pub_comm ]
  }

  subject(:snmp_scanner) {
    described_class.new
  }

  describe '#scan!' do
    let(:queue_size) { 5 }
    let(:communities) { Array.new(credential_count) { |i| "community#{i}" } }
    let(:version) { '1' }
    let(:sent) { [] }

    let(:scanner) do
      described_class.new(
        host: '127.0.0.1',
        port: 161,
        version: version,
        queue_size: queue_size,
        stop_on_success: false,
        bruteforce_speed: 5,
        cred_details: communities.map { |community| Metasploit::Framework::Credential.new(public: community, paired: false) }
      )
    end

    before(:each) do
      allow(scanner).to receive(:configure_socket)
      allow(scanner).to receive(:process_responses)
      allow(scanner).to receive(:send_snmp_read_request) { |snmp_version, community| sent << [snmp_version, community] }
    end

    # Below, at and just over the limit, then enough to flush the queue several times
    [1, 5, 6, 7, 12, 13, 40].each do |count|
      context "with #{count} credentials and a queue size of 5" do
        let(:credential_count) { count }

        it 'sends every community exactly once' do
          scanner.scan!

          expect(sent).to match_array(communities.map { |community| [:SNMPv1, community] })
        end

        context 'when scanning all versions' do
          let(:version) { 'all' }

          it 'sends every community exactly once per version' do
            scanner.scan!

            expect(sent).to match_array(%i[SNMPv1 SNMPv2c].product(communities))
          end
        end
      end
    end
  end

  describe '#send_snmp_request' do
    let(:listener) { UDPSocket.new.tap { |socket| socket.bind('127.0.0.1', 0) } }
    let(:scanner) { described_class.new(host: '127.0.0.1', port: listener.addr[1]) }

    after(:each) do
      scanner.shutdown_socket
      listener.close
    end

    it 'sends the packet over the connected UDP socket' do
      scanner.configure_socket
      scanner.send_snmp_request('snmp packet')

      expect(listener.wait_readable(5)).to be_truthy
      expect(listener.recvfrom(64).first).to eq('snmp packet')
    end
  end
end
