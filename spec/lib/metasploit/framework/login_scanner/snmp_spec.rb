require 'spec_helper'
require 'openssl'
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

  subject(:snmp_scanner) do
    described_class.new(
      host: '192.0.2.10',
      port: 161,
      protocol: 'udp',
      version: '1',
      cred_details: detail_group
    )
  end

  def build_snmp_packet(community:, value_asn1:, error_status: 0, oid: '1.3.6.1.2.1.1.1.0', pdu_tag: 2, version: 0)
    version_asn1 = version.is_a?(OpenSSL::ASN1::ASN1Data) ? version : OpenSSL::ASN1::Integer(version)
    community_asn1 = community.is_a?(OpenSSL::ASN1::ASN1Data) ? community : OpenSSL::ASN1::OctetString(community)
    error_asn1 = error_status.is_a?(OpenSSL::ASN1::ASN1Data) ? error_status : OpenSSL::ASN1::Integer(error_status)

    OpenSSL::ASN1::Sequence([
      version_asn1,
      community_asn1,
      OpenSSL::ASN1::Set.new([
        OpenSSL::ASN1::Integer(1),
        error_asn1,
        OpenSSL::ASN1::Integer(0),
        OpenSSL::ASN1::Sequence([
          OpenSSL::ASN1::Sequence([
            OpenSSL::ASN1.ObjectId(oid),
            value_asn1
          ])
        ])
      ], pdu_tag, :IMPLICIT)
    ]).to_der
  end

  describe '#process_responses' do
    let(:sock) { double('Rex::Socket::Udp') }

    before do
      allow(snmp_scanner).to receive(:sock).and_return(sock)
      snmp_scanner.queued_results = []
    end

    it 'queues a valid read response with non-empty sysDescr.0 proof and error status 0' do
      pkt = build_snmp_packet(community: 'public', value_asn1: OpenSSL::ASN1::OctetString('Linux router 5.15'))
      allow(sock).to receive(:timed_recvfrom).and_return([pkt, ['AF_INET', 161, '192.0.2.10', '192.0.2.10']], [nil, nil])

      snmp_scanner.send(:process_responses, 0.01)

      expect(snmp_scanner.queued_results.length).to eq(1)
      expect(snmp_scanner.queued_results.first).to include(community: 'public', proof: 'Linux router 5.15')
    end

    it 'ignores read responses with a non-zero SNMP error status' do
      pkt = build_snmp_packet(community: 'secret', error_status: 2, value_asn1: OpenSSL::ASN1::OctetString('error'))
      allow(sock).to receive(:timed_recvfrom).and_return([pkt, ['AF_INET', 161, '192.0.2.10', '192.0.2.10']], [nil, nil])

      snmp_scanner.send(:process_responses, 0.01)

      expect(snmp_scanner.queued_results).to be_empty
    end

    it 'ignores read responses whose sysDescr.0 value is ASN.1 Null or an SNMPv2c exception' do
      null_pkt = build_snmp_packet(community: 'secret', value_asn1: OpenSSL::ASN1::Null(nil))
      nosuch_pkt = build_snmp_packet(community: 'scotty', version: 1, value_asn1: OpenSSL::ASN1::ASN1Data.new('', 0, :CONTEXT_SPECIFIC))
      allow(sock).to receive(:timed_recvfrom).and_return(
        [null_pkt, ['AF_INET', 161, '192.0.2.10', '192.0.2.10']],
        [nosuch_pkt, ['AF_INET', 161, '192.0.2.10', '192.0.2.10']],
        [nil, nil]
      )

      snmp_scanner.send(:process_responses, 0.01)

      expect(snmp_scanner.queued_results).to be_empty
    end

    it 'ignores read responses with an empty or whitespace-only sysDescr.0 string' do
      pkt = build_snmp_packet(community: 'secret', value_asn1: OpenSSL::ASN1::OctetString('   '))
      allow(sock).to receive(:timed_recvfrom).and_return([pkt, ['AF_INET', 161, '192.0.2.10', '192.0.2.10']], [nil, nil])

      snmp_scanner.send(:process_responses, 0.01)

      expect(snmp_scanner.queued_results).to be_empty
    end

    it 'ignores non-GetResponse PDUs and unexpected OIDs' do
      echo_pkt = build_snmp_packet(community: 'public', pdu_tag: 0, value_asn1: OpenSSL::ASN1::OctetString('echo'))
      wrong_oid_pkt = build_snmp_packet(community: 'public', oid: '1.3.6.1.2.1.1.5.0', value_asn1: OpenSSL::ASN1::OctetString('hostname'))
      allow(sock).to receive(:timed_recvfrom).and_return(
        [echo_pkt, ['AF_INET', 161, '192.0.2.10', '192.0.2.10']],
        [wrong_oid_pkt, ['AF_INET', 161, '192.0.2.10', '192.0.2.10']],
        [nil, nil]
      )

      snmp_scanner.send(:process_responses, 0.01)

      expect(snmp_scanner.queued_results).to be_empty
    end

    it 'ignores responses with non-Integer error-status or version fields' do
      str_error_pkt = build_snmp_packet(
        community: 'public',
        error_status: OpenSSL::ASN1::OctetString('abc'),
        value_asn1: OpenSSL::ASN1::OctetString('Linux router')
      )
      str_version_pkt = build_snmp_packet(
        community: 'public',
        version: OpenSSL::ASN1::OctetString('v1'),
        value_asn1: OpenSSL::ASN1::OctetString('Linux router')
      )
      allow(sock).to receive(:timed_recvfrom).and_return(
        [str_error_pkt, ['AF_INET', 161, '192.0.2.10', '192.0.2.10']],
        [str_version_pkt, ['AF_INET', 161, '192.0.2.10', '192.0.2.10']],
        [nil, nil]
      )

      snmp_scanner.send(:process_responses, 0.01)

      expect(snmp_scanner.queued_results).to be_empty
    end

    it 'ignores responses whose community or sysDescr.0 value is not an ASN.1 OctetString' do
      oid_val_pkt = build_snmp_packet(
        community: 'public',
        value_asn1: OpenSSL::ASN1.ObjectId('1.2.3.4')
      )
      app_val_pkt = build_snmp_packet(
        community: 'public',
        value_asn1: OpenSSL::ASN1::ASN1Data.new("\xC0\x00\x02\x01", 0, :APPLICATION)
      )
      non_octet_comm_pkt = build_snmp_packet(
        community: OpenSSL::ASN1::ObjectId('1.2.3.4'),
        value_asn1: OpenSSL::ASN1::OctetString('Linux router')
      )
      allow(sock).to receive(:timed_recvfrom).and_return(
        [oid_val_pkt, ['AF_INET', 161, '192.0.2.10', '192.0.2.10']],
        [app_val_pkt, ['AF_INET', 161, '192.0.2.10', '192.0.2.10']],
        [non_octet_comm_pkt, ['AF_INET', 161, '192.0.2.10', '192.0.2.10']],
        [nil, nil]
      )

      snmp_scanner.send(:process_responses, 0.01)

      expect(snmp_scanner.queued_results).to be_empty
    end

    it 'keeps error status 17 responses during the write probe phase for read-write detection' do
      pkt = build_snmp_packet(community: 'private', version: 1, error_status: 17, value_asn1: OpenSSL::ASN1::OctetString('Linux'))
      allow(sock).to receive(:timed_recvfrom).and_return([pkt, ['AF_INET', 161, '192.0.2.10', '192.0.2.10']], [nil, nil])

      snmp_scanner.send(:process_responses, 0.01, write_probe: true)

      expect(snmp_scanner.queued_results.length).to eq(1)
      expect(snmp_scanner.queued_results.first[:snmp_error]).to eq(17)
    end
  end

  describe '#scan!' do
    let(:sock) { double('Rex::Socket::Udp', send: 1, close: nil) }

    before do
      allow(snmp_scanner).to receive(:configure_socket) { snmp_scanner.sock = sock }
      allow(snmp_scanner).to receive(:sleep_between_attempts)
    end

    it 'yields no login results when responses lack sysDescr.0 or report an SNMP error' do
      err_pkt = build_snmp_packet(community: 'public', error_status: 2, value_asn1: OpenSSL::ASN1::Null(nil))
      allow(sock).to receive(:timed_recvfrom).and_return(
        [nil, nil],
        [err_pkt, ['AF_INET', 161, '192.0.2.10', '192.0.2.10']],
        [nil, nil]
      )

      results = []
      snmp_scanner.scan! { |res| results << res }

      expect(results).to be_empty
    end

    it 'yields a successful read-write result when read returns sysDescr.0 and write returns error 17' do
      read_pkt = build_snmp_packet(community: 'public', value_asn1: OpenSSL::ASN1::OctetString('Cisco IOS'))
      write_pkt = build_snmp_packet(community: 'public', version: 1, error_status: 17, value_asn1: OpenSSL::ASN1::OctetString('Cisco IOS'))
      allow(sock).to receive(:timed_recvfrom).and_return(
        [nil, nil],
        [read_pkt, ['AF_INET', 161, '192.0.2.10', '192.0.2.10']],
        [nil, nil],
        [nil, nil],
        [write_pkt, ['AF_INET', 161, '192.0.2.10', '192.0.2.10']],
        [nil, nil]
      )

      results = []
      snmp_scanner.scan! { |res| results << res }

      expect(results.length).to eq(1)
      expect(results.first.access_level).to eq('read-write')
      expect(results.first.proof).to eq('Cisco IOS')
    end
  end
end
