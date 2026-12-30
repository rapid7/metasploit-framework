# -*- coding: binary -*-

require 'spec_helper'

RSpec.describe 'NAT-PMP External Address Scanner' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject do
    load_and_create_module(
      module_type: 'auxiliary',
      reference_name: 'gather/natpmp_external_address'
    )
  end

  before do
    allow(subject).to receive(:print_good)
    allow(subject).to receive(:print_error)
    allow(subject).to receive(:report_host)
    allow(subject).to receive(:report_service)
    allow(subject).to receive(:inside_workspace_boundary?).and_return(true)
  end

  it 'reports the external address from a 12 byte success reply' do
    subject.scanner_process("\x00\x80\x00\x00\x00\x00\x04\xd2\xc0\x00\x02\x07", '192.0.2.1', 5351)
    expect(subject).to have_received(:print_good).with('192.0.2.1:5351 -- external address 192.0.2.7')
    expect(subject).to have_received(:report_service)
  end

  it 'reports the service for an 8 byte error reply' do
    subject.scanner_process("\x00\x80\x00\x03\x00\x00\x04\xd2", '192.0.2.1', 5351)
    expect(subject).to have_received(:print_error)
    expect(subject).to have_received(:report_service)
  end

  it 'does not report the service for replies that are not NAT-PMP' do
    ['X', "\x05\x01\x00\x00\x00\x00\x04\xd2"].each do |data|
      subject.scanner_process(data, '192.0.2.1', 5351)
    end
    expect(subject).not_to have_received(:report_service)
  end

  describe '#get_external_address' do
    let(:udp_sock) { double('udp_sock', sendto: nil) }

    it 'skips replies that are not NAT-PMP' do
      allow(udp_sock).to receive(:timed_recvfrom).and_return(
        ['X'], ["\x00\x80\x00\x00\x00\x00\x04\xd2\xc0\x00\x02\x07"]
      )
      expect(subject.get_external_address(udp_sock, '192.0.2.1', 5351)).to eq('192.0.2.7')
    end

    it 'stops on an error reply' do
      allow(udp_sock).to receive(:timed_recvfrom).and_return(["\x00\x80\x00\x03\x00\x00\x04\xd2"], nil)
      expect(subject.get_external_address(udp_sock, '192.0.2.1', 5351)).to be_nil
      expect(udp_sock).to have_received(:timed_recvfrom).once
    end
  end
end
