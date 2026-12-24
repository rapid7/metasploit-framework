# -*- coding: binary -*-

require 'spec_helper'

RSpec.describe Rex::Proto::IPMI::Channel_Auth_Reply do
  it 'reads the OEM ID least significant byte first' do
    reply = [
      '0600ff07', '00', '00000000', '00000000', '10', '811c6320003800',
      '01a40403',
      'a20200', # OEM ID 674 (Dell)
      '00', '00'
    ].join
    info = described_class.new.read([reply].pack('H*'))
    expect(info.ipmi_oem_id).to eq(674)
  end
end
