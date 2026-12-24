require 'rspec'

RSpec.describe 'WS-Discovery Information Discovery' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:mod) do
    load_and_create_module(
      module_type: 'auxiliary',
      reference_name: 'scanner/wsdd/wsdd_query'
    )
  end

  it 'sends a well-formed Probe message' do
    expect(Nokogiri::XML(mod.wsdd_probe).errors.map(&:to_s)).to be_empty
  end

  it 'builds a typed probe for wsdd and keeps the untyped one' do
    ns = { 'wsd' => 'http://schemas.xmlsoap.org/ws/2005/04/discovery' }
    typed = Nokogiri::XML(mod.wsdd_probe('wsdp:Device'))
    expect(typed.errors).to be_empty
    expect(typed.at_xpath('//wsd:Probe/wsd:Types', ns)&.text).to eq('wsdp:Device')
    expect(Nokogiri::XML(mod.wsdd_probe).at_xpath('//wsd:Probe/wsd:Types', ns)).to be_nil
  end
end
