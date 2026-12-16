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

  it 'probes for wsdp:Device' do
    types = Nokogiri::XML(mod.wsdd_probe).at_xpath('//wsd:Probe/wsd:Types', 'wsd' => 'http://schemas.xmlsoap.org/ws/2005/04/discovery')
    expect(types&.text).to eq('wsdp:Device')
  end
end
