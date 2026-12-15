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
end
