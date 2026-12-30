require 'spec_helper'

RSpec.describe 'post/windows/gather/credentials/purevpn_cred_collector' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:mod) do
    load_and_create_module(
      module_type: 'post',
      reference_name: 'windows/gather/credentials/purevpn_cred_collector'
    )
  end

  let(:config) { double('config', getenvs: { 'ProgramData' => 'C:\\ProgramData' }) }
  let(:dir) { double('dir', entries: ['purevpn']) }
  let(:registry) { double('registry', splitkey: ['HKLM', 'SOFTWARE\\WOW6432Node\\OpenVPN']) }
  let(:default_location) { 'C:\\ProgramData\\purevpn\\config\\' }

  before do
    allow(registry).to receive(:query_value_direct).and_return(double(data: 'C:\\OpenVPN\\config'))
    allow(mod).to receive(:session).and_return(
      double('session', sys: double(config: config, registry: registry), fs: double(dir: dir))
    )
  end

  describe '#get_locations' do
    it 'returns only the detected locations when RPATH is not set' do
      expect(mod.get_locations).to eq([default_location, 'C:\\OpenVPN\\config\\'])
    end

    ['D:\\PureVPN', 'D:\\PureVPN\\'].each do |rpath|
      it "checks RPATH first when it is set to #{rpath}" do
        mod.datastore['RPATH'] = rpath

        expect(mod.get_locations).to eq(
          ['D:\\PureVPN\\config\\', 'D:\\PureVPN\\', default_location, 'C:\\OpenVPN\\config\\']
        )
      end
    end
  end
end
