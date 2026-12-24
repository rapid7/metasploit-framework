# -*- coding: binary -*-

require 'spec_helper'

RSpec.describe Msf::Auxiliary::IAX2 do
  subject(:mod) do
    mod_class = Class.new(Msf::Auxiliary) do
      include Msf::Auxiliary::IAX2
    end
    mod = mod_class.new
    mod.datastore['IAX_HOST'] = '192.0.2.10'
    mod
  end

  let(:call) { instance_double(Rex::Proto::IAX2::Call, register: true) }
  let(:client) { instance_double(Rex::Proto::IAX2::Client, create_call: call, shutdown: nil) }

  before(:each) do
    allow(Rex::Proto::IAX2::Client).to receive(:new).and_return(client)
  end

  describe '#connect' do
    it 'connects to the default IAX2 port' do
      mod.connect

      expect(Rex::Proto::IAX2::Client).to have_received(:new).with(hash_including(server_host: '192.0.2.10', server_port: 4569))
    end

    it 'connects to the port set in IAX_PORT' do
      mod.datastore['IAX_PORT'] = 4570

      mod.connect

      expect(Rex::Proto::IAX2::Client).to have_received(:new).with(hash_including(server_host: '192.0.2.10', server_port: 4570))
    end
  end
end
