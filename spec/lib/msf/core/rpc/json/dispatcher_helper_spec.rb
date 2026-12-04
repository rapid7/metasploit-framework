require 'spec_helper'

RSpec.describe Msf::RPC::JSON::DispatcherHelper do
  let(:helper_class) do
    Class.new do
      include Msf::RPC::JSON::DispatcherHelper
    end
  end
  let(:framework) { double('framework') }

  subject(:helper) { helper_class.new }

  describe '#create_dispatcher' do
    it 'builds a Dispatcher configured with the command for the requested version' do
      dispatcher = helper.create_dispatcher(:v1, framework)

      expect(dispatcher).to be_a(Msf::RPC::JSON::Dispatcher)
      expect(dispatcher.framework).to eq(framework)
      expect(dispatcher.command).to be_a(Msf::RPC::JSON::V1_0::RpcCommand)
    end
  end

  describe '#get_dispatcher' do
    it 'creates and caches one dispatcher per RPC version' do
      dispatchers = {}

      first = helper.get_dispatcher(dispatchers, :v2, framework)
      second = helper.get_dispatcher(dispatchers, :v2, framework)

      expect(first).to be_a(Msf::RPC::JSON::Dispatcher)
      expect(second).to equal(first)
      expect(dispatchers.keys).to eq([:v2])
    end

    it 'keeps separate dispatchers for distinct versions' do
      dispatchers = {}

      v1_dispatcher = helper.get_dispatcher(dispatchers, :v1, framework)
      v2_dispatcher = helper.get_dispatcher(dispatchers, :v2, framework)

      expect(v1_dispatcher).not_to equal(v2_dispatcher)
      expect(v1_dispatcher.command).to be_a(Msf::RPC::JSON::V1_0::RpcCommand)
      expect(v2_dispatcher.command).to be_a(Msf::RPC::JSON::RpcCommand)
    end
  end
end
