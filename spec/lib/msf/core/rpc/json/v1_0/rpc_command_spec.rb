require 'spec_helper'
require 'msf/core/rpc/json/v1_0/rpc_command'

RSpec.describe Msf::RPC::JSON::V1_0::RpcCommand do
  let(:framework) { double('framework') }
  subject(:command) { described_class.new(framework) }

  describe '#register_method' do
    it 'raises RuntimeError because v1.0 methods come from legacy RPC handlers' do
      expect { command.register_method(:anything) }
        .to raise_error(RuntimeError, /register_method is not implemented/)
    end
  end

  describe '#execute' do
    let(:legacy_service) { command.instance_variable_get(:@legacy_rpc_service) }

    it 'dispatches group.method to the matching rpc_<method> handler and stringifies hash keys in Array params' do
      module_handler = legacy_service.handlers['module']
      expect(module_handler).to receive(:rpc_info).with('exploit', { 'name' => 'test' }).and_return({ 'name' => 'test' })

      result = command.execute('module.info', ['exploit', { name: 'test' }])
      expect(result).to eq({ 'name' => 'test' })
    end

    it 'prefers rpc_<method>_noauth when the handler defines a noauth variant' do
      health_handler = legacy_service.handlers['health']
      expect(health_handler).to receive(:rpc_check_noauth).and_return({ status: 'UP' })

      expect(command.execute('health.check', nil)).to eq({ status: 'UP' })
    end

    it 'base64-encodes payload bytes on module.execute for payload modules' do
      module_handler = legacy_service.handlers['module']
      raw_bytes = "\x00\xff\x90".b
      allow(module_handler).to receive(:rpc_execute)
        .with('payload', 'linux/x64/exec', { 'CMD' => 'id' })
        .and_return({ 'payload' => raw_bytes })

      result = command.execute('module.execute', ['payload', 'linux/x64/exec', { CMD: 'id' }])
      expect(result['payload']).to eq(Base64.strict_encode64(raw_bytes))
    end

    it 'raises MethodNotFound when the group or method does not exist' do
      expect { command.execute('unknown.method', nil) }
        .to raise_error(Msf::RPC::JSON::MethodNotFound, /unknown\.method/)
      expect { command.execute('core.nonexistent', nil) }
        .to raise_error(Msf::RPC::JSON::MethodNotFound, /core\.nonexistent/)
    end
  end
end
