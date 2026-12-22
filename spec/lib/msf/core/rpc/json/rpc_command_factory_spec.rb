require 'spec_helper'

RSpec.describe Msf::RPC::JSON::RpcCommandFactory do
  let(:framework) { double('framework') }

  describe '.create' do
    it 'creates a V1_0::RpcCommand for :v1, :v1_0, and :v10' do
      %i[v1 v1_0 v10].each do |version|
        command = described_class.create(version, framework)
        expect(command).to be_a(Msf::RPC::JSON::V1_0::RpcCommand)
        expect(command.framework).to eq(framework)
      end
    end

    it 'creates a v2.0 RpcCommand with demo methods for :v2 and :v2_0' do
      %i[v2 v2_0].each do |version|
        command = described_class.create(version, framework)
        expect(command).to be_a(Msf::RPC::JSON::RpcCommand)
        expect(command.execute('add', [4, 5])).to eq(9)
        expect(command.execute('add_alias', [10, 2])).to eq(12)

        initial = command.execute('get_instance_rand_num', nil)
        expect(initial).to be_between(0, 100)
        expect(command.execute('add_instance_rand_num', [5])).to eq(initial + 5)
      end
    end

    it 'raises ArgumentError for an unknown RPC version' do
      expect { described_class.create(:v99, framework) }
        .to raise_error(ArgumentError, /invalid RPC version v99/)
    end
  end
end
