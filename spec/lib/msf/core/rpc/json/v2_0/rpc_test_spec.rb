require 'spec_helper'
require 'msf/core/rpc/json/v2_0/rpc_test'

RSpec.describe Msf::RPC::JSON::V2_0::RpcTest do
  subject(:rpc_test) { described_class.new }

  describe '.add' do
    it 'returns the sum of two numbers' do
      expect(described_class.add(2, 3)).to eq(5)
    end
  end

  describe '#get_instance_rand_num' do
    it 'returns an Integer' do
      expect(rpc_test.get_instance_rand_num).to be_a(Integer)
    end

    it 'returns a value within 0..100' do
      expect(rpc_test.get_instance_rand_num).to be_between(0, 100)
    end
  end

  describe '#add_instance_rand_num' do
    it 'adds the argument to the instance random number and returns the updated value' do
      initial = rpc_test.get_instance_rand_num

      expect(rpc_test.add_instance_rand_num(7)).to eq(initial + 7)
      expect(rpc_test.get_instance_rand_num).to eq(initial + 7)
    end
  end
end
