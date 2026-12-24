require 'spec_helper'

RSpec.describe Msf::RPC::JSON::Response do
  describe '.parse' do
    it 'parses symbolized keys by default' do
      raw = { jsonrpc: '2.0', id: 1, result: { version: '6.5' } }
      parsed = described_class.parse(raw)

      expect(parsed).to be_a(described_class)
      expect(parsed.id).to eq(1)
      expect(parsed.result).to eq({ version: '6.5' })
      expect(parsed.response).to eq(raw)
    end

    it 'parses string keys when symbolize_names is false' do
      raw = { 'jsonrpc' => '2.0', 'id' => 'abc', 'result' => %w[one two] }
      parsed = described_class.parse(raw, symbolize_names: false)

      expect(parsed.id).to eq('abc')
      expect(parsed.result).to eq(%w[one two])
      expect(parsed.response).to eq(raw)
    end
  end

  describe '#initialize' do
    it 'defaults response to nil' do
      res = described_class.new(id: 2, result: 'ok')
      expect(res.id).to eq(2)
      expect(res.result).to eq('ok')
      expect(res.response).to be_nil
    end
  end
end
