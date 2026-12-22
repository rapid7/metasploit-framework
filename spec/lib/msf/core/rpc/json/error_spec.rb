require 'spec_helper'
require 'msf/core/rpc/json/error'

RSpec.describe Msf::RPC::JSON do
  describe Msf::RPC::JSON::RpcError do
    describe '#to_h' do
      it 'serializes code and message without data when data is nil' do
        error = described_class.new(-32001, 'Custom failure')
        expect(error.to_h).to eq({ code: -32001, message: 'Custom failure' })
      end

      it 'preserves primitive and structured data values directly' do
        [
          'detail',
          42,
          3.14,
          %w[a b],
          { key: 'value' }
        ].each do |data|
          error = described_class.new(-32001, 'Custom failure', data: data)
          expect(error.to_h[:data]).to eq(data)
        end
      end

      it 'calls #to_h on objects that respond to to_h' do
        data_obj = Struct.new(:reason).new('invalid')
        error = described_class.new(-32001, 'Custom failure', data: data_obj)

        expect(error.to_h[:data]).to eq({ reason: 'invalid' })
      end

      it 'falls back to #to_s for objects without #to_h' do
        data_obj = Object.new
        allow(data_obj).to receive(:to_s).and_return('stringified-object')
        error = described_class.new(-32001, 'Custom failure', data: data_obj)

        expect(error.to_h[:data]).to eq('stringified-object')
      end
    end
  end

  describe 'standard JSON-RPC error subclasses' do
    it 'builds ParseError with code -32700' do
      err = Msf::RPC::JSON::ParseError.new(data: 'bad json')
      expect(err.code).to eq(Msf::RPC::JSON::PARSE_ERROR)
      expect(err.message).to include('Invalid JSON')
      expect(err.data).to eq('bad json')
    end

    it 'builds InvalidRequest with code -32600' do
      err = Msf::RPC::JSON::InvalidRequest.new
      expect(err.code).to eq(Msf::RPC::JSON::INVALID_REQUEST)
      expect(err.message).to include('not a valid Request object')
    end

    it 'builds MethodNotFound with formatted method name' do
      err = Msf::RPC::JSON::MethodNotFound.new('core.unknown')
      expect(err.code).to eq(Msf::RPC::JSON::METHOD_NOT_FOUND)
      expect(err.message).to eq('The method core.unknown does not exist.')
    end

    it 'builds InvalidParams with code -32602' do
      err = Msf::RPC::JSON::InvalidParams.new(data: { param: 'RHOSTS' })
      expect(err.code).to eq(Msf::RPC::JSON::INVALID_PARAMS)
      expect(err.data).to eq({ param: 'RHOSTS' })
    end

    it 'builds InternalError appending the underlying error' do
      err = Msf::RPC::JSON::InternalError.new('boom')
      expect(err.code).to eq(Msf::RPC::JSON::INTERNAL_ERROR)
      expect(err.message).to eq('Internal JSON-RPC error: boom')
    end
  end

  describe Msf::RPC::JSON::ServerError do
    it 'accepts codes within -32099..-32000' do
      err = described_class.new(-32050, 'Server problem', data: 'info')
      expect(err.code).to eq(-32050)
      expect(err.message).to eq('Server problem')
      expect(err.data).to eq('info')
    end

    it 'raises ArgumentError for codes outside -32099..-32000' do
      expect { described_class.new(-32100, 'Too low') }.to raise_error(ArgumentError, /invalid code -32100/)
      expect { described_class.new(-31999, 'Too high') }.to raise_error(ArgumentError, /invalid code -31999/)
    end
  end

  describe Msf::RPC::JSON::ApplicationServerError do
    it 'formats the message with code -32000' do
      err = described_class.new('timeout', data: { secs: 5 })
      expect(err.code).to eq(Msf::RPC::JSON::APPLICATION_SERVER_ERROR)
      expect(err.message).to eq('Application server error: timeout')
      expect(err.data).to eq({ secs: 5 })
    end
  end

  describe Msf::RPC::JSON::ErrorResponse do
    describe '.parse' do
      it 'parses symbolized error payloads by default' do
        raw = {
          jsonrpc: '2.0',
          id: 7,
          error: { code: -32601, message: 'Missing', data: { method: 'foo' } }
        }
        parsed = described_class.parse(raw)

        expect(parsed.id).to eq(7)
        expect(parsed.code).to eq(-32601)
        expect(parsed.message).to eq('Missing')
        expect(parsed.data).to eq({ method: 'foo' })
        expect(parsed.response).to eq(raw)
      end

      it 'parses string-keyed error payloads when symbolize_names is false' do
        raw = {
          'jsonrpc' => '2.0',
          'id' => 'req-1',
          'error' => { 'code' => -32602, 'message' => 'Bad params', 'data' => %w[a] }
        }
        parsed = described_class.parse(raw, symbolize_names: false)

        expect(parsed.id).to eq('req-1')
        expect(parsed.code).to eq(-32602)
        expect(parsed.message).to eq('Bad params')
        expect(parsed.data).to eq(%w[a])
      end

      it 'handles responses where the error object is nil' do
        parsed = described_class.parse({ id: 9, error: nil })

        expect(parsed.id).to eq(9)
        expect(parsed.code).to be_nil
        expect(parsed.message).to be_nil
        expect(parsed.data).to be_nil
      end
    end
  end
end
