require 'spec_helper'

RSpec.describe 'Msf::RPC constants and exceptions' do
  describe 'Msf::RPC::API_VERSION' do
    it 'is 1.0' do
      expect(Msf::RPC::API_VERSION).to eq('1.0')
    end
  end

  describe Msf::RPC::Exception do
    {
      400 => 'Bad Request',
      401 => 'Unauthorized',
      403 => 'Forbidden',
      404 => 'Not Found',
      500 => 'Internal Server Error',
      418 => 'Unknown Error'
    }.each do |code, expected_http_msg|
      it "maps status code #{code} to #{expected_http_msg.inspect}" do
        error = described_class.new(code, 'failure')

        expect(error.code).to eq(code)
        expect(error.message).to eq('failure')
        expect(error.http_msg).to eq(expected_http_msg)
      end
    end

    it 'preserves an explicit http_msg' do
      error = described_class.new(500, 'failure', 'Custom Message')

      expect(error.http_msg).to eq('Custom Message')
    end
  end

  describe Msf::RPC::ServerException do
    subject(:error) { described_class.new(500, 'boom', 'RuntimeError', ['a.rb:1']) }

    it 'stores the supplied error metadata' do
      expect(error.code).to eq(500)
      expect(error.error_message).to eq('boom')
      expect(error.error_class).to eq('RuntimeError')
      expect(error.error_backtrace).to eq(['a.rb:1'])
    end

    it 'formats error details in #to_s' do
      expect(error.to_s).to eq('RuntimeError boom ["a.rb:1"]')
    end
  end
end
