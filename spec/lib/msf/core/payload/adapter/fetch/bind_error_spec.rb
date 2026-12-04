require 'spec_helper'

RSpec.describe Msf::Payload::Adapter::Fetch do
  let(:harness_class) do
    Class.new do
      include Msf::Payload::Adapter::Fetch

      def initialize(datastore:, options:)
        @datastore = datastore
        @options = options
      end

      attr_reader :datastore, :options

      def cleanup_handler; end
    end
  end

  let(:datastore) do
    {
      'FETCH_SRVPORT' => 8080,
      'FETCH_SRVHOST' => '127.0.0.1',
      'FetchListenerBindPort' => nil,
      'FetchListenerBindAddress' => nil
    }
  end
  let(:options) { { 'FETCH_SRVPORT' => double('opt'), 'FETCH_SRVHOST' => double('opt') } }

  subject(:harness) { harness_class.new(datastore: datastore, options: options) }

  def capture_bind_error(&block)
    block.call
    nil
  rescue Rex::BindFailed => e
    e
  end

  describe '#with_fetch_bind_error_handling' do
    it 'returns the block result when binding succeeds' do
      expect(harness).not_to receive(:cleanup_handler)
      result = harness.with_fetch_bind_error_handling('127.0.0.1', 8080) { :service }
      expect(result).to eq(:service)
    end

    it 'names FETCH_SRVPORT and FETCH_SRVHOST when bind overrides are unset' do
      expect(harness).to receive(:cleanup_handler)
      error = capture_bind_error do
        harness.with_fetch_bind_error_handling('127.0.0.1', 8080) do
          raise Rex::BindFailed.new('127.0.0.1', 8080)
        end
      end

      expect(error).to be_a(Rex::BindFailed)
      expect(error.host).to eq('127.0.0.1')
      expect(error.port).to eq(8080)
      expect(error.message).to include('FETCH_SRVPORT (currently 8080, or FetchListenerBindPort)')
      expect(error.message).to include('FETCH_SRVHOST (currently 127.0.0.1, or FetchListenerBindAddress)')
    end

    it 'names FetchListenerBindPort and FetchListenerBindAddress when bind overrides are set' do
      datastore['FetchListenerBindPort'] = 9090
      datastore['FetchListenerBindAddress'] = '10.0.0.5'

      expect(harness).to receive(:cleanup_handler)
      error = capture_bind_error do
        harness.with_fetch_bind_error_handling('10.0.0.5', 9090) do
          raise Rex::BindFailed.new('10.0.0.5', 9090)
        end
      end

      expect(error).to be_a(Rex::BindFailed)
      expect(error.message).to include('FetchListenerBindPort (currently 9090)')
      expect(error.message).to include('FetchListenerBindAddress (currently 10.0.0.5)')
      expect(error.message).not_to include('FETCH_SRVPORT')
      expect(error.message).not_to include('FETCH_SRVHOST')
    end

    it 'names FetchListenerBindPort instead of FETCH_SRVPORT when FETCH_SRVPORT is not registered' do
      options.delete('FETCH_SRVPORT')

      expect(harness).to receive(:cleanup_handler)
      error = capture_bind_error do
        harness.with_fetch_bind_error_handling('127.0.0.1', 445) do
          raise Rex::BindFailed.new('127.0.0.1', 445)
        end
      end

      expect(error).to be_a(Rex::BindFailed)
      expect(error.message).to include('FetchListenerBindPort (currently 445)')
      expect(error.message).not_to include('FETCH_SRVPORT')
    end

    it 'preserves an existing Rex::BindFailed reason' do
      expect(harness).to receive(:cleanup_handler)
      error = capture_bind_error do
        harness.with_fetch_bind_error_handling('127.0.0.1', 8080) do
          raise Rex::BindFailed.new('127.0.0.1', 8080, reason: 'Interface eth0 not found')
        end
      end

      expect(error).to be_a(Rex::BindFailed)
      expect(error.message).to match(/Interface eth0 not found\. Failed to bind fetch server; check FETCH_SRVPORT/)
    end

    it 'translates Errno::EACCES into an option-aware Rex::BindFailed' do
      expect(harness).to receive(:cleanup_handler)
      error = capture_bind_error do
        harness.with_fetch_bind_error_handling('127.0.0.1', 80) do
          raise Errno::EACCES, 'bind(2) for 127.0.0.1:80'
        end
      end

      expect(error).to be_a(Rex::BindFailed)
      expect(error.host).to eq('127.0.0.1')
      expect(error.port).to eq(80)
      expect(error.message).to include('Permission denied')
      expect(error.message).to include('FETCH_SRVPORT (currently 80, or FetchListenerBindPort)')
    end
  end
end
