require 'spec_helper'

RSpec.describe Msf::Payload::Adapter::Fetch::Server::TFTP do
  let(:harness_class) do
    Class.new do
      include Msf::Payload::Adapter::Fetch
      include Msf::Payload::Adapter::Fetch::Server::TFTP

      def initialize(datastore:, options:)
        @datastore = datastore
        @options = options
      end

      attr_reader :datastore, :options

      def framework
        nil
      end

      def cleanup_handler; end
      def vprint_status(*); end
    end
  end

  let(:datastore) do
    {
      'FETCH_SRVHOST' => '127.0.0.1',
      'FETCH_SRVPORT' => 69,
      'FetchListenerBindAddress' => nil,
      'FetchListenerBindPort' => 6969
    }
  end
  let(:options) { { 'FETCH_SRVPORT' => double('opt'), 'FETCH_SRVHOST' => double('opt') } }

  subject(:harness) { harness_class.new(datastore: datastore, options: options) }

  describe '#start_tftp_server' do
    it 'raises an option-aware Rex::BindFailed when binding fails' do
      allow(Rex::ServiceManager).to receive(:start).and_raise(Rex::BindFailed.new('127.0.0.1', 6969))
      expect(harness).to receive(:cleanup_handler)

      expect { harness.start_tftp_server(6969, '127.0.0.1') }
        .to raise_error(Rex::BindFailed, /FetchListenerBindPort \(currently 6969\).*FETCH_SRVHOST \(currently 127\.0\.0\.1, or FetchListenerBindAddress\)/)
    end
  end
end
