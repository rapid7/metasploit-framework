require 'spec_helper'

RSpec.describe Msf::Payload::Adapter::Fetch::Server::FTP do
  let(:harness_class) do
    Class.new do
      include Msf::Payload::Adapter::Fetch
      include Msf::Payload::Adapter::Fetch::Server::FTP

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
      'FETCH_SRVPORT' => 2121,
      'FetchListenerBindAddress' => nil,
      'FetchListenerBindPort' => nil
    }
  end
  let(:options) { { 'FETCH_SRVPORT' => double('opt'), 'FETCH_SRVHOST' => double('opt') } }

  subject(:harness) { harness_class.new(datastore: datastore, options: options) }

  describe '#start_ftp_server' do
    it 'raises an option-aware Rex::BindFailed when binding fails' do
      allow(Rex::ServiceManager).to receive(:start).and_raise(Rex::BindFailed.new('127.0.0.1', 2121))
      expect(harness).to receive(:cleanup_handler)

      expect { harness.start_ftp_server(2121, '127.0.0.1') }
        .to raise_error(Rex::BindFailed, /FETCH_SRVPORT \(currently 2121, or FetchListenerBindPort\).*FETCH_SRVHOST \(currently 127\.0\.0\.1, or FetchListenerBindAddress\)/)
    end
  end
end
