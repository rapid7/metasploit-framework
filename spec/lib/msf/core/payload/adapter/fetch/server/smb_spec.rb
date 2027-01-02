require 'spec_helper'

RSpec.describe Msf::Payload::Adapter::Fetch::Server::SMB do
  let(:harness_class) do
    Class.new do
      include Msf::Payload::Adapter::Fetch
      include Msf::Payload::Adapter::Fetch::Server::SMB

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
      'FetchListenerBindAddress' => nil,
      'FetchListenerBindPort' => nil,
      'ListenerComm' => ''
    }
  end
  let(:options) { { 'FETCH_SRVHOST' => double('opt') } }

  subject(:harness) { harness_class.new(datastore: datastore, options: options) }

  describe '#start_smb_server' do
    it 'raises an option-aware Rex::BindFailed when binding fails' do
      allow(Rex::ServiceManager).to receive(:start).and_raise(Errno::EACCES, 'bind(2) for 127.0.0.1:445')
      expect(harness).to receive(:cleanup_handler)

      expect { harness.start_smb_server(445, '127.0.0.1') }
        .to raise_error(Rex::BindFailed) do |error|
          expect(error.message).to include('FetchListenerBindPort (currently 445)')
          expect(error.message).to include('FETCH_SRVHOST (currently 127.0.0.1, or FetchListenerBindAddress)')
          expect(error.message).not_to include('FETCH_SRVPORT')
        end
    end
  end
end
