require 'spec_helper'

RSpec.describe Msf::Payload::Adapter::Fetch do
  describe 'fetch payload options' do
    subject(:fetch_payload) { Class.new(Msf::Payload).include(fetch_mixin).new }

    shared_examples 'a fetch payload without custom executable support' do
      it 'does not register EXE::Custom' do
        expect(fetch_payload.options).not_to have_key('EXE::Custom')
      end

      it 'preserves executable template options' do
        expect(fetch_payload.options).to have_key('EXE::Template')
      end

      it 'rejects an inherited EXE::Custom value before generating a payload' do
        fetch_payload.datastore['EXE::Custom'] = '/custom/payload'

        expect { fetch_payload.generate }.to raise_error(RuntimeError, /EXE::Custom is not supported by fetch payloads/)
      end

      it 'does not disable the payload handler when rejecting EXE::Custom' do
        fetch_payload.datastore['EXE::Custom'] = '/custom/payload'
        fetch_payload.datastore['DisablePayloadHandler'] = false

        expect { fetch_payload.generate }.to raise_error(RuntimeError, /EXE::Custom is not supported by fetch payloads/)
        expect(fetch_payload.datastore['DisablePayloadHandler']).to be(false)
      end
    end

    context 'with HTTP' do
      let(:fetch_mixin) { described_class::HTTP }

      include_examples 'a fetch payload without custom executable support'
    end

    context 'with HTTPS' do
      let(:fetch_mixin) { described_class::Https }

      include_examples 'a fetch payload without custom executable support'
    end

    context 'with FTP' do
      let(:fetch_mixin) { described_class::FTP }

      include_examples 'a fetch payload without custom executable support'
    end

    context 'with TFTP' do
      let(:fetch_mixin) { described_class::TFTP }

      include_examples 'a fetch payload without custom executable support'
    end

    context 'with SMB' do
      let(:fetch_mixin) { described_class::SMB }

      include_examples 'a fetch payload without custom executable support'
    end
  end

  describe 'command-stager compatibility' do
    subject(:exploit) { Class.new(Msf::Exploit::Remote).include(Msf::Exploit::CmdStager).new }

    it 'preserves EXE::Custom for command-stager exploits' do
      expect(exploit.options).to have_key('EXE::Custom')
    end
  end
end
