require 'spec_helper'
require 'rex/post/meterpreter/client_core'

RSpec.describe Rex::Post::Meterpreter::ClientCore do
  subject(:core) { described_class.new(client) }

  let(:meterpreter) { Rex::Post::Meterpreter }
  let(:platform) { 'linux' }
  let(:url) { 'http://192.0.2.10:8080/initial/' }
  let(:technique) { meterpreter::MIGRATE_TECHNIQUE_LINUX_FORK }
  let(:uuid) { Msf::Payload::UUID.new(arch: ARCH_X64, platform: platform) }
  let(:process_api) do
    double('process API', processes: [
      { 'pid' => 10, 'arch' => ARCH_X64, 'user' => 'root' },
      { 'pid' => 20, 'arch' => ARCH_X64, 'user' => 'root' }
    ])
  end
  let(:client) do
    double(
      'client',
      platform: platform, arch: ARCH_X64, send_keepalives: true,
      ext: double('extensions', aliases: { 'stdapi' => true }),
      sys: double('system', process: process_api), payload_uuid: uuid,
      session_guid: '0123456789abcdef', capabilities: { zlib: false },
      passive_service: false, pivot_session: Object.new, conn_id: '/fallback-id/'
    )
  end
  let(:c2) do
    meterpreter::GroupTlv.new(meterpreter::TLV_TYPE_C2).tap do |value|
      value.add_tlv(meterpreter::TLV_TYPE_C2_URL, url)
      value.add_tlv(meterpreter::TLV_TYPE_C2_UUID, 'active-id')
      value.add_tlv(meterpreter::TLV_TYPE_C2_HEADERS, "X-Review: retained\r\n")
      value.tlvs << meterpreter::GroupTlv.new(meterpreter::TLV_TYPE_C2_GET).tap do |profile|
        profile.add_tlv(meterpreter::TLV_TYPE_C2_PREFIX, 'prefix')
      end
    end
  end
  let(:transport_response) do
    meterpreter::Packet.create_response.tap do |response|
      response.tlvs << c2
      response.add_tlv(meterpreter::TLV_TYPE_MIGRATE_TECHNIQUE, technique) if technique
    end
  end

  before do
    allow(client).to receive(:core).and_return(core)
    allow(client).to receive(:send_keepalives=)
    allow(client).to receive(:tlv_enc_key=)
    allow(process_api).to receive(:getpid).and_return(10, 20)
    allow(core).to receive(:transport_list_response).and_return(transport_response)
    allow(core).to receive(:generate_migrate_payload).and_return('payload')
    allow(core).to receive(:generate_migrate_stub).and_return('stub')
    allow(core).to receive(:secure)
    allow(core).to receive(:use).with('stdapi')
    allow(client).to receive(:send_request)
  end

  describe '#migrate' do
    it 'requests the synchronized Linux handoff' do
      expect(client).to receive(:send_request) do |request, timeout|
        expect([request.method, request.get_tlv_value(meterpreter::TLV_TYPE_MIGRATE_TECHNIQUE), timeout]).to eq([
          meterpreter::COMMAND_ID_CORE_MIGRATE, technique, 60
        ])
      end
      expect(core.migrate(20)).to be(true)
    end

    context 'when the payload has the older migration ABI' do
      let(:technique) { nil }

      it 'rejects migration before generating or injecting a payload' do
        expect(core).not_to receive(:generate_migrate_payload)
        expect { core.migrate(20) }.to raise_error(RuntimeError, /does not support synchronized migration/)
      end

      it 'restores keepalives after validation fails' do
        expect(client).to receive(:send_keepalives=).with(true)
        expect { core.migrate(20) }.to raise_error(RuntimeError)
      end
    end

    context 'when child startup fails' do
      before do
        allow(client).to receive(:send_request).and_raise(RuntimeError, 'Startup failed')
      end

      it 'preserves the original encryption state' do
        expect(client).not_to receive(:tlv_enc_key=)
        expect { core.migrate(20) }.to raise_error(RuntimeError, 'Startup failed')
      end

      it 'restores keepalives' do
        expect(client).to receive(:send_keepalives=).with(true)
        expect { core.migrate(20) }.to raise_error(RuntimeError, 'Startup failed')
      end
    end

    context 'with a Windows named pipe transport' do
      let(:platform) { 'windows' }
      let(:url) { 'pipe://./review' }
      let(:technique) { nil }

      it 'uses the existing Windows migration path' do
        expect(client).to receive(:send_request) do |request, _timeout|
          expect(request.get_tlv(meterpreter::TLV_TYPE_MIGRATE_TECHNIQUE)).to be_nil
        end
        expect(core.migrate(20)).to be(true)
      end

      it 'generates the existing named-pipe handoff stub' do
        allow(core).to receive(:generate_migrate_stub).and_call_original
        stub = core.send(:generate_migrate_stub, { 'arch' => ARCH_X64 }, transport: { url: url })
        expect(stub).to be_a(String).and(satisfy { |bytes| !bytes.empty? })
      end
    end
  end

  describe '#migration_http_transport' do
    let(:transport) { core.send(:get_current_transport) }
    let(:migrated) { core.send(:migration_http_transport, transport) }

    it 'reconnects to the active HTTP session' do
      expect(migrated.get_tlv_value(meterpreter::TLV_TYPE_C2_URL)).to eq('http://192.0.2.10:8080/active-id/')
    end

    it 'preserves nested C2 profiles' do
      expect(migrated.get_tlv(meterpreter::TLV_TYPE_C2_GET).to_r).to eq(c2.get_tlv(meterpreter::TLV_TYPE_C2_GET).to_r)
    end

    it 'preserves custom HTTP headers' do
      expect(migrated.get_tlv_value(meterpreter::TLV_TYPE_C2_HEADERS)).to eq("X-Review: retained\r\n")
    end

    it 'leaves the source transport unchanged' do
      migrated
      expect(c2.get_tlv_value(meterpreter::TLV_TYPE_C2_URL)).to eq(url)
    end

    it 'uses the client connection ID when the transport does not report one' do
      transport[:c2_uuid] = nil
      expect(migrated.get_tlv_value(meterpreter::TLV_TYPE_C2_UUID)).to eq('fallback-id')
    end

    it 'rejects a connection ID containing a path separator' do
      transport[:c2_uuid] = 'invalid/id'
      expect { migrated }.to raise_error(RuntimeError, /active HTTP connection identifier/)
    end
  end
end
