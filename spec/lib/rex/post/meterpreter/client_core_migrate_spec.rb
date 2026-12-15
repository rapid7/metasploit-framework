require 'spec_helper'
require 'rex/post/meterpreter/client_core'

RSpec.describe Rex::Post::Meterpreter::ClientCore do
  subject(:core) { described_class.new(client) }

  let(:meterpreter) { Rex::Post::Meterpreter }
  let(:platform) { 'linux' }
  let(:architecture) { ARCH_X64 }
  let(:target_architecture) { architecture }
  let(:url) { 'http://192.0.2.10:8080/initial/' }
  let(:technique) { meterpreter::MIGRATE_TECHNIQUE_LINUX_FORK_STUB }
  let(:uuid) { Msf::Payload::UUID.new(arch: architecture, platform: platform) }
  let(:process_api) do
    double('process API', processes: [
      { 'pid' => 10, 'arch' => architecture, 'user' => 'root' },
      { 'pid' => 20, 'arch' => target_architecture, 'user' => 'root' }
    ])
  end
  let(:client) do
    double(
      'client',
      platform: platform, arch: architecture, send_keepalives: true,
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

    [
      ['x86', 1], ['x64', 2], ['armle', 3], ['aarch64', 4], ['mipsle', 5],
      ['mipsbe', 6], ['mips64', 7]
    ].each do |arch, architecture_id|
      context "with a #{arch} process injector" do
        let(:architecture) { arch }

        it 'sends the process image, bootstrap, and architecture ID' do
          expect(client).to receive(:send_request) do |request, _timeout|
            expect([
              request.get_tlv_value(meterpreter::TLV_TYPE_MIGRATE_ARCH),
              request.get_tlv_value(meterpreter::TLV_TYPE_MIGRATE_TECHNIQUE),
              request.get_tlv_value(meterpreter::TLV_TYPE_MIGRATE_PAYLOAD),
              request.get_tlv_value(meterpreter::TLV_TYPE_MIGRATE_STUB)
            ]).to eq([architecture_id, technique, 'payload', 'stub'])
          end
          expect(core.migrate(20)).to be(true)
        end

        context 'when the source advertises an older development technique' do
          let(:technique) { 2 }

          it 'rejects the mismatched ABI before generating an image' do
            expect(core).not_to receive(:generate_migrate_payload)
            expect { core.migrate(20) }.to raise_error(RuntimeError, /update the payload binary/)
          end
        end
      end
    end

    context 'with a different target ABI' do
      let(:architecture) { 'mipsbe' }
      let(:target_architecture) { 'mips64' }

      it 'rejects migration before contacting the target injector' do
        expect(core).not_to receive(:transport_list_response)
        expect { core.migrate(20) }.to raise_error(RuntimeError, /cannot migrate from mipsbe to mips64/)
      end
    end

    context 'when the payload has the older migration ABI' do
      let(:technique) { nil }

      it 'rejects migration before generating or injecting a payload' do
        expect(core).not_to receive(:generate_migrate_payload)
        expect { core.migrate(20) }.to raise_error(RuntimeError, /does not support the shared Linux migration injector/)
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
