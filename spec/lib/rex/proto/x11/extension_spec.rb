# -*- coding: binary -*-

require 'spec_helper'

RSpec.describe Rex::Proto::X11::Extension do
  subject do
    mod = ::Msf::Exploit.new
    mod.extend described_class

    mod.send(:initialize)
    mod
  end

  let(:query_extension) do
    "\x62\x00\x05\x00\f\x00\x00\x00BIG-REQUESTS"
  end

  let(:query_extension2) do
    "\x62\x00\x05\x00\t\x00\x00\x00XKEYBOARD\x00\x00\x00"
  end

  let(:query_extension_xtest) do
    "\x62\x00\x04\x00\x05\x00\x00\x00XTEST\x00\x00\x00"
  end

  let(:query_extension_xinput) do
    "\x62\x00\x06\x00\x0f\x00\x00\x00XInputExtension\x00"
  end

  let(:query_extension_ge) do
    "\x62\x00\x08\x00\x17\x00\x00\x00Generic Event Extension\x00"
  end

  let(:query_extension_resp) do
    "\x01\x00\x01\x00\x00\x00\x00\x00\x01\x86\x00\x00\x00\x00\x00\x00" \
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
  end

  let(:enable_134) do
    "\x86\x00\x01\x00"
  end

  let(:enable_resp) do
    "\x01\x00\x02\x00\x00\x00\x00\x00\xff\xff\x3f\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
  end

  describe 'X11QueryExtensionRequest' do
    context '#read long length' do
      it do
        request = Rex::Proto::X11::Extension::X11QueryExtensionRequest.read(query_extension)
        expect(request.extension).to eq('BIG-REQUESTS')
      end
    end
    context '#initialize long length' do
      it do
        request = Rex::Proto::X11::Extension::X11QueryExtensionRequest.new(extension: 'BIG-REQUESTS')
        expect(request.to_binary_s).to eq(query_extension)
      end
    end
    context '#read short length' do
      it do
        request = Rex::Proto::X11::Extension::X11QueryExtensionRequest.read(query_extension2)
        expect(request.extension).to eq('XKEYBOARD')
      end
    end
    context '#initialize short length' do
      it do
        request = Rex::Proto::X11::Extension::X11QueryExtensionRequest.new(extension: 'XKEYBOARD')
        expect(request.to_binary_s).to eq(query_extension2)
      end
    end
    context '#read XTEST' do
      it 'reads XTEST query extension request' do
        request = Rex::Proto::X11::Extension::X11QueryExtensionRequest.read(query_extension_xtest)
        expect(request.extension).to eq('XTEST')
        expect(request.request_length).to eq(4)
      end
    end
    context '#initialize XTEST' do
      it 'serializes XTEST query extension request' do
        request = Rex::Proto::X11::Extension::X11QueryExtensionRequest.new(extension: 'XTEST')
        expect(request.to_binary_s).to eq(query_extension_xtest)
      end
    end
    context '#read XInputExtension' do
      it 'reads XInputExtension query extension request' do
        request = Rex::Proto::X11::Extension::X11QueryExtensionRequest.read(query_extension_xinput)
        expect(request.extension).to eq('XInputExtension')
        expect(request.request_length).to eq(6)
      end
    end
    context '#initialize XInputExtension' do
      it 'serializes XInputExtension query extension request' do
        request = Rex::Proto::X11::Extension::X11QueryExtensionRequest.new(extension: 'XInputExtension')
        expect(request.to_binary_s).to eq(query_extension_xinput)
      end
    end
    context '#read Generic Event Extension' do
      it 'reads Generic Event Extension query extension request' do
        request = Rex::Proto::X11::Extension::X11QueryExtensionRequest.read(query_extension_ge)
        expect(request.extension).to eq('Generic Event Extension')
        expect(request.request_length).to eq(8)
      end
    end
    context '#initialize Generic Event Extension' do
      it 'serializes Generic Event Extension query extension request' do
        request = Rex::Proto::X11::Extension::X11QueryExtensionRequest.new(extension: 'Generic Event Extension')
        expect(request.to_binary_s).to eq(query_extension_ge)
      end
    end
    context 'when editing a parsed request' do
      it 'recomputes extension_length when extension is updated' do
        request = Rex::Proto::X11::Extension::X11QueryExtensionRequest.read(query_extension2)
        expect(request.extension_length).to eq(9)

        request.extension = 'BIG-REQUESTS'
        serialized = request.to_binary_s
        expect(request.extension_length).to eq(12)

        reparsed = Rex::Proto::X11::Extension::X11QueryExtensionRequest.read(serialized)
        expect(reparsed.extension).to eq('BIG-REQUESTS')
        expect(reparsed.extension_length).to eq(12)
      end

      it 'aligns padding using extension_length when the name includes trailing NUL bytes' do
        packet = [98, 0, 5, 10, 0].pack('CCvvv') + "XKEYBOARD\0" + "\x00\x00"
        io = StringIO.new(packet)
        request = Rex::Proto::X11::Extension::X11QueryExtensionRequest.read(io)
        expect(request.extension).to eq('XKEYBOARD')
        expect(request.extension_length).to eq(10)
        expect(io.pos).to eq(20)
      end

      it 'rejects extension names longer than 65,535 bytes' do
        request = Rex::Proto::X11::Extension::X11QueryExtensionRequest.new(extension: 'A' * 65_536)
        expect { request.to_binary_s }.to raise_error(ArgumentError, /exceeds 65535 bytes/)
      end
    end
  end

  describe 'X11QueryExtensionResponse' do
    context '#read' do
      it do
        response = Rex::Proto::X11::Extension::X11QueryExtensionResponse.read(query_extension_resp)
        expect(response.major_opcode).to eq(134)
        expect(response.present).to eq(1)
      end
    end
  end

  describe 'X11ExtensionToggleRequest' do
    context '#read' do
      it do
        request = Rex::Proto::X11::Extension::X11ExtensionToggleRequest.read(enable_134)
        expect(request.opcode).to eq(134)
        expect(request.wanted_major).to eq(0)
        expect(request.wanted_major).to eq(0)
        expect(request.request_length).to eq(1)
      end
    end
    context '#initialize' do
      it do
        request = Rex::Proto::X11::Extension::X11ExtensionToggleRequest.new(opcode: 134)
        expect(request.to_binary_s).to eq(enable_134)
      end
    end
  end

  describe 'X11ExtensionToggleResponse' do
    context '#read' do
      it 'reads the sequence number and maximum request length' do
        request = Rex::Proto::X11::Extension::X11ExtensionToggleResponse.read(enable_resp)
        expect(request.sequence_number).to eq(2)
        expect(request.maximum_request_length).to eq(4194303)
      end
    end
  end
end
