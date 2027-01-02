# -*- coding: binary -*-

require 'spec_helper'

RSpec.describe Rex::Proto::X11::Xtest do
  let(:fake_input_press) do
    "\x84\x02\x09\x00\x02\x0a\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" \
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" \
    "\x00\x00\x00\x00"
  end

  let(:fake_input_release_captured) do
    "\x84\x02\x09\x00\x03\x24\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00" \
    "\x07\x00\x07\x00\x88\x04\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00" \
    "\x00\x00\x00\x00"
  end

  describe 'X11FakeInputRequest' do
    context '#read' do
      it 'reads XTEST FakeInput key release packet' do
        request = Rex::Proto::X11::Xtest::X11FakeInputRequest.read(fake_input_release_captured)
        expect(request.xtest_id).to eq(132)
        expect(request.extension_minor).to eq(2)
        expect(request.request_length).to eq(9)
        expect(request.event_type).to eq(Rex::Proto::X11::Xtest::X11FakeInputRequest::KEY_RELEASE)
        expect(request.detail).to eq(0x24)
        expect(request.device_id).to eq(0)
      end
    end

    context '#initialize' do
      it 'serializes XTEST FakeInput key press packet' do
        request = Rex::Proto::X11::Xtest::X11FakeInputRequest.new(
          xtest_id: 132,
          event_type: Rex::Proto::X11::Xtest::X11FakeInputRequest::KEY_PRESS,
          detail: 0x0a
        )
        expect(request.request_length).to eq(9)
        expect(request.to_binary_s).to eq(fake_input_press)
      end

      it 'serializes and parses negative root_x and root_y coordinates' do
        request = Rex::Proto::X11::Xtest::X11FakeInputRequest.new(
          xtest_id: 132,
          event_type: Rex::Proto::X11::Xtest::X11FakeInputRequest::KEY_PRESS,
          detail: 0x0a,
          root_x: -1,
          root_y: -320
        )
        parsed = Rex::Proto::X11::Xtest::X11FakeInputRequest.read(request.to_binary_s)
        expect(parsed.root_x).to eq(-1)
        expect(parsed.root_y).to eq(-320)
      end
    end
  end
end
