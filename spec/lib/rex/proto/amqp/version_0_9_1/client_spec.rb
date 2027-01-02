require 'spec_helper'

RSpec.describe Rex::Proto::Amqp::Version091::Client do
  subject(:client) { described_class.new('192.0.2.1') }

  let(:conn) { double('conn') }

  before { client.instance_variable_set(:@conn, conn) }

  describe '#recv_frame' do
    let(:header) do
      hdr = Rex::Proto::Amqp::Version091::Frames::AmqpVersion091FrameHeader.new
      hdr.frame_type = 1
      hdr.frame_channel = 0
      hdr.frame_size = 1
      hdr
    end

    before { allow(conn).to receive(:get_once).and_return(header.to_binary_s) }

    # Regression: the body-size mismatch branch built an InvalidFrameError but
    # never raised it, so recv_frame fell through and parsed a truncated frame.
    # Returning more bytes than requested makes the read loop exit with a body
    # whose size never equals frame_size + 1, while time still remains (so it is
    # not the timeout branch).
    context 'when the body does not match the advertised frame size and time remains' do
      before { allow(conn).to receive(:read).and_return('A' * 5) }

      it 'raises an InvalidFrameError' do
        expect { client.recv_frame }.to raise_error(Rex::Proto::Amqp::Error::InvalidFrameError)
      end
    end
  end
end
