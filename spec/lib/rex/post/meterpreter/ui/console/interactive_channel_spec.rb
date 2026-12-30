require 'spec_helper'
require 'socket'
require 'rex/ui/interactive'
require 'rex/ui/text/input/buffer'
require 'rex/ui/text/output/buffer'
require 'rex/post/meterpreter/ui/console/interactive_channel'

RSpec.describe Rex::Post::Meterpreter::Ui::Console::InteractiveChannel do
  let(:channel_class) do
    Class.new do
      attr_accessor :lsock, :cid

      def initialize(lsock, cid)
        @lsock = lsock
        @cid = cid
      end

      def interactive(_flag); end

      def close
        @lsock&.close
      end

      def handle_suspend; end
      def restore_suspend; end
      def handle_usr1; end
      def handle_winch; end
      def restore_winch; end
    end
  end

  let(:shared_input) { Rex::Ui::Text::Input::Buffer.new }
  let(:shared_output) { Rex::Ui::Text::Output::Buffer.new }
  let(:sockets) { [] }

  after do
    shared_input.close if shared_input.fd
    sockets.each { |sock| sock.close unless sock.closed? }
  end

  def build_channel(cid)
    local_sock, remote_sock = UNIXSocket.pair
    sockets << local_sock << remote_sock
    channel = channel_class.new(local_sock, cid)
    channel.extend(described_class)
    [channel, remote_sock]
  end

  it 'keeps the shared Input::Buffer open so a second channel can interact using it' do
    channel_one, remote_one = build_channel(1)
    remote_one.write("banner1\n")
    remote_one.close

    channel_one.interact(shared_input, shared_output)
    channel_one.reset_ui

    expect(shared_input.fd).not_to be_nil
    expect(shared_input.eof?).to be(false)
    expect(channel_one.user_input).to be_nil
    expect(channel_one.user_output).to be_nil

    channel_two, remote_two = build_channel(2)
    remote_two.write("banner2\n")
    remote_two.close

    expect { channel_two.interact(shared_input, shared_output) }.not_to raise_error
    channel_two.reset_ui

    expect(shared_output.dump_buffer).to eq("banner1\nbanner2\n")
  end

  it 'allows writing to shared Input::Buffer after a channel completes' do
    channel_one, remote_one = build_channel(1)
    remote_one.close

    channel_one.interact(shared_input, shared_output)
    channel_one.reset_ui

    expect { shared_input.put("whoami\n") }.not_to raise_error
    expect(shared_input.gets).to eq("whoami\n")
  end
end
