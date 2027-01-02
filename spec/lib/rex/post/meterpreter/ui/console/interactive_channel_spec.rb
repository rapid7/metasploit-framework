# frozen_string_literal: true

require 'spec_helper'
require 'socket'
require 'rex/socket'
require 'rex/post/meterpreter/ui/console'
require 'rex/post/meterpreter/ui/console/interactive_channel'
require 'rex/ui/text/output/buffer'

RSpec.describe Rex::Post::Meterpreter::Ui::Console::InteractiveChannel do
  let(:channel_class) do
    Class.new do
      attr_accessor :cid, :lsock

      def initialize(cid, lsock)
        @cid = cid
        @lsock = lsock
        @closed = false
      end

      def interactive(*_args); end

      def close
        @closed = true
        lsock.close if lsock && !lsock.closed?
      end

      def closed?
        @closed
      end

      def _close
        close
      end
    end
  end

  describe 'when interacting without local input (e.g. sessions -C execute -i)' do
    it 'streams channel output and completes without raising NoMethodError' do
      lsock, rsock = Socket.pair(:UNIX, :STREAM, 0)
      channel = channel_class.new(1, lsock)
      console = Rex::Post::Meterpreter::Ui::Console.new(nil)
      output = Rex::Ui::Text::Output::Buffer.new

      # Simulate Msf::Sessions::Meterpreter#run_cmd attaching only console.output
      console.send(:output=, output)
      expect(console.input).to be_nil

      rsock.write("file1\nfile2\n")
      rsock.close

      expect { console.interact_with_channel(channel) }.not_to raise_error
      expect(output.buf).to eq("file1\nfile2\n")
      expect(channel.closed?).to be(true)
    ensure
      lsock.close if lsock && !lsock.closed?
      rsock.close if rsock && !rsock.closed?
    end

    it 'does not raise when raw mode is requested with nil user_input' do
      lsock, rsock = Socket.pair(:UNIX, :STREAM, 0)
      channel = channel_class.new(2, lsock)
      console = Rex::Post::Meterpreter::Ui::Console.new(nil)
      output = Rex::Ui::Text::Output::Buffer.new

      console.send(:output=, output)
      rsock.write("raw-fallback\n")
      rsock.close

      expect { console.interact_with_channel(channel, raw: true) }.not_to raise_error
      expect(output.buf).to eq("raw-fallback\n")
    ensure
      lsock.close if lsock && !lsock.closed?
      rsock.close if rsock && !rsock.closed?
    end

    it 'allows Interrupt to terminate the channel when user_input is nil' do
      lsock, rsock = Socket.pair(:UNIX, :STREAM, 0)
      channel = channel_class.new(3, lsock)
      channel.extend(described_class)
      channel.user_input = nil

      expect(channel.send(:_interrupt)).to be(true)
    ensure
      lsock.close if lsock && !lsock.closed?
      rsock.close if rsock && !rsock.closed?
    end

    it 'does not raise when user_output is also nil' do
      lsock, rsock = Socket.pair(:UNIX, :STREAM, 0)
      channel = channel_class.new(4, lsock)
      console = Rex::Post::Meterpreter::Ui::Console.new(nil)

      rsock.write("discarded\n")
      rsock.close

      expect { console.interact_with_channel(channel) }.not_to raise_error
      expect(channel.closed?).to be(true)
    ensure
      lsock.close if lsock && !lsock.closed?
      rsock.close if rsock && !rsock.closed?
    end
  end
end
