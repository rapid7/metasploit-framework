# frozen_string_literal: true

require 'spec_helper'
require 'socket'
require 'rex/socket'
require 'rex/ui/interactive'
require 'rex/ui/text/input/buffer'
require 'rex/ui/text/output/buffer'

RSpec.describe Rex::Ui::Interactive do
  let(:interactive_class) do
    Class.new do
      include Rex::Ui::Interactive

      def _interact
        interact_stream(self)
      end

      def fd
        @remote_fd
      end

      def get
        @remote_fd.readpartial(1024)
      end

      def put(data)
        @remote_fd.write(data)
      end

      attr_accessor :remote_fd

      def initialize(remote_fd)
        @remote_fd = remote_fd
      end
    end
  end

  describe '#_local_fd' do
    it 'returns nil when user_input is nil' do
      instance = interactive_class.new(nil)
      expect(instance.send(:_local_fd)).to be_nil
    end

    it 'returns user_input.fd when user_input is present' do
      instance = interactive_class.new(nil)
      fake_fd = double('fd')
      instance.user_input = double('input', fd: fake_fd)

      expect(instance.send(:_local_fd)).to eq(fake_fd)
    end
  end

  describe '#interact_stream' do
    it 'streams remote output and exits cleanly when user_input is nil' do
      left, right = Socket.pair(:UNIX, :STREAM, 0)
      instance = interactive_class.new(left)
      output = Rex::Ui::Text::Output::Buffer.new

      right.write("hello from remote\n")
      right.close

      expect { instance.interact(nil, output) }.not_to raise_error
      expect(output.buf).to eq("hello from remote\n")
    ensure
      left.close if left && !left.closed?
      right.close if right && !right.closed?
    end

    it 'does not raise when both user_input and user_output are nil' do
      left, right = Socket.pair(:UNIX, :STREAM, 0)
      instance = interactive_class.new(left)

      right.write("ignored\n")
      right.close

      expect { instance.interact(nil, nil) }.not_to raise_error
    ensure
      left.close if left && !left.closed?
      right.close if right && !right.closed?
    end

    it 'forwards local input to remote stream when user_input is provided' do
      left, right = Socket.pair(:UNIX, :STREAM, 0)
      instance = interactive_class.new(left)
      input = Rex::Ui::Text::Input::Buffer.new
      output = Rex::Ui::Text::Output::Buffer.new

      writer = Thread.new do
        input.put("ping\n")
        received = right.gets
        right.write("pong:#{received}")
        right.close
      end

      expect { instance.interact(input, output) }.not_to raise_error
      writer.join(2)
      expect(output.buf).to eq("pong:ping\n")
    ensure
      left.close if left && !left.closed?
      right.close if right && !right.closed?
    end
  end
end
