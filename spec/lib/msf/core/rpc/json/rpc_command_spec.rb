require 'spec_helper'

RSpec.describe Msf::RPC::JSON::RpcCommand do
  let(:framework) { double('framework') }
  subject(:command) { described_class.new(framework) }

  let(:receiver) do
    Class.new do
      def ping
        'pong'
      end

      def add(left, right)
        left + right
      end

      def greet(name:, excited: false)
        "hello #{name}#{excited ? '!' : ''}"
      end
    end.new
  end

  describe '#initialize' do
    it 'stores framework and defaults execute_timeout to 7200' do
      expect(command.framework).to eq(framework)
      expect(command.execute_timeout).to eq(7200)
    end
  end

  describe '#register_method and #execute' do
    it 'registers a Method by its name and invokes it with nil params' do
      command.register_method(receiver.method(:ping))
      expect(command.execute('ping', nil)).to eq('pong')
    end

    it 'registers a Method under a custom name and invokes it with positional Array params' do
      command.register_method(receiver.method(:add), name: 'math.add')
      expect(command.execute('math.add', [2, 3])).to eq(5)
    end

    it 'invokes a registered callable with keyword Hash params' do
      command.register_method(receiver.method(:greet))
      expect(command.execute('greet', { name: 'msf', excited: true })).to eq('hello msf!')
    end

    it 'registers a Proc under a stringified name when name is omitted' do
      callable = -> { 'called' }
      command.register_method(callable)
      expect(command.execute(callable.to_s, nil)).to eq('called')
    end

    it 'raises MethodNotFound for unregistered methods' do
      expect { command.execute('does.not.exist', nil) }
        .to raise_error(Msf::RPC::JSON::MethodNotFound, /does\.not\.exist/)
    end
  end
end
