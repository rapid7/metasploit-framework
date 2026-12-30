# -*- coding:binary -*-
require 'spec_helper'
require 'rex/post/meterpreter/extensions/stdapi/command_ids'

RSpec.describe Msf::RPC::RPC_Session do
  include_context 'Msf::Simple::Framework'
  include_context 'Metasploit::Framework::Spec::Constants cleaner'
  include_context 'Msf::Framework#threads cleaner', verify_cleanup_required: false
  include_context 'wait_for_expect'

  def command_ids_for(base_extension_command_id)
    (base_extension_command_id..base_extension_command_id+Rex::Post::Meterpreter::COMMAND_ID_RANGE).to_a
  end

  def create_mock_session(klass)
    instance_double(
      klass,
      sid: target_sid,
      type: klass.type,
    )
  end

  def create_mock_meterpreter_session(klass)
    new_klass_with_core_alias = Class.new(klass) do
      # This methods is dynamically registered on a real session; so we need to define it
      # upfront for instance_double to work
      def core
        nil
      end
    end
    instance = instance_double(
      new_klass_with_core_alias,
      sid: target_sid,
      type: klass.type,
      platform: 'linux',
      base_platform: 'linux',
      arch: ARCH_PYTHON,
      commands: command_ids_for(Rex::Post::Meterpreter::EXTENSION_ID_CORE) + command_ids_for(Rex::Post::Meterpreter::Extensions::Stdapi::EXTENSION_ID_STDAPI),
      ext: instance_double(Rex::Post::Meterpreter::ObjectAliasesContainer, aliases: []),
      core: instance_double(Rex::Post::Meterpreter::ClientCore, use: nil)
    )
    instance
  end

  let(:service) { Msf::RPC::Service.new(framework) }
  let(:rpc) { described_class.new(service) }
  let(:target_sid) { 1 }

  let(:sessions) do
    { target_sid => session }
  end

  before do
    allow(framework).to receive(:sessions).and_return(sessions)
  end

  let(:user_input) { Rex::Ui::Text::Input::Buffer.new }
  let(:user_output) { Rex::Ui::Text::Output::Buffer.new }

  let(:init_ui_handler) do
    proc do
      allow(session).to receive(:user_output).and_return(user_output)
      allow(session).to receive(:user_input).and_return(user_input)
    end
  end

  let(:rstream) do
    instance_double(Rex::IO::Stream)
  end

  let(:meterpreter_session) { create_mock_meterpreter_session(::Msf::Sessions::Meterpreter_x64_Win) }
  let(:postgresql_session) { create_mock_session(::Msf::Sessions::PostgreSQL) }
  let(:shell_session) { create_mock_session(::Msf::Sessions::CommandShell) }

  shared_examples 'interactive read' do
    let(:expected_data) { 'test response' }

    let(:user_output) do
      output = Rex::Ui::Text::Output::Buffer.new
      output.print(expected_data)
      output
    end

    context 'when UI is not initialized' do
      before do
        allow(session).to receive(:user_output).once.and_return(nil)
        allow(session).to receive(:init_ui).and_invoke(init_ui_handler)
      end

      it 'returns expected data' do
        expect(response).to eq({ 'data' => expected_data })
      end
    end

    context 'when UI is initialized' do
      before do
        allow(session).to receive(:user_output).and_return(user_output)
      end

      it 'returns expected data' do
        expect(response).to eq({ 'data' => expected_data })
      end
    end
  end

  shared_examples 'interactive write' do
    let(:test_command) { 'help' }

    context 'when UI is not initialized' do
      let(:console) do
        instance_double(Rex::Ui::Text::DispatcherShell)
      end

      before do
        allow(session).to receive(:user_output).once.and_return(nil)
        allow(session).to receive(:init_ui).and_invoke(init_ui_handler)
        allow(session).to receive(:interacting).and_return(false)
      end

      it 'returns result: success' do
        expect(response).to eq({ 'result' => 'success' })
      end
    end

    context 'when UI is initialized' do
      let(:user_input) do
        buffer = instance_double(Rex::Ui::Text::Input::Buffer)
        input = test_command + "\n"
        allow(buffer).to receive(:put).with(input).and_return(input.length)
        buffer
      end

      before do
        allow(session).to receive(:user_output).and_return(user_output)
        allow(session).to receive(:user_input).and_return(user_input)
      end

      context 'when interacting' do
        before do
          allow(session).to receive(:interacting).and_return(true)
        end

        it 'returns result: success and pushes command to user_input' do
          expect(response).to eq({ 'result' => 'success' })
          expect(user_input).to have_received(:put).with(test_command + "\n")
        end
      end

      context 'when not interacting' do
        before do
          allow(session).to receive(:interacting).and_return(false)
        end

        it 'returns result: success and pushes command to user_input' do
          expect(response).to eq({ 'result' => 'success' })
        end
      end
    end

    context 'when user_output is buffered but user_input is nil' do
      let(:console) { instance_double(Rex::Ui::Text::DispatcherShell, run_single: nil) }
      let(:restored_inputs) { [] }

      before do
        allow(session).to receive(:user_output).and_return(user_output)
        allow(session).to receive(:user_input).and_return(nil)
        allow(session).to receive(:init_ui) do |new_input, new_output|
          restored_inputs << new_input
          allow(session).to receive(:user_output).and_return(new_output)
          allow(session).to receive(:user_input).and_return(new_input)
        end
        allow(session).to receive(:interacting).and_return(false)
        allow(session).to receive(:console).and_return(console)
      end

      after do
        restored_inputs.each { |input| input.close if input.respond_to?(:close) }
      end

      it 're-initializes user_input while keeping the existing user_output buffer' do
        expect(response).to eq({ 'result' => 'success' })
        expect(session).to have_received(:init_ui).with(instance_of(Rex::Ui::Text::Input::Buffer), user_output)
      end
    end

    context 'when user_output is buffered but user_input is a closed Input::Buffer' do
      let(:closed_input) do
        buf = Rex::Ui::Text::Input::Buffer.new
        buf.close
        buf
      end
      let(:console) { instance_double(Rex::Ui::Text::DispatcherShell, run_single: nil) }
      let(:restored_inputs) { [] }

      before do
        allow(session).to receive(:user_output).and_return(user_output)
        allow(session).to receive(:user_input).and_return(closed_input)
        allow(session).to receive(:init_ui) do |new_input, new_output|
          restored_inputs << new_input
          allow(session).to receive(:user_output).and_return(new_output)
          allow(session).to receive(:user_input).and_return(new_input)
        end
        allow(session).to receive(:interacting).and_return(false)
        allow(session).to receive(:console).and_return(console)
      end

      after do
        restored_inputs.each { |input| input.close if input.respond_to?(:close) }
      end

      it 're-initializes user_input with an open Input::Buffer while preserving user_output' do
        expect(response).to eq({ 'result' => 'success' })
        expect(session).to have_received(:init_ui).with(instance_of(Rex::Ui::Text::Input::Buffer), user_output)
      end
    end
  end

  shared_examples 'interactive shell read' do
    let(:expected_data) { 'test response' }

    before do
      allow(rstream).to receive(:get_once).and_return(expected_data)
    end

    it 'returns expected data' do
      expect(response).to eq({ 'data' => expected_data })
    end
  end

  shared_examples 'interactive shell write' do
    let(:test_command) { 'help' }

    it 'writes the command with a trailing newline and returns success' do
      expect(rstream).to receive(:write).with("#{test_command}\n").and_return(test_command.length + 1)
      expect(response).to eq({ 'result' => 'success' })
    end

    context 'when the input already ends with a newline' do
      let(:test_command) { "help\n" }

      it 'does not append an extra newline' do
        expect(rstream).to receive(:write).with(test_command).and_return(test_command.length)
        expect(response).to eq({ 'result' => 'success' })
      end
    end
  end

  shared_examples 'rejects non-String data with 400' do
    [nil, 42, ['array'], { key: 'value' }].each do |bad_input|
      context "when data is #{bad_input.inspect}" do
        let(:test_command) { bad_input }

        it 'raises Msf::RPC::Exception with code 400' do
          expect { response }.to raise_error(Msf::RPC::Exception) do |e|
            expect(e.code).to eq(400)
            expect(e.message).to eq('Data must be a String')
          end
        end
      end
    end
  end

  describe '#rpc_compatible_modules' do
    context 'when the session does not exist' do
      let(:session) { meterpreter_session }

      it 'returns an empty array' do
        expect(rpc.rpc_compatible_modules(-1)).to eq({ "modules" => [] })
      end
    end

    context 'when the session exists' do
      let(:session) { meterpreter_session }

      it 'returns compatible modules' do
        expected = {
          "modules" => array_including("auxiliary/cloud/kubernetes/enum_kubernetes")
        }
        expect(rpc.rpc_compatible_modules(target_sid)).to match(expected)
      end
    end
  end

  describe '#rpc_meterpreter_read' do
    subject(:response) { rpc.rpc_meterpreter_read(target_sid) }

    context 'with meterpreter session' do
      let(:session) { meterpreter_session }

      it_behaves_like 'interactive read'
    end

    context 'with postgresql session' do
      let(:session) { postgresql_session }

      it_behaves_like 'interactive read'
    end

    context 'with shell session' do
      let(:session) do
        session = Msf::Sessions::CommandShell.new(rstream)
        session.framework = framework
        session
      end

      it_behaves_like 'interactive shell read'
    end
  end

  describe '#rpc_interactive_read' do
    subject(:response) do
      rpc.rpc_interactive_read(target_sid)
    end

    context 'with postgresql session' do
      let(:session) { postgresql_session }

      it_behaves_like 'interactive read'
    end

    context 'with meterpreter session' do
      let(:session) { meterpreter_session }

      it_behaves_like 'interactive read'
    end

    context 'with shell session' do
      let(:session) do
        session = Msf::Sessions::CommandShell.new(rstream)
        session.framework = framework
        session
      end

      it_behaves_like 'interactive shell read'
    end
  end

  describe '#rpc_shell_read' do
    subject(:response) { rpc.rpc_shell_read(target_sid) }

    context 'with postgresql session' do
      let(:session) { postgresql_session }

      it 'raises an error' do
        expect { response }.to raise_error(Msf::RPC::Exception)
      end
    end

    context 'with shell session' do
      let(:session) do
        session = Msf::Sessions::CommandShell.new(rstream)
        session.framework = framework
        session
      end

      let(:expected_data) { 'test response' }

      before do
        allow(rstream).to receive(:get_once).and_return(expected_data)
      end

      it "doesn't raise an error" do
        expect { response }.not_to raise_error
      end

      it 'returns expected data' do
        expect(response).to eq({ 'seq' => 0, 'data' => expected_data })
      end
    end
  end

  describe '#rpc_shell_write' do
    let(:test_command) { 'help' }

    subject(:response) { rpc.rpc_shell_write(target_sid, test_command) }

    context 'with postgresql session' do
      let(:session) { postgresql_session }

      it 'raises an error' do
        expect { response }.to raise_error(Msf::RPC::Exception)
      end
    end

    context 'with shell session' do
      let(:session) do
        session = Msf::Sessions::CommandShell.new(rstream)
        session.framework = framework
        session
      end

      context 'with valid String input' do
        before do
          allow(rstream).to receive(:write).with(test_command).and_return(test_command.length)
        end

        it "doesn't raise an error" do
          expect { response }.not_to raise_error
        end

        it 'returns write_count data' do
          expect(response).to eq({ 'write_count' => test_command.length.to_s })
        end
      end

      it_behaves_like 'rejects non-String data with 400'
    end
  end

  describe '#rpc_interactive_write' do
    let(:test_command) { 'help' }

    subject(:response) { rpc.rpc_interactive_write(target_sid, test_command) }

    context 'with shell session' do
      let(:session) do
        session = Msf::Sessions::CommandShell.new(rstream)
        session.framework = framework
        session
      end

      it_behaves_like 'interactive shell write'
      it_behaves_like 'rejects non-String data with 400'
    end

    context 'with meterpreter session' do
      let(:session) { meterpreter_session }

      it_behaves_like 'interactive write'
      it_behaves_like 'rejects non-String data with 400'
    end

    context 'with postgresql session' do
      let(:session) { postgresql_session }

      it_behaves_like 'interactive write'
      it_behaves_like 'rejects non-String data with 400'
    end
  end

  describe '#rpc_meterpreter_write' do
    let(:test_command) { 'help' }

    subject(:response) { rpc.rpc_meterpreter_write(target_sid, test_command) }

    context 'with shell session' do
      let(:session) do
        session = Msf::Sessions::CommandShell.new(rstream)
        session.framework = framework
        session
      end

      it_behaves_like 'interactive shell write'
      it_behaves_like 'rejects non-String data with 400'
    end

    context 'with meterpreter session' do
      let(:session) { meterpreter_session }

      it_behaves_like 'interactive write'
      it_behaves_like 'rejects non-String data with 400'
    end

    context 'with postgresql session' do
      let(:session) { postgresql_session }

      it_behaves_like 'interactive write'
      it_behaves_like 'rejects non-String data with 400'
    end
  end

  describe '#rpc_ring_put' do
    let(:test_command) { 'help' }

    subject(:response) { rpc.rpc_ring_put(target_sid, test_command) }

    context 'with shell session' do
      let(:session) do
        session = Msf::Sessions::CommandShell.new(rstream)
        session.framework = framework
        session
      end

      it_behaves_like 'rejects non-String data with 400'
    end
  end
end
