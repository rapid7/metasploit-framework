# frozen_string_literal: true

require 'spec_helper'
require 'tempfile'
require 'timeout'
require Metasploit::Framework.root.join('plugins/meterpreter_aliases.rb').to_path

RSpec.describe Msf::Plugin::MeterpreterAliases do
  include_context 'Msf::UIDriver'

  let(:framework) { instance_double(Msf::Framework, sessions: sessions, events: events, modules: modules) }
  let(:sessions) { {} }
  let(:events) { instance_double(Msf::EventDispatcher, add_session_subscriber: nil, remove_session_subscriber: nil) }
  let(:modules) { double('Module manager', create: double('Post module', type: 'post')) }
  let(:configuration_file) { Tempfile.new(['meterpreter-aliases', '.yml']) }
  let(:plugin) { described_class.new(framework, 'Config' => configuration_file.path, 'LocalOutput' => driver_output) }
  let(:alias_class) { described_class::AliasDispatcher }

  def definition(platforms: ['linux'], **action)
    { 'description' => 'Test alias', 'platforms' => platforms }.merge(action.empty? ? { 'module' => 'post/linux/gather/enum_system' } : action.transform_keys(&:to_s))
  end

  def write_configuration(aliases)
    configuration_file.rewind
    configuration_file.truncate(0)
    configuration_file.write(YAML.dump('version' => 1, 'aliases' => aliases))
    configuration_file.flush
  end

  def add_session(sid, platform: 'linux')
    session = double("Meterpreter #{sid}", type: 'meterpreter', sid: sid, platform: platform, base_platform: platform, commands: [], framework: nil, name: "Session #{sid}")
    console = Rex::Post::Meterpreter::Ui::Console.new(session)
    console.disable_output = true
    allow(session).to receive(:console).and_return(console)
    sessions[sid] = session
    session
  end

  def alias_dispatchers(session)
    session.console.dispatcher_stack.grep(alias_class)
  end

  def register_command(session, command)
    extension = Class.new do
      include Rex::Post::Meterpreter::Ui::Console::CommandDispatcher

      define_method(:commands) { { command => 'Extension command' } }
      define_method("cmd_#{command}") { |*_args| true }
    end
    session.console.enstack_dispatcher(extension)
  end

  before do
    write_configuration('original' => definition)
  end

  after do
    @plugin&.cleanup
    configuration_file.close!
  end

  # Keep cleanup independent of lazy let evaluation in examples that reject load.
  def start_plugin
    @plugin = plugin
  end

  it 'rejects an initial collision on an eligible platform' do
    session = add_session(1)
    register_command(session, 'original')

    expect { start_plugin }.to raise_error(described_class::Configuration::Error, /conflicts/)
    expect(alias_dispatchers(session)).to be_empty
    expect(events).to have_received(:remove_session_subscriber)
  end

  it 'ignores aliases unavailable on the current platform' do
    session = add_session(1, platform: 'windows')
    register_command(session, 'getsystem')
    write_configuration('getsystem' => definition)

    start_plugin

    expect(alias_dispatchers(session).length).to eq(1)
    expect(alias_dispatchers(session).first.commands).not_to include('getsystem')
  end

  it 'keeps a late conflicting alias disabled after a rejected reload' do
    session = add_session(1)
    start_plugin
    extension = register_command(session, 'original')
    expect(extension).to receive(:cmd_original).once
    expect(session).not_to receive(:execute_script)

    expect(plugin.reload_configuration).to be(false)
    expect(alias_dispatchers(session).first.commands).not_to include('original')
    expect(session.console.run_single('original'.dup)).to be(true)
  end

  it 'does not reattach a closing session that the session manager has not yet removed' do
    session = add_session(1)
    start_plugin
    plugin.on_session_close(session)

    expect(plugin.reload_configuration).to be(true)
    expect(alias_dispatchers(session)).to be_empty
  end

  it 'retries a previously rejected session when the conflicting alias is removed' do
    start_plugin
    session = add_session(1)
    register_command(session, 'original')
    plugin.on_session_open(session)
    expect(alias_dispatchers(session)).to be_empty
    write_configuration('replacement' => definition)

    expect(plugin.reload_configuration).to be(true)
    expect(alias_dispatchers(session).sole.commands).to include('replacement')
  end

  it 'keeps the original configuration path when the console changes directories' do
    expected_path = Dir.chdir(File.dirname(configuration_file.path)) do
      @plugin = described_class.new(framework, 'Config' => File.basename(configuration_file.path), 'LocalOutput' => driver_output)
      File.expand_path(File.basename(configuration_file.path))
    end

    expect(@plugin.reload_configuration).to be(true)
    expect(@plugin.configure_alias('shortcut', 'help')).to be(true)
    @plugin.print_configuration
    expect(@output).to include("Meterpreter alias configuration: #{expected_path}")
  end

  it 'stops a recursive resource alias even when the resource reloads aliases' do
    session = add_session(1)
    Tempfile.create(['meterpreter-alias', '.rc']) do |resource|
      resource.write("aliases_reload\nrecon\n")
      resource.flush
      write_configuration('recon' => definition(resource: resource.path))
      start_plugin
      # Bound the recursion even if the guard regresses.
      calls = 0
      allow(session.console).to receive(:load_resource).and_wrap_original do |original, path|
        calls += 1
        original.call(path) if calls == 1
      end

      session.console.run_single(+'recon', propagate_errors: true)
      expect(calls).to eq(1)
    end
  end

  it 'replaces every existing generation and revokes saved old dispatchers' do
    first = add_session(1)
    second = add_session(2)
    start_plugin
    old = [first, second].map { |session| alias_dispatchers(session).first }
    write_configuration('replacement' => definition)

    expect(plugin.reload_configuration).to be(true)

    [first, second].each do |session|
      expect(alias_dispatchers(session).length).to eq(1)
      expect(alias_dispatchers(session).first.commands).to include('replacement')
    end
    old.each do |dispatcher|
      expect(dispatcher.commands).to be_empty
      expect(dispatcher.cmd_original).to be(false)
      expect(dispatcher.cmd_aliases_reload).to be(false)
    end
  end

  it 'preserves an extension enstacked while a dispatcher is being replaced' do
    session = add_session(1)
    start_plugin
    write_configuration('replacement' => definition)
    stack = session.console.dispatcher_stack
    extension = nil
    allow(stack).to receive(:index).and_wrap_original do |original, *args, &block|
      position = original.call(*args, &block)
      extension ||= register_command(session, 'replacement')
      position
    end

    plugin.reload_configuration

    expect(stack).to include(extension)
    expect(alias_dispatchers(session).sole.commands).not_to include('replacement')
    expect(extension).to receive(:cmd_replacement).once
    expect(session).not_to receive(:execute_script)
    session.console.run_single(+'replacement', propagate_errors: true)
  end

  [false, true].each do |after_removal|
    it "restores every console and registry when interrupted #{after_removal ? 'after' : 'before'} removing the old dispatcher" do
      first = add_session(1)
      second = add_session(2)
      start_plugin
      old = [first, second].map { |session| alias_dispatchers(session).first }
      stack = second.console.dispatcher_stack
      interrupt = true
      allow(stack).to receive(:delete).and_wrap_original do |original, dispatcher|
        if interrupt && dispatcher.equal?(old.last)
          interrupt = false
          original.call(dispatcher) if after_removal
          raise Interrupt
        end

        original.call(dispatcher)
      end
      write_configuration('replacement' => definition)

      expect { plugin.reload_configuration }.to raise_error(Interrupt)

      [first, second].zip(old).each do |session, dispatcher|
        expect(alias_dispatchers(session)).to eq([dispatcher])
        expect(dispatcher.commands).to include('original')
        expect(dispatcher.commands).not_to include('replacement')
      end
      plugin.print_configuration
      expect(@output).to include('original - Test alias')
      expect(@output).not_to include('replacement - Test alias')
    end
  end

  it 'validates sessions arriving during replacement against the new generation' do
    add_session(1)
    start_plugin
    write_configuration('replacement' => definition)
    staged = Queue.new
    resume = Queue.new
    allow(alias_class).to receive(:new).and_wrap_original do |original, *args, **kwargs|
      if kwargs[:registry]['aliases'].key?('replacement')
        staged << true
        resume.pop
      end
      original.call(*args, **kwargs)
    end
    reloader = Thread.new { plugin.reload_configuration }
    opener = nil
    begin
      Timeout.timeout(5) { staged.pop }
      arriving = add_session(2)
      register_command(arriving, 'replacement')
      opener = Thread.new { plugin.on_session_open(arriving) }
      resume << true

      expect(Timeout.timeout(5) { reloader.value }).to be(true)
      Timeout.timeout(5) { opener.value }
      expect(alias_dispatchers(arriving)).to be_empty
    ensure
      resume << true
      [reloader, opener].compact.each { |thread| thread.kill if thread.alive? }
    end
  end

  it 'cannot publish an in-flight attachment after cleanup' do
    start_plugin
    arriving = add_session(1)
    building = Queue.new
    resume = Queue.new
    allow(alias_class).to receive(:new).and_wrap_original do |original, *args, **kwargs|
      building << true
      resume.pop
      original.call(*args, **kwargs)
    end
    opener = Thread.new { plugin.on_session_open(arriving) }
    unloader = nil
    begin
      Timeout.timeout(5) { building.pop }
      unloader = Thread.new { plugin.cleanup }
      resume << true
      Timeout.timeout(5) { opener.value }
      Timeout.timeout(5) { unloader.value }

      expect(alias_dispatchers(arriving)).to be_empty
      expect(alias_class).not_to receive(:new)
      plugin.on_session_open(arriving)
      expect(plugin.reload_configuration).to be(false)
    ensure
      resume << true
      [opener, unloader].compact.each { |thread| thread.kill if thread.alive? }
    end
  end

  it 'creates, replaces, and removes command aliases through the framework command' do
    session = add_session(1)
    dispatcher = described_class::ConsoleCommandDispatcher.new(driver)
    allow(driver).to receive(:append_dispatcher).with(described_class::ConsoleCommandDispatcher).and_return(dispatcher)
    allow(driver).to receive(:remove_dispatcher)
    @plugin = described_class.new(framework, 'Config' => configuration_file.path, 'ConsoleDriver' => driver)

    expect(dispatcher.cmd_meterpreter_alias('shortcut', 'original')).to be(true)
    expect(dispatcher.cmd_meterpreter_alias('shortcut', 'help')).to be(false)
    expect(dispatcher.cmd_meterpreter_alias('-f', 'shortcut', 'help')).to be(true)
    expect(alias_dispatchers(session).first.commands).to include('shortcut')
    expect(dispatcher.cmd_meterpreter_alias('-c', 'shortcut')).to be(true)
    expect(alias_dispatchers(session).first.commands).not_to include('shortcut')
    expect(dispatcher.cmd_meterpreter_alias('-c', '*')).to be(true)
    expect(alias_dispatchers(session).first.commands.keys).to match_array(%w[aliases aliases_reload])
  end

  it 'creates resource aliases and resets in-memory edits on reload' do
    session = add_session(1)
    start_plugin
    Tempfile.create(['meterpreter-alias', '.rc']) do |resource|
      expect(plugin.configure_alias('-r', 'recon', resource.path)).to be(true)
      expect(alias_dispatchers(session).first.commands).to include('recon')
    end

    expect(plugin.reload_configuration).to be(true)
    expect(alias_dispatchers(session).first.commands).not_to include('recon')
  end

  it 'edits and validates the YAML file through the framework command' do
    session = add_session(1)
    start_plugin
    allow(Rex::Compat).to receive(:getenv).with('EDITOR').and_return('test-editor --wait')
    expect(plugin).to receive(:system).with('test-editor', '--wait', configuration_file.path) do
      write_configuration('edited' => definition)
      true
    end

    expect(plugin.configure_alias('-e')).to be(true)
    expect(alias_dispatchers(session).first.commands).to include('edited')
  end
end
