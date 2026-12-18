# frozen_string_literal: true

require 'spec_helper'
require 'rex/post/meterpreter/ui/console/meterpreter_alias_dispatcher'
require 'tempfile'

RSpec.describe Rex::Post::Meterpreter::Ui::Console::MeterpreterAliasDispatcher do
  def stub_architecture(architecture)
    sys_config = double('Meterpreter sys config', sysinfo: { 'Architecture' => architecture })
    allow(session).to receive(:sys).and_return(double('Meterpreter sys extension', config: sys_config))
  end

  # Meterpreter extension aliases such as `sys` are added dynamically at runtime.
  let(:session) { double('Meterpreter client') }
  let(:console) do
    console = Rex::Post::Meterpreter::Ui::Console.new(session)
    console.disable_output = true
    console
  end
  let(:registry) do
    {
      'path' => 'meterpreter_aliases.yml',
      'aliases' => {
        'test_alias' => {
          'description' => 'Run a test module',
          'platforms' => ['linux'],
          'module' => 'post/linux/gather/enum_system',
          'positional' => [
            {
              'option' => 'TARGET_PATH',
              'required' => true
            }
          ],
          'defaults' => {
            'VERBOSE' => false
          },
          'switches' => {
            '-x' => {
              'description' => 'Enable execution',
              'options' => {
                'VERBOSE' => true,
                'EXECUTE' => true
              }
            }
          },
          'architecture_options' => {
            'source' => 'sysinfo',
            'values' => {
              ARCH_X64 => {
                'TARGET' => 0,
                'PAYLOAD' => 'linux/x64/meterpreter/reverse_tcp'
              },
              ARCH_X86 => {
                'TARGET' => 1,
                'PAYLOAD' => 'linux/x86/meterpreter/reverse_tcp'
              },
              ARCH_AARCH64 => {
                'TARGET' => 2,
                'PAYLOAD' => 'linux/aarch64/meterpreter/reverse_tcp'
              }
            }
          }
        },
        'execute-assembly' => {
          'description' => 'Execute a .NET assembly in memory',
          'platforms' => ['windows'],
          'module' => 'post/windows/manage/execute_dotnet_assembly',
          'positional' => [
            {
              'option' => 'DOTNET_EXE',
              'required' => true
            },
            {
              'option' => 'ARGUMENTS',
              'required' => false
            }
          ],
          'defaults' => {},
          'switches' => {},
          'architecture_options' => nil
        },
        'enum_persistence' => {
          'description' => 'Suggest persistence modules for the current session',
          'platforms' => %w[linux osx windows],
          'module' => 'post/multi/recon/persistence_suggester',
          'positional' => [],
          'defaults' => {},
          'switches' => {},
          'architecture_options' => nil
        }
      }
    }
  end
  let(:reload_callback) { instance_double(Proc) }

  before do
    allow(session).to receive(:console).and_return(console)
    allow(session).to receive(:name).and_return('test client name')
    allow(session).to receive(:sid).and_return(1)
    allow(session).to receive(:framework).and_return(nil)
    allow(session).to receive(:base_platform).and_return('linux')
    allow(session).to receive(:commands).and_return([])
  end

  subject(:dispatcher) { described_class.new(console, registry: registry, reload_callback: reload_callback) }

  {
    ARCH_X64 => ['0', 'linux/x64/meterpreter/reverse_tcp'],
    ARCH_X86 => ['1', 'linux/x86/meterpreter/reverse_tcp'],
    ARCH_AARCH64 => ['2', 'linux/aarch64/meterpreter/reverse_tcp']
  }.each do |architecture, (target, payload_name)|
    it "runs architecture options for #{architecture}" do
      allow(session).to receive(:platform).and_return('linux')
      stub_architecture(architecture)
      expect(session).to receive(:execute_script).with(
        'post/linux/gather/enum_system',
        'VERBOSE=false',
        "TARGET=#{target}",
        "PAYLOAD=#{payload_name}",
        'TARGET_PATH=/usr/bin/true',
        'SESSION=1'
      )

      expect(dispatcher.cmd_test_alias('/usr/bin/true')).to be(true)
    end
  end

  it 'applies switch options' do
    allow(session).to receive(:platform).and_return('linux')
    stub_architecture(ARCH_AARCH64)
    expect(session).to receive(:execute_script).with(
      'post/linux/gather/enum_system',
      'VERBOSE=true',
      'TARGET=2',
      'PAYLOAD=linux/aarch64/meterpreter/reverse_tcp',
      'EXECUTE=true',
      'TARGET_PATH=/usr/bin/true',
      'SESSION=1'
    )

    expect(dispatcher.cmd_test_alias('/usr/bin/true', '-x')).to be(true)
  end

  it 'runs execute-assembly with an optional argument string' do
    allow(session).to receive(:platform).and_return('windows')
    expect(session).to receive(:execute_script).with(
      'post/windows/manage/execute_dotnet_assembly',
      'DOTNET_EXE=/tmp/Rubeus.exe',
      'ARGUMENTS=triage /nowrap',
      'SESSION=1'
    )

    expect(dispatcher.public_send('cmd_execute-assembly', '/tmp/Rubeus.exe', 'triage /nowrap')).to be(true)
  end

  it 'runs the persistence suggester alias' do
    allow(session).to receive(:platform).and_return('linux')
    expect(session).to receive(:execute_script).with('post/multi/recon/persistence_suggester', 'SESSION=1')

    expect(dispatcher.cmd_enum_persistence).to be(true)
  end

  it 'hides aliases that do not support the session platform' do
    allow(session).to receive(:platform).and_return('windows')

    expect(dispatcher.commands).not_to include('test_alias')
    expect(dispatcher.cmd_test_alias('/usr/bin/true')).to be(false)
  end

  it 'rejects unknown switches' do
    allow(session).to receive(:platform).and_return('linux')

    expect(session).not_to receive(:execute_script)
    expect(dispatcher.cmd_test_alias('/usr/bin/true', '-z')).to be(false)
  end

  it 'rejects missing required positionals' do
    allow(session).to receive(:platform).and_return('linux')

    expect(session).not_to receive(:execute_script)
    expect(dispatcher.cmd_test_alias).to be(false)
  end

  it 'rejects extra positionals' do
    allow(session).to receive(:platform).and_return('linux')

    expect(session).not_to receive(:execute_script)
    expect(dispatcher.cmd_test_alias('/usr/bin/true', 'extra')).to be(false)
  end

  it 'rejects unsupported architectures' do
    allow(session).to receive(:platform).and_return('linux')
    stub_architecture('unsupported-architecture')

    expect(session).not_to receive(:execute_script)
    expect(dispatcher.cmd_test_alias('/usr/bin/true')).to be(false)
  end

  it 'fails without running the module when the sys extension is unavailable' do
    allow(session).to receive(:platform).and_return('linux')
    allow(session).to receive(:sys).and_return(nil)

    expect(session).not_to receive(:execute_script)
    expect(dispatcher.cmd_test_alias('/usr/bin/true')).to be(false)
  end

  it 'does not execute a command alias when asking for help on an inherited command' do
    allow(session).to receive(:platform).and_return('linux')
    registry['aliases']['exit_help'] = registry['aliases']['enum_persistence']
    console.dispatcher_stack.unshift(dispatcher)
    expect(session).not_to receive(:execute_script)

    console.run_single(+'help exit', propagate_errors: true)
  end

  it 'leaves help for a platform-ineligible alias to the dispatcher that owns the command' do
    allow(session).to receive(:platform).and_return('windows')
    registry['aliases']['run'] = registry['aliases']['test_alias']
    core = console.dispatcher_stack.last
    console.dispatcher_stack.unshift(dispatcher)
    expect(core).to receive(:cmd_run_help)

    console.run_single(+'help run', propagate_errors: true)
  end

  it 'preserves every token after the end-of-options boundary' do
    allow(session).to receive(:platform).and_return('windows')
    expect(session).to receive(:execute_script).with(
      'post/windows/manage/execute_dotnet_assembly', 'DOTNET_EXE=-assembly.exe', 'ARGUMENTS=-h', 'SESSION=1'
    )

    expect(dispatcher.public_send('cmd_execute-assembly', '--', '-assembly.exe', '-h')).to be(true)
  end

  it 'still validates unknown switches before the boundary' do
    allow(session).to receive(:platform).and_return('windows')

    expect(session).not_to receive(:execute_script)
    expect(dispatcher.public_send('cmd_execute-assembly', '-z', '--', '-assembly.exe')).to be(false)
  end

  it 'merges mixed-case options in documented order' do
    allow(session).to receive(:platform).and_return('linux')
    stub_architecture(ARCH_X64)
    definition = registry['aliases']['test_alias']
    definition['defaults'] = { 'Target_Path' => 'default' }
    definition['architecture_options']['values'][ARCH_X64] = { 'target_path' => 'architecture' }
    definition['switches']['-x']['options'] = { 'TaRgEt_PaTh' => 'switch' }
    definition['positional'].first['option'] = 'target_PATH'
    normalized = Rex::Post::Meterpreter::Ui::Console::MeterpreterAliasConfiguration.normalize(
      document: { 'version' => 1, 'aliases' => registry['aliases'] }, path: registry['path']
    )
    normalized_dispatcher = described_class.new(console, registry: normalized)
    expect(session).to receive(:execute_script).with('post/linux/gather/enum_system', 'TARGET_PATH=positional', 'SESSION=1')

    expect(normalized_dispatcher.cmd_test_alias('-x', 'positional')).to be(true)
  end

  it 'binds the module to the invoking session after all configured options' do
    allow(session).to receive(:platform).and_return('linux')
    definition = registry['aliases']['test_alias']
    definition['architecture_options'] = nil
    definition['defaults'] = { 'SESSION' => 2 }
    definition['switches']['-x']['options'] = { 'SESSION' => 3 }
    definition['positional'] = [{ 'option' => 'SESSION', 'required' => true }]
    expect(session).to receive(:execute_script).with('post/linux/gather/enum_system', 'SESSION=1')

    expect(dispatcher.cmd_test_alias('-x', '4')).to be(true)
  end

  [%w[example example_help], %w[example_help example], %w[example example_tabs], %w[example_tabs example], %w[aliases_help], %w[aliases_tabs], %w[aliases_reload_help], %w[help]].each do |names|
    it "rejects the generated namespace collision for #{names.join(', ')} before defining methods" do
      registry['aliases'] = names.to_h { |name| [name, registry['aliases']['enum_persistence']] }
      candidate = described_class.allocate
      expect(candidate).not_to receive(:define_singleton_method)

      expect { candidate.send(:initialize, console, registry: registry) }.to raise_error(
        Rex::Post::Meterpreter::Ui::Console::MeterpreterAliasConfiguration::Error, /conflicts/
      )
    end
  end

  it 'disables an alias when a later dispatcher advertises the same command' do
    allow(session).to receive(:platform).and_return('linux')
    console.dispatcher_stack.unshift(dispatcher)
    extension_class = Class.new do
      include Rex::Post::Meterpreter::Ui::Console::CommandDispatcher

      def commands
        { 'enum_persistence' => 'Extension command' }
      end

      def cmd_enum_persistence
        true
      end
    end
    extension = console.enstack_dispatcher(extension_class)
    expect(extension).to receive(:cmd_enum_persistence).once
    expect(session).not_to receive(:execute_script)

    expect(dispatcher.commands).not_to include('enum_persistence')
    expect(dispatcher.cmd_enum_persistence).to be(false)
    expect(console.run_single('enum_persistence'.dup)).to be(true)
  end

  it 'expands console aliases while preserving argument boundaries' do
    allow(session).to receive(:platform).and_return('linux')
    registry['aliases']['shortcut'] = { 'platforms' => ['*'], 'description' => 'Shortcut', 'command' => 'test_command fixed' }
    forwarded = nil
    allow(console).to receive(:run_single) do |line|
      forwarded = console.send(:parse_line, line)
      true
    end

    expect(dispatcher.cmd_shortcut('two words', '-x')).to be(true)
    expect(forwarded).to eq(['test_command', 'fixed', 'two words', '-x'])
  end

  it 'runs a resource file in the invoking console' do
    allow(session).to receive(:platform).and_return('linux')
    Tempfile.create(['meterpreter-alias', '.rc']) do |resource|
      resource.write("enum_persistence\n")
      resource.flush
      registry['aliases']['recon'] = { 'platforms' => ['linux'], 'description' => 'Recon', 'resource' => resource.path }
      console.dispatcher_stack.unshift(dispatcher)
      expect(session).to receive(:execute_script).with('post/multi/recon/persistence_suggester', 'SESSION=1').once

      expect(dispatcher.cmd_recon).to be(true)
    end
  end

  it 'respects a console that has disabled resource loading' do
    allow(session).to receive(:platform).and_return('linux')
    Tempfile.create(['meterpreter-alias', '.rc']) do |resource|
      registry['aliases']['recon'] = { 'platforms' => ['linux'], 'description' => 'Recon', 'resource' => resource.path }
      console.dispatcher_stack.unshift(dispatcher)
      console.block_command('resource')
      expect(console).not_to receive(:load_resource)

      console.run_single(+'recon', propagate_errors: true)
    end
  end

  it 'rejects recursive command aliases' do
    allow(session).to receive(:platform).and_return('linux')
    registry['aliases']['recursive'] = { 'platforms' => ['linux'], 'description' => 'Recursive', 'command' => 'recursive' }
    console.dispatcher_stack.unshift(dispatcher)
    expect(console).to receive(:print_error).with('Recursive alias: recursive')
    expect(session).not_to receive(:execute_script)

    expect(console.run_single('recursive'.dup)).to be(true)
  end

  it 'reloads through the plugin callback' do
    expect(reload_callback).to receive(:call).and_return(true)

    expect(dispatcher.cmd_aliases_reload).to be(true)
  end
end
