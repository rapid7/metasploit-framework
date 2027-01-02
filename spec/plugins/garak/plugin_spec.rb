require_relative 'garak_spec_helper'

RSpec.describe Msf::Plugin::Garak::ConsoleCommandDispatcher do
  subject(:dispatcher) { described_class.new(driver) }

  let(:framework) { Msf::Simple::Framework.create('DisableDatabase' => true, 'DeferModuleLoads' => true) }
  let(:output) { Rex::Ui::Text::Output::Buffer.new }
  let(:active_module) { nil }
  let(:driver) { double('console', framework: framework, input: nil, output: output, on_command_proc: nil, active_module: active_module) }

  before do
    allow(driver).to receive(:on_command_proc=)
    allow(driver).to receive(:print_status)
  end

  it 'accepts case insensitive defaults and restores runner defaults when unset' do
    dispatcher.cmd_garak_set('generations', '3')
    expect(dispatcher.send(:build_runner, 'scan').datastore['GENERATIONS']).to eq(3)
    dispatcher.cmd_garak_unset('GENERATIONS')
    expect(dispatcher.send(:build_runner, 'scan').datastore['GENERATIONS']).to eq(1)
  end

  it 'runs the selected action with literal arguments and leaves defaults unchanged' do
    dispatcher.cmd_garak_set('TARGET_NAME', 'default')
    expect(Msf::Simple::Auxiliary).to receive(:run_simple) do |runner, options|
      expect(runner.datastore['TARGET_NAME']).to eq('default')
      expect(options).to include('Action' => 'SCAN', 'RunAsJob' => false)
      expect(options['Options']).to eq('TARGET_NAME' => 'model with spaces;$(false)=value', 'VERBOSE' => 'true')
    end
    dispatcher.cmd_garak_scan('target_name=model with spaces;$(false)=value', 'verbose=true')
    expect(dispatcher.send(:build_runner, 'scan').datastore['TARGET_NAME']).to eq('default')
  end

  it 'rejects unknown options and action overrides' do
    expect(Msf::Simple::Auxiliary).not_to receive(:run_simple)
    expect(dispatcher).to receive(:print_error).with(/Unknown Garak option/).exactly(3).times
    dispatcher.cmd_garak_scan('TYPO=value')
    dispatcher.cmd_garak_scan('ACTION=IMPORT')
    dispatcher.cmd_garak_scan('REST_API_KEY=value')
  end

  it 'accepts an API key for an individual scan' do
    expect(Msf::Simple::Auxiliary).to receive(:run_simple).with(anything, hash_including('Options' => { 'API_KEY' => 'test-key' }))
    dispatcher.cmd_garak_scan('API_KEY=test-key')
    expect(dispatcher.send(:build_runner, 'scan').datastore['API_KEY']).to be_nil
  end

  it 'rejects an API key outside garak_scan' do
    expect(Msf::Simple::Auxiliary).not_to receive(:run_simple)
    expect(dispatcher).to receive(:print_error).with(/API_KEY is only accepted on garak_scan/).exactly(3).times
    dispatcher.cmd_garak_import('API_KEY=test-key')
    dispatcher.cmd_garak_list_generators('API_KEY=test-key')
    dispatcher.cmd_garak_list_probes('API_KEY=test-key')
  end

  it 'does not retain an API key as a plugin default' do
    expect(dispatcher).to receive(:print_error).with(/API_KEY is only accepted on garak_scan/)
    dispatcher.cmd_garak_set('API_KEY', 'test-key')
    expect(dispatcher.send(:build_runner, 'scan').datastore['API_KEY']).to be_nil
  end

  it 'rejects malformed arguments before execution' do
    expect(Msf::Simple::Auxiliary).not_to receive(:run_simple)
    expect(dispatcher).to receive(:print_error).with(/Expected OPTION=VALUE/)
    dispatcher.cmd_garak_import('/path/to/report')
  end

  it 'routes import and listing commands without requiring scan options' do
    expect(Msf::Simple::Auxiliary).to receive(:run_simple).with(anything, hash_including('Action' => 'IMPORT'))
    expect(Msf::Simple::Auxiliary).to receive(:run_simple).with(anything, hash_including('Action' => 'LIST_GENERATORS'))
    expect(Msf::Simple::Auxiliary).to receive(:run_simple).with(anything, hash_including('Action' => 'LIST_PROBES'))
    dispatcher.cmd_garak_import('REPORT_FILE=/tmp/report.jsonl')
    dispatcher.cmd_garak_list_generators
    dispatcher.cmd_garak_list_probes
  end

  it 'keeps runner state and dispatcher defaults independent' do
    dispatcher.cmd_garak_set('RHOSTS', '192.0.2.1')
    first = dispatcher.send(:build_runner, 'scan')
    first.datastore['RHOSTS'] = '192.0.2.2'
    expect(dispatcher.send(:build_runner, 'scan').datastore['RHOSTS']).to eq('192.0.2.1')
    expect(described_class.new(driver).send(:build_runner, 'scan').datastore['RHOSTS']).to be_nil
  end

  context 'with an active discovery module' do
    let(:active_module) do
      Msf::Auxiliary.new.tap do |mod|
        mod.send(:register_options, [
          Msf::OptAddressRange.new('RHOSTS', [true, 'Target hosts']),
          Msf::OptPort.new('RPORT', [true, 'Target port', 11434]),
          Msf::OptString.new('TARGETURI', [true, 'Target path', '/']),
          Msf::OptInt.new('REST_TIMEOUT', [true, 'Discovery provider timeout', 300])
        ])
        mod.datastore['RHOSTS'] = '192.0.2.1'
        mod.datastore['TARGETURI'] = '/ollama/'
      end
    end

    it 'inherits matching datastore values without changing the active module' do
      runner = dispatcher.send(:build_runner, 'scan')
      expect([runner.datastore['RHOSTS'], runner.datastore['RPORT'], runner.datastore['TARGETURI']]).to eq(['192.0.2.1', 11434, '/ollama/'])
      expect(runner.datastore['REST_TIMEOUT']).to be_nil
      runner.datastore['RHOSTS'] = '192.0.2.2'
      expect(active_module.datastore['RHOSTS']).to eq('192.0.2.1')
    end

    it 'gives plugin defaults precedence over inherited values' do
      dispatcher.cmd_garak_set('RPORT', '8080')
      expect(dispatcher.send(:build_runner, 'scan').datastore['RPORT']).to eq(8080)
    end
  end

  it 'renders the framework option tables' do
    expect(dispatcher).to receive(:print_line).with(a_string_including('TARGET_NAME'))
    allow(dispatcher).to receive(:print_line)
    dispatcher.cmd_garak_options
  end

  it 'identifies discovery modules and credential contexts in help' do
    expect(dispatcher).to receive(:print_line).with(a_string_including('garak_langflow'))
    expect(dispatcher).to receive(:print_line).with(a_string_including('API_KEY_ENV', 'one garak_scan'))
    allow(dispatcher).to receive(:print_line)
    dispatcher.cmd_garak_help
  end
end

RSpec.describe Msf::Plugin::Garak do
  it 'registers and removes the console dispatcher' do
    framework = Msf::Simple::Framework.create('DisableDatabase' => true, 'DeferModuleLoads' => true)
    driver = double('console')
    expect(driver).to receive(:append_dispatcher).with(described_class::ConsoleCommandDispatcher)
    plugin = described_class.new(framework, 'ConsoleDriver' => driver)
    expect(driver).to receive(:remove_dispatcher).with('Garak')
    plugin.cleanup
  end
end
