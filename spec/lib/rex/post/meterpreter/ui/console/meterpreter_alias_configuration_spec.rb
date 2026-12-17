# frozen_string_literal: true

require 'spec_helper'
require 'rex/post/meterpreter/ui/console/meterpreter_alias_configuration'
require 'tempfile'

RSpec.describe Rex::Post::Meterpreter::Ui::Console::MeterpreterAliasConfiguration do
  def load_yaml(yaml, module_validator: nil)
    Tempfile.create(['meterpreter-aliases', '.yml']) do |file|
      file.write(yaml)
      file.flush
      return described_class.load(path: file.path, module_validator: module_validator)
    end
  end

  let(:valid_yaml) do
    <<~YAML
      version: 1
      aliases:
        example:
          description: Run an example module
          platforms: [linux]
          module: post/linux/gather/enum_system
          positional:
            - option: TARGET_PATH
              required: true
          defaults:
            VERBOSE: false
          switches:
            "-x":
              description: Enable execution
              options:
                EXECUTE: true
          architecture_options:
            source: sysinfo
            values:
              aarch64:
                TARGET: 2
    YAML
  end

  it 'normalizes and freezes valid YAML' do
    configuration = load_yaml(valid_yaml)

    expect(configuration['aliases']['example']['architecture_options']['values']['aarch64']['TARGET']).to eq(2)
    expect(configuration).to be_frozen
    expect(configuration['aliases']['example']).to be_frozen
  end

  it 'accepts hyphenated alias names' do
    configuration = load_yaml(valid_yaml.sub('example:', 'execute-assembly:'))

    expect(configuration['aliases']).to include('execute-assembly')
  end

  it 'rejects an unsupported schema version' do
    expect { load_yaml(valid_yaml.sub('version: 1', 'version: 2')) }.to raise_error(described_class::Error, /version/)
  end

  it 'rejects a missing schema version' do
    expect { load_yaml(valid_yaml.sub("version: 1\n", '')) }.to raise_error(described_class::Error, /version/)
  end

  it 'canonicalizes option names in every layer' do
    document = YAML.safe_load(valid_yaml)
    definition = document['aliases']['example']
    definition['defaults'] = { 'Target_Path' => 'default', 'target_path' => 'last default' }
    definition['positional'].first['option'] = 'target_path'
    definition['switches']['-x']['options'] = { 'target_PATH' => 'switch' }
    definition['architecture_options']['values']['aarch64'] = { 'TaRgEt_PaTh' => 'architecture' }

    normalized = load_yaml(YAML.dump(document))['aliases']['example']

    expect(normalized['defaults']).to eq('TARGET_PATH' => 'last default')
    expect(normalized['positional'].first['option']).to eq('TARGET_PATH')
    expect(normalized['switches']['-x']['options']).to eq('TARGET_PATH' => 'switch')
    expect(normalized['architecture_options']['values']['aarch64']).to eq('TARGET_PATH' => 'architecture')
  end

  it 'rejects duplicate positional names regardless of case' do
    document = YAML.safe_load(valid_yaml)
    document['aliases']['example']['positional'] << { 'option' => 'target_path' }

    expect { load_yaml(YAML.dump(document)) }.to raise_error(described_class::Error, /duplicate option: TARGET_PATH/)
  end

  it 'accepts a console command alias' do
    configuration = load_yaml("version: 1\naliases:\n  info_shortcut:\n    description: System information\n    platforms: ['*']\n    command: sysinfo\n")

    expect(configuration['aliases']['info_shortcut']['command']).to eq('sysinfo')
  end

  it 'resolves resource paths relative to the configuration file' do
    Tempfile.create(['meterpreter-resource', '.rc']) do |resource|
      yaml = "version: 1\naliases:\n  recon:\n    description: Recon\n    platforms: [linux]\n    resource: #{File.basename(resource.path)}\n"

      expect(load_yaml(yaml)['aliases']['recon']['resource']).to eq(resource.path)
    end
  end

  it 'rejects unavailable resource files' do
    yaml = "version: 1\naliases:\n  recon:\n    description: Recon\n    platforms: [linux]\n    resource: missing/subdirectory/recon.rc\n"

    expect { load_yaml(yaml) }.to raise_error(described_class::Error, /file is unavailable/)
  end

  it 'reports invalid resource paths as configuration errors' do
    yaml = YAML.dump('version' => 1, 'aliases' => {
      'recon' => { 'description' => 'Recon', 'platforms' => ['linux'], 'resource' => "bad\0path.rc" }
    })

    expect { load_yaml(yaml) }.to raise_error(described_class::Error, /Alias 'recon'.*resource/)
  end

  it 'rejects invalid command quoting before publishing the configuration' do
    yaml = YAML.dump('version' => 1, 'aliases' => {
      'info' => { 'description' => 'Info', 'platforms' => ['linux'], 'command' => 'help "sysinfo' }
    })

    expect { load_yaml(yaml) }.to raise_error(described_class::Error, /Alias 'info'.*command/)
  end

  it 'rejects definitions with multiple actions' do
    document = YAML.safe_load(valid_yaml)
    document['aliases']['example']['command'] = 'sysinfo'

    expect { load_yaml(YAML.dump(document)) }.to raise_error(described_class::Error, /exactly one action/)
  end

  it 'rejects module options on console command aliases' do
    yaml = valid_yaml.sub('module: post/linux/gather/enum_system', 'command: sysinfo')

    expect { load_yaml(yaml) }.to raise_error(described_class::Error, /does not accept module options/)
  end

  it 'rejects unavailable modules' do
    expect do
      load_yaml(valid_yaml, module_validator: ->(_module_name) { false })
    end.to raise_error(described_class::Error, /module is unavailable or unsupported/)
  end

  it 'rejects unknown keys with alias context' do
    expect do
      load_yaml(valid_yaml.sub('platforms: [linux]', "platforms: [linux]\n    arbitrary: true"))
    end.to raise_error(described_class::Error, /Alias 'example'.*unknown key: arbitrary/)
  end

  it 'rejects YAML object deserialization' do
    expect do
      load_yaml("--- !ruby/object:Object {}\n")
    end.to raise_error(described_class::Error, /Unable to parse Meterpreter alias configuration/)
  end
end
