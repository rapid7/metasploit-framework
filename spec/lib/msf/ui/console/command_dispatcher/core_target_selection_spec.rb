require 'spec_helper'

RSpec.describe Msf::Ui::Console::CommandDispatcher::Core do
  include_context 'Msf::Simple::Framework'
  include_context 'Msf::UIDriver'

  subject(:core) { described_class.new(driver) }

  let(:old_payload_name) { 'windows/x64/meterpreter/reverse_tcp' }
  let(:replacement_name) { 'windows/shell/reverse_tcp' }
  let(:old_payload) { instance_double(Msf::Payload, options: {}, platform_versions: nil) }
  let(:replacement) { instance_double(Msf::Payload, options: {}, platform_versions: nil) }
  let(:compatible_payloads) { [[replacement_name, nil]] }
  let(:mod) do
    Msf::Exploit.new(
      'Name' => 'Target selection test',
      'Platform' => 'win',
      'Targets' => [['Windows 2000', {}]],
      'DefaultTarget' => 0
    ).tap do |instance|
      instance.datastore['VERBOSE'] = true
      instance.datastore['PAYLOAD'] = old_payload_name if old_payload_name
      allow(instance).to receive(:framework).and_return(framework)
      allow(instance).to receive(:compatible_payloads).and_return(compatible_payloads)
    end
  end

  before do
    allow(core).to receive(:active_module).and_return(mod)
    allow(core).to receive(:import_payload_options)
    allow(driver).to receive(:on_variable_set).and_return(true)
    allow(framework.payloads).to receive(:create).and_return(nil)
    allow(framework.payloads).to receive(:create).with(old_payload_name).and_return(old_payload)
    allow(framework.payloads).to receive(:create).with(replacement_name).and_return(replacement)
    allow(Rex::Socket).to receive(:source_address).and_return('192.0.2.1')
  end

  it 'replaces an explicitly configured, platform-incompatible payload' do
    expect(mod).to receive(:version_compatibility_warnings).with(replacement).twice.and_call_original
    expect(core).to receive(:import_payload_options).with(mod)

    core.cmd_set('TARGET', '0')

    expect(mod.datastore['PAYLOAD']).to eq(replacement_name)
    expect(@error || []).to be_empty
  end

  context 'when the current payload remains platform compatible but not version compatible' do
    let(:compatible_payloads) { [[old_payload_name, nil]] }
    let(:old_payload) do
      instance_double(Msf::Payload, options: {}, platform_versions: {
        'win' => [Msf::Module::VersionRange.new(min: Msf::WindowsVersion::XP_SP2)]
      })
    end

    it 'warns about the current payload requirements' do
      core.cmd_set('TARGET', '0')

      expect(mod.datastore['PAYLOAD']).to eq(old_payload_name)
      expect(@error.join).to include('versions >= Windows XP Service Pack 2')
    end
  end

  context 'when the only replacement is version incompatible' do
    let(:replacement) do
      instance_double(Msf::Payload, options: {}, platform_versions: {
        'win' => [Msf::Module::VersionRange.new(min: Msf::WindowsVersion::XP_SP2)]
      })
    end

    it 'leaves the original payload selected' do
      core.cmd_set('TARGET', '0')

      expect(mod.datastore['PAYLOAD']).to eq(old_payload_name)
    end
  end

  context 'when no payload was previously selected' do
    let(:old_payload_name) { nil }

    it 'selects and checks a default payload' do
      expect(mod).to receive(:version_compatibility_warnings).with(replacement).twice.and_call_original
      expect(core).to receive(:import_payload_options).with(mod)

      core.cmd_set('TARGET', '0')

      expect(mod.datastore['PAYLOAD']).to eq(replacement_name)
    end
  end
end
