require 'spec_helper'
require 'readline'

RSpec.describe Msf::Ui::Console::CommandDispatcher::Modules do
  subject(:dispatcher) { described_class.new(driver) }

  let(:driver) { double('console driver', framework: framework, 'on_command_proc=' => nil) }
  let(:framework) { double('framework', modules: modules) }
  let(:modules) { double('module manager', module_types: ['auxiliary']) }

  before do
    allow(modules).to receive(:module_names).with('auxiliary').and_return(['example'])
    metadata = %w[scanner/dns/example_one scanner/dns/example_two scanner/http/example].map do |name|
      double('module metadata', type: 'auxiliary', ref_name: name)
    end
    allow(Msf::Modules::Metadata::Cache.instance).to receive(:get_metadata).and_return(metadata)
    allow(dispatcher).to receive(:dangerzone_active?).and_return(false)
    allow(Readline).to receive(:completion_append_character=)
  end

  describe '#cmd_use_tabs' do
    it 'suggests only the next component of module paths' do
      expect(dispatcher.cmd_use_tabs('auxiliary/scanner/', ['use'])).to eq(%w[auxiliary/scanner/dns/ auxiliary/scanner/http/])
    end

    it 'completes a partial directory path' do
      expect(dispatcher.cmd_use_tabs('auxiliary/sc', ['use'])).to eq(['auxiliary/scanner/'])
    end

    it 'leaves a single directory completion open for another tab' do
      dispatcher.cmd_use_tabs('auxiliary/sc', ['use'])

      expect(Readline).to have_received(:completion_append_character=).with(nil)
    end

    it 'completes a full module name from the cached metadata' do
      expect(dispatcher.cmd_use_tabs('auxiliary/scanner/dns/example_o', ['use'])).to eq(['auxiliary/scanner/dns/example_one'])
    end

    it 'includes module names from the active registry' do
      expect(dispatcher.cmd_use_tabs('auxiliary/e', ['use'])).to eq(['auxiliary/example'])
    end

    it 'keeps the normal space suffix when completing a module name' do
      dispatcher.cmd_use_tabs('auxiliary/e', ['use'])

      expect(Readline).not_to have_received(:completion_append_character=)
    end

    it 'returns no candidates when there is no match' do
      expect(dispatcher.cmd_use_tabs('auxiliary/unknown', ['use'])).to be_empty
    end
  end
end
