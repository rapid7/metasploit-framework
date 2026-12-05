# -*- coding:binary -*-

require 'spec_helper'

RSpec.describe Msf::OptCondition do
  describe '.format_conditions' do
    [
      {
        conditions: ['Winrm::Auth', '==', 'kerberos'],
        expected: 'Winrm::Auth is kerberos'
      },
      {
        conditions: %w[TARGET != Automatic],
        expected: 'TARGET is not Automatic'
      },
      {
        conditions: ['ACTION', 'in', %w[VSS_MOUNT VSS_UNMOUNT]],
        expected: 'ACTION is one of VSS_MOUNT,VSS_UNMOUNT'
      },
      {
        conditions: ['Winrm::Auth', 'nin', ['kerberos', 'plain']],
        expected: 'Winrm::Auth not in kerberos,plain'
      },
      {
        conditions: ['ScheduleRemoteSystem', 'in', [nil, '']],
        expected: 'ScheduleRemoteSystem is blank'
      },
      {
        conditions: ['ScheduleRemoteSystem', 'nin', [nil, '']],
        expected: 'ScheduleRemoteSystem is not blank'
      },
    ].each do |test|
      context "when the conditions are #{test[:conditions].inspect}" do
        it "returns the expected string #{test[:expected]}" do
          mod = instance_double(Msf::Module)
          option = Msf::OptString.new('foo', conditions: test[:conditions])
          expect(described_class.format_conditions(mod, option)).to eq test[:expected]
        end
      end
    end
  end

  describe '.option_active?' do
    let(:option) { Msf::OptString.new('WRITE_DIR', conditions: %w[MODE == disk]) }

    it 'returns true when the option has no conditions' do
      expect(described_class.option_active?(Msf::OptString.new('WRITE_DIR'), datastore: { 'MODE' => 'memory' })).to be true
    end

    it 'returns true when the datastore is nil' do
      expect(described_class.option_active?(option, datastore: nil)).to be true
    end

    it 'returns true when the datastore value meets the condition' do
      expect(described_class.option_active?(option, datastore: { 'MODE' => 'disk' })).to be true
    end

    it 'returns false when the datastore value does not meet the condition' do
      expect(described_class.option_active?(option, datastore: { 'MODE' => 'memory' })).to be false
    end

    it 'returns true when the datastore has no value for the condition source' do
      expect(described_class.option_active?(option, datastore: {})).to be true
    end

    context 'with a boolean condition' do
      let(:option) { Msf::OptString.new('WRITE_DIR', conditions: ['USE_MEMORY', '==', false]) }

      it 'returns true when the condition source is false' do
        expect(described_class.option_active?(option, datastore: { 'USE_MEMORY' => false })).to be true
      end

      it 'returns false when the condition source is true' do
        expect(described_class.option_active?(option, datastore: { 'USE_MEMORY' => true })).to be false
      end
    end

    context 'with a blank condition' do
      let(:option) { Msf::OptString.new('WRITE_DIR', conditions: ['REMOTE_SYSTEM', 'nin', [nil, '']]) }

      it 'evaluates a present nil condition source' do
        expect(described_class.option_active?(option, datastore: { 'REMOTE_SYSTEM' => nil })).to be false
      end
    end

    it 'returns true for an ACTION condition, which needs a module to resolve' do
      action_option = Msf::OptString.new('WRITE_DIR', conditions: %w[ACTION == WRITE])
      expect(described_class.option_active?(action_option, datastore: { 'ACTION' => 'READ' })).to be true
    end

    it 'returns true for a TARGET condition, which needs a module to resolve' do
      target_option = Msf::OptString.new('WRITE_DIR', conditions: %w[TARGET == Linux])
      expect(described_class.option_active?(target_option, datastore: {})).to be true
    end
  end

  describe '.show_option' do
    it 'preserves a false condition source' do
      datastore = { 'USE_MEMORY' => false }
      mod = instance_double(Msf::Module, datastore: datastore)
      option = Msf::OptString.new('WRITE_DIR', conditions: ['USE_MEMORY', '==', false])

      expect(described_class.show_option(mod, option)).to be true
    end

    it 'uses the same conservative behavior for a missing condition source' do
      datastore = {}
      mod = instance_double(Msf::Module, datastore: datastore)
      option = Msf::OptString.new('WRITE_DIR', conditions: %w[MODE == disk])

      expect(described_class.show_option(mod, option)).to be true
    end
  end
end
