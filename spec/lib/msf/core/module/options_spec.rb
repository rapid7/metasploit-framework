# -*- coding:binary -*-
# frozen_string_literal: true

require 'spec_helper'

RSpec.describe Msf::Module::Options do
  subject(:mod) do
    mod = ::Msf::Module.new
    mod.extend described_class
    mod
  end

  describe '#register_option_group' do
    let(:name) { 'name' }
    let(:description) { 'description' }
    let(:option_names) { %w[option1 option2] }

    context 'there are no registered option groups' do
      it 'registers a new option group' do
        subject.send(:register_option_group, name: name, description: description, option_names: option_names)
        expect(subject.options.groups.length).to eq(1)
        expect(subject.options.groups.keys).to include(name)
      end
    end

    context 'there is a registered option group' do
      let(:existing_name) { 'existing_name' }
      let(:existing_options) { ['existing_option_names'] }
      let(:existing_description) { 'existing_description' }
      before(:each) do
        subject.send(:register_option_group, name: existing_name, description: existing_description, option_names: existing_options)
      end

      it 'registers a an additional option group' do
        subject.send(:register_option_group, name: name, description: description, option_names: option_names)
        expect(subject.options.groups.length).to eq(2)
        expect(subject.options.groups.keys).to include(name, existing_name)
      end

      context 'when adding a group with the same name' do
        it 'merges the option groups together' do
          subject.send(:register_option_group, name: existing_name, description: description, option_names: option_names)
          expect(subject.options.groups.length).to eq(1)
          expect(subject.options.groups.keys).to include(existing_name)
          expect(subject.options.groups[existing_name].option_names).to include(*existing_options, *option_names)
          expect(subject.options.groups[existing_name].description).to eq(description)
        end

        it 'overwrites the existing option group' do
          subject.send(:register_option_group, name: existing_name, description: description, option_names: option_names, merge: false)
          expect(subject.options.groups.length).to eq(1)
          expect(subject.options.groups.keys).to include(existing_name)
          expect(subject.options.groups[existing_name].option_names).to include(*option_names)
          expect(subject.options.groups[existing_name].description).to eq(description)
        end
      end
    end
  end

  describe '#deregister_options' do
    let(:framework_datastore) { Msf::DataStore.new }
    let(:framework) { instance_double(Msf::Framework, datastore: framework_datastore) }

    before(:each) do
      allow(mod).to receive(:framework).and_return(framework)
      mod.send(:register_options, [
        Msf::OptString.new('HttpUsername', [false, 'HTTP username', 'default_user']),
        Msf::OptString.new('RHOST', [true, 'Target host'])
      ])
      framework_datastore['HttpUsername'] = 'global_admin'
      mod.send(:deregister_options, 'HttpUsername')
    end

    it 'removes the option, clears leaked assignments on #validate, and blocks global fallback' do
      mod.datastore['RHOST'] = '192.0.2.10'
      mod.datastore['HttpUsername'] = 'parent_admin'
      mod.validate

      aggregate_failures do
        expect(mod.options).not_to have_key('HttpUsername')
        expect(mod.datastore['HttpUsername']).to be_nil
      end
    end

    it 'propagates deregistered options on #share_datastore without overriding options registered on the target datastore or crashing on nil option entries' do
      shared_mod = ::Msf::Module.new
      shared_mod.extend described_class
      shared_mod.extend Msf::Module::DataStore
      allow(shared_mod).to receive(:framework).and_return(framework)
      shared_mod.send(:register_options, [Msf::OptString.new('RHOST', [true, 'Target host'])])
      shared_mod.datastore.import_option('value_only_key', 'val')
      shared_mod.datastore.import_option('HttpPassword', 'leaked_value_only')

      mod.extend Msf::Module::DataStore
      mod.send(:register_options, [Msf::OptString.new('HttpPassword', [false, 'HTTP password']), Msf::OptString.new('RHOST', [true, 'Target host'])])
      mod.send(:deregister_options, 'HttpPassword', 'RHOST')

      framework_datastore['HttpPassword'] = 'global_secret'
      framework_datastore['RHOST'] = '192.0.2.50'

      mod.share_datastore(shared_mod.datastore)

      aggregate_failures do
        expect(mod.datastore['HttpPassword']).to be_nil
        expect(mod.datastore['RHOST']).to eq('192.0.2.50')
      end
    end
  end
end
