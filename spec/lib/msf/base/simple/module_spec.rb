# frozen_string_literal: true

require 'spec_helper'
require 'msf/base/simple/module'

RSpec.describe Msf::Simple::Module do
  let(:framework_datastore) { Msf::DataStore.new }
  let(:framework) { instance_double(Msf::Framework, datastore: framework_datastore) }

  let(:child_class) do
    Class.new(Msf::Module) do
      include Msf::Simple::Module
    end
  end

  let(:parent_datastore) do
    ds = Msf::ModuleDataStore.new(nil)
    ds.import_options(
      Msf::OptionContainer.new([
        Msf::OptString.new('RHOSTS', [true, 'Target host']),
        Msf::OptPort.new('RPORT', [true, 'Target port', 80]),
        Msf::OptString.new('HttpUsername', [false, 'HTTP username', '']),
        Msf::OptString.new('UnsetOptional', [false, 'Optional unset', nil])
      ])
    )
    ds.import_defaults_from_hash({ 'RPORT' => 443 }, imported_by: 'spec')
    ds['RHOSTS'] = '192.0.2.10'
    ds['HttpUsername'] = 'parent_admin'
    ds
  end

  subject(:child_mod) do
    mod = child_class.new
    allow(mod).to receive(:framework).and_return(framework)
    mod.send(:register_options, [
      Msf::OptString.new('RHOSTS', [true, 'Target host']),
      Msf::OptPort.new('RPORT', [true, 'Target port', 80]),
      Msf::OptString.new('HttpUsername', [false, 'HTTP username', '']),
      Msf::OptString.new('ChildOnly', [false, 'Child only option', 'keep_me'])
    ])
    mod.send(:deregister_options, 'HttpUsername')
    mod
  end

  describe '#_import_extra_options' do
    context 'when Options is an Msf::DataStore' do
      before(:each) do
        child_mod._import_extra_options('Options' => parent_datastore)
      end

      it 'imports non-nil parent options while skipping deregistered options' do
        aggregate_failures do
          expect(child_mod.datastore['RHOSTS']).to eq('192.0.2.10')
          expect(child_mod.datastore['RPORT']).to eq(443)
          expect(child_mod.datastore['HttpUsername']).to be_nil
          expect(child_mod.datastore['ChildOnly']).to eq('keep_me')
        end
      end

      it 'does not merge the parent datastore option definitions into the child datastore' do
        aggregate_failures do
          expect(child_mod.datastore.options).not_to have_key('HttpUsername')
          expect(child_mod.datastore.options).not_to have_key('UnsetOptional')
        end
      end
    end

    context 'when Options is a Hash containing a deregistered option' do
      it 'skips the deregistered option and imports registered options' do
        child_mod._import_extra_options('Options' => { 'RHOSTS' => '192.0.2.20', 'HttpUsername' => 'leaked' })

        aggregate_failures do
          expect(child_mod.datastore['RHOSTS']).to eq('192.0.2.20')
          expect(child_mod.datastore['HttpUsername']).to be_nil
        end
      end
    end
  end
end
