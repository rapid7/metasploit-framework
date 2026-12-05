# -*- coding:binary -*-

require 'spec_helper'
require 'rex/text'

RSpec.describe Msf::OptionContainer do
  describe '#add_option' do
    it 'does not mutate reused CHOST, CPORT, and Proxies instances when they are registered with different visibility flags' do
      {
        'CHOST' => Msf::Opt::CHOST,
        'CPORT' => Msf::Opt::CPORT,
        'Proxies' => Msf::Opt::Proxies
      }.each do |name, option|
        advanced_options = described_class.new
        basic_options = described_class.new

        advanced_options.add_advanced_options([option])
        basic_options.add_options([option])

        expect(advanced_options[name]).to be_advanced
        expect(basic_options[name]).not_to be_advanced
        expect(advanced_options[name]).not_to equal(basic_options[name])
        expect(option).not_to be_advanced
      end
    end
  end

  describe '#[]' do
    let(:mock_opt_class) do
      double('mock_opt_class', name: 'mock_opt_class', new: mock_opt_instance)
    end
    let(:mock_opt_instance) do
      double(
        'mock_opt_instance',
        name: 'option_name',
        'advanced=': nil,
        'evasion=': nil,
        'owner=': nil
      )
    end

    let(:subject) do
      described_class.new(
        {
          'option_name' => [mock_opt_class, true, nil, false]
        }
      )
    end

    it 'returns the option instance when it is present' do
      expect(subject['option_name']).to eq mock_opt_instance
    end

    it 'returns nil when the option is not present' do
      expect(subject['foo']).to be_nil
    end
  end

  describe '#validate' do
    context 'when an RHOSTS option is not present' do
      let(:options_with_rhosts) do
        described_class.new(
          [
            Msf::OptString.new('HttpUsername', required: true, default: nil),
            Msf::OptString.new('HttpPassword', required: true, default: nil),
            Msf::OptFloat.new('FloatValue', required: true, default: 2)
          ]
        )
      end

      it 'returns true when all options are valid' do
        datastore = Msf::ModuleDataStore.new(nil)
        datastore.import_options(options_with_rhosts)
        datastore['HttpUsername'] = 'user'
        datastore['HttpPassword'] = 'pass'
        expect(options_with_rhosts.validate(datastore)).to be true
      end

      it 'raises an error when required values are missing' do
        datastore = Msf::ModuleDataStore.new(nil)
        datastore.import_options(options_with_rhosts)
        datastore['HttpUsername'] = 'user'
        expect { options_with_rhosts.validate(datastore) }.to raise_error(Msf::OptionValidateError) { |error|
          expect(error.options).to eq(['HttpPassword'])
          expect(error.reasons).to eq({})
        }
      end

      it 'has a side effect of normalizing values' do
        datastore = Msf::ModuleDataStore.new(nil)
        datastore.import_options(options_with_rhosts)
        datastore['HttpUsername'] = 'user'
        datastore['HttpPassword'] = 'pass'
        datastore.store('FloatValue', '2.0')
        expect(datastore['FloatValue']).to eq '2.0'
        expect(options_with_rhosts.validate(datastore)).to be true
        expect(datastore['FloatValue']).to eq 2.0
      end
    end

    context 'when a required option has conditions' do
      let(:conditional_options) do
        described_class.new(
          [
            Msf::OptEnum.new('MODE', required: true, default: 'disk', enums: %w[disk memory]),
            Msf::OptString.new('WRITE_DIR', required: true, default: nil, conditions: %w[MODE == disk]),
            Msf::OptInt.new('WRITE_PORT', required: true, default: nil, conditions: %w[MODE == disk])
          ]
        )
      end
      let(:datastore) do
        Msf::ModuleDataStore.new(nil).tap { |ds| ds.import_options(conditional_options) }
      end

      it 'accepts a missing value when the conditions make the option inapplicable' do
        datastore['MODE'] = 'memory'
        expect(conditional_options.validate(datastore)).to be true
      end

      it 'rejects a missing value when the conditions make the option applicable' do
        datastore['MODE'] = 'disk'
        expect { conditional_options.validate(datastore) }.to raise_error(Msf::OptionValidateError) { |error|
          expect(error.options).to contain_exactly('WRITE_DIR', 'WRITE_PORT')
        }
      end

      it 'still rejects an invalid non-blank value when the conditions make the option inapplicable' do
        datastore['MODE'] = 'memory'
        datastore.store('WRITE_PORT', 'not-a-number')
        expect { conditional_options.validate(datastore) }.to raise_error(Msf::OptionValidateError) { |error|
          expect(error.options).to eq(['WRITE_PORT'])
        }
      end

      it 'rejects a missing value when the condition requires a false boolean that is set' do
        bool_options = described_class.new([Msf::OptBool.new('USE_MEMORY', default: true), Msf::OptString.new('WRITE_DIR', required: true, conditions: ['USE_MEMORY', '==', false])])
        bool_datastore = Msf::ModuleDataStore.new(nil).tap { |ds| ds.import_options(bool_options) }
        bool_datastore['USE_MEMORY'] = false
        expect { bool_options.validate(bool_datastore) }.to raise_error(Msf::OptionValidateError)
      end
    end

    context 'when validating the Linux fetch payload options' do
      let(:fetch_options) do
        base = Class.new do
          attr_reader :registered

          def initialize(_info = {}); end

          def fetch_protocol
            'HTTP'
          end

          def register_options(options, _owner = nil)
            (@registered ||= []).concat(options)
          end
        end
        host_class = Class.new(base) { include Msf::Payload::Adapter::Fetch::LinuxOptions }
        described_class.new(host_class.new.registered)
      end
      let(:datastore) do
        Msf::ModuleDataStore.new(nil).tap { |ds| ds.import_options(fetch_options) }
      end

      it 'keeps FETCH_WRITABLE_DIR statically required' do
        expect(fetch_options['FETCH_WRITABLE_DIR'].required?).to be true
      end

      it 'accepts a missing FETCH_WRITABLE_DIR when FETCH_FILELESS is shell-search' do
        datastore['FETCH_FILELESS'] = 'shell-search'
        datastore['FETCH_WRITABLE_DIR'] = nil
        expect { fetch_options.validate(datastore) }.not_to raise_error
      end

      it 'rejects a missing FETCH_WRITABLE_DIR when FETCH_FILELESS is none' do
        datastore['FETCH_FILELESS'] = 'none'
        datastore['FETCH_WRITABLE_DIR'] = nil
        expect { fetch_options.validate(datastore) }.to raise_error(Msf::OptionValidateError) { |error|
          expect(error.options).to include('FETCH_WRITABLE_DIR')
        }
      end
    end

    context 'when an RHOSTS option is present' do
      let(:options_with_rhosts) do
        described_class.new(
          [
            Msf::OptRhosts.new('RHOSTS', required: true),
            Msf::OptString.new('HttpUsername', required: true, default: nil),
            Msf::OptString.new('HttpPassword', required: true, default: nil),
            Msf::OptFloat.new('FloatValue', required: true, default: 2)
          ]
        )
      end

      it 'returns true when all options are valid' do
        datastore = Msf::ModuleDataStore.new(nil)
        datastore.import_options(options_with_rhosts)
        datastore['RHOSTS'] = '198.51.100.1'
        datastore['HttpUsername'] = 'user'
        datastore['HttpPassword'] = 'pass'
        expect(options_with_rhosts.validate(datastore)).to be true
      end

      it 'returns true when RHOST values set required options, i.e. missing required HttpUser/Pass options' do
        datastore = Msf::ModuleDataStore.new(nil)
        datastore.import_options(options_with_rhosts)
        datastore['RHOSTS'] = 'http://foo:bar@198.51.100.1:8080'
        expect(options_with_rhosts.validate(datastore)).to be true
      end

      it 'raises an error when required values are missing' do
        datastore = Msf::ModuleDataStore.new(nil)
        datastore.import_options(options_with_rhosts)
        datastore['RHOSTS'] = '198.51.100.1'
        expect { options_with_rhosts.validate(datastore) }.to raise_error(Msf::OptionValidateError) { |error|
          expect(error.options).to eq(['HttpUsername', 'HttpPassword'])
          expect(error.reasons).to eq({})
        }
      end

      it 'raises an error when RHOSTS is blank' do
        datastore = Msf::ModuleDataStore.new(nil)
        datastore.import_options(options_with_rhosts)
        datastore['RHOSTS'] = ''
        expect { options_with_rhosts.validate(datastore) }.to raise_error(Msf::OptionValidateError) { |error|
          expect(error.options).to eq(['RHOSTS'])
          expect(error.reasons).to eq({})
        }
      end

      it 'raises an error when RHOST values do not set required values, i.e. missing required HttpUser/Pass options' do
        datastore = Msf::ModuleDataStore.new(nil)
        datastore.import_options(options_with_rhosts)
        datastore['RHOSTS'] = 'http://198.51.100.1:8080'
        expect { options_with_rhosts.validate(datastore) }.to raise_error(Msf::OptionValidateError) { |error|
          expect(error.options).to eq(['HttpUsername', 'HttpPassword'])
          expect(error.reasons).to eq({})
        }
      end

      it 'raises an error when some RHOST values do not set required values, i.e. missing required HttpUser/Pass options' do
        datastore = Msf::ModuleDataStore.new(nil)
        datastore.import_options(options_with_rhosts)
        datastore['RHOSTS'] = 'http://user:pass@198.51.100.1:8080 http://user@198.51.100.1:8080 http://198.51.100.1:8081'
        expect { options_with_rhosts.validate(datastore) }.to raise_error(Msf::OptionValidateError) { |error|
          expected_reasons = {
            'HttpPassword' => [
              'for rhosts value http://user@198.51.100.1:8080',
              'for rhosts value http://198.51.100.1:8081'
            ],
            'HttpUsername' => [
              'for rhosts value http://198.51.100.1:8081'
            ]
          }
          expect(error.options).to eq(['HttpPassword', 'HttpUsername'])
          expect(error.reasons).to eq(expected_reasons)
        }
      end

      it 'raises an error when RHOSTS values are invalid' do
        datastore = Msf::ModuleDataStore.new(nil)
        datastore.import_options(options_with_rhosts)
        datastore['RHOSTS'] = 'http://198.51.100.1:8080path http://198.51.100.1:8080 http://foo:bar@198.51.100.1:8080path'
        expect { options_with_rhosts.validate(datastore) }.to raise_error(Msf::OptionValidateError) { |error|
          expected_reasons = {
            'RHOSTS' => [
              'Unexpected values: http://198.51.100.1:8080path, http://foo:bar@198.51.100.1:8080path'
            ]
          }
          expect(error.options).to eq(['RHOSTS', 'HttpUsername', 'HttpPassword'])
          expect(error.reasons).to eq(expected_reasons)
        }
      end

      it 'has a side effect of normalizing values' do
        datastore = Msf::ModuleDataStore.new(nil)
        datastore.import_options(options_with_rhosts)
        datastore['RHOSTS'] = '127.0.0.1'
        datastore['HttpUsername'] = 'user'
        datastore['HttpPassword'] = 'pass'
        datastore.store('FloatValue', '2.0')
        expect(datastore['FloatValue']).to eq '2.0'
        expect(options_with_rhosts.validate(datastore)).to be true
        expect(datastore['FloatValue']).to eq 2.0
      end
    end
  end

  describe '#add_group' do
    subject { described_class.new }
    let(:group) { Msf::OptionGroup.new(name: 'name', description: 'description') }

    context 'when the container has no groups' do
      it 'adds the group to the container' do
        subject.add_group(group)
        expect(subject.groups[group.name]).to be(group)
      end
    end

    context 'when the container has existing groups' do
      let(:existing_group) { Msf::OptionGroup.new(name: 'existing', description: 'existing') }
      before(:each) do
        subject.add_group(existing_group)
      end
      it 'adds an additional group to the container' do
        subject.add_group(group)
        expect(subject.groups.length).to eql(2)
        expect(subject.groups[group.name]).to be(group)
      end

      context 'when adding a new group with an existing groups name' do
        let(:group) { Msf::OptionGroup.new(name: existing_group.name, description: 'description') }
        it 'overwrites the existing group' do
          expect(subject.groups[group.name]).to be(existing_group)
          subject.add_group(group)
          expect(subject.groups.length).to eql(1)
          expect(subject.groups[group.name]).to be(group)
        end
      end
    end
  end

  describe '#remove_group' do
    subject { described_class.new }

    context 'when the container has no groups' do
      it 'has no effect' do
        expect { subject.remove_group('name') }.not_to raise_error
      end
    end

    context 'when the container has existing groups' do
      let(:existing_group) { Msf::OptionGroup.new(name: 'existing', description: 'existing') }
      before(:each) do
        subject.add_group(existing_group)
      end

      it 'removes the group' do
        subject.remove_group(existing_group.name)
        expect(subject.groups).to be_empty
      end
    end
  end
end
