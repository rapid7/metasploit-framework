# frozen_string_literal: true

require 'spec_helper'
require 'msf/core/db_manager/note_data_validator'

RSpec.describe Msf::DBManager::NoteDataValidator do
  let(:nest) { ->(depth, value) { depth.times.reduce(value) { |inner, _| [inner] } } }

  describe '.validate!' do
    it 'accepts nested primitive data' do
      data = {
        'string' => 'value',
        symbol: :value,
        'integer' => 1,
        'float' => 1.5,
        'true' => true,
        'false' => false,
        'nil' => nil,
        'time' => Time.utc(2026, 1, 1),
        'array' => [1, 'two', { nested: false }]
      }

      expect { described_class.validate!(data) }.not_to raise_error
    end

    it 'accepts nil' do
      expect { described_class.validate!(nil) }.not_to raise_error
    end

    it 'accepts cyclic Array and Hash values' do
      data = { values: [] }
      data[:self] = data
      data[:values] << data

      expect { described_class.validate!(data) }.not_to raise_error
    end

    it 'accepts a Hash with a supported default value' do
      expect { described_class.validate!({ mapping: Hash.new('missing') }) }.not_to raise_error
    end

    it 'rejects a Regexp value' do
      expect { described_class.validate!({ pattern: /secret/ }) }
        .to raise_error(ArgumentError, /unsupported Regexp at data\[:pattern\]/)
    end

    it 'rejects a Range value' do
      expect { described_class.validate!({ ports: 1..1024 }) }
        .to raise_error(ArgumentError, /unsupported Range at data\[:ports\]/)
    end

    it 'rejects nested disallowed values' do
      expect { described_class.validate!({ items: ['ok', { range: 1...5 }] }) }
        .to raise_error(ArgumentError, /unsupported Range at data\[:items\]\[1\]\[:range\]/)
    end

    it 'rejects arbitrary Ruby objects' do
      expect { described_class.validate!({ object: Object.new }) }
        .to raise_error(ArgumentError, /unsupported Object at data\[:object\]/)
    end

    it 'rejects a Hash with an unsupported default value' do
      expect { described_class.validate!({ mapping: Hash.new(/secret/) }) }
        .to raise_error(ArgumentError, /unsupported Regexp at data\[:mapping\]\.default/)
    end

    it 'rejects a Hash with a default proc' do
      expect { described_class.validate!({ mapping: Hash.new { |_hash, key| key } }) }
        .to raise_error(ArgumentError, /Hash with a default proc at data\[:mapping\]/)
    end

    it 'rejects unsupported values in instance variables' do
      value = String.new('ok')
      value.instance_variable_set(:@pattern, /secret/)

      expect { described_class.validate!({ value: value }) }
        .to raise_error(ArgumentError, /unsupported Regexp at data\[:value\]\.@pattern/)
    end

    it 'uses a bounded label for Array and Hash keys' do
      key = []
      20.times { key = [key, key] }
      data = {}.compare_by_identity
      data[key] = { pattern: /secret/ }

      expect { described_class.validate!(data) }
        .to raise_error(ArgumentError, /unsupported Regexp at data\[Array key\]\[:pattern\]/)
    end

    it 'enforces the importer nesting limit' do
      expect { described_class.validate!({ items: nest.call(511, nil) }) }.not_to raise_error
      expect { described_class.validate!({ items: nest.call(512, nil) }) }
        .to raise_error(ArgumentError, /maximum nesting depth of 512/)
    end

    it 'accounts for Marshal wrappers at the nesting limit' do
      expect { described_class.validate!({ items: nest.call(510, 'é') }) }.not_to raise_error
      expect { described_class.validate!({ items: nest.call(511, 'é') }) }
        .to raise_error(ArgumentError, /maximum nesting depth of 512/)
      expect { described_class.validate!({ items: nest.call(511, 'é'.b) }) }.not_to raise_error
    end

    it 'uses the top-level Encoding constant when Msf::Encoding is defined' do
      stub_const('Msf::Encoding', Module.new)

      expect { described_class.validate!({ text: 'é' }) }.not_to raise_error
    end

    it 'rejects Strings, Arrays, and Hashes with singleton-class state' do
      extension = Module.new

      expect { described_class.validate!({ text: String.new('ok').extend(extension) }) }
        .to raise_error(ArgumentError, /String with singleton-class state at data\[:text\]/)
      expect { described_class.validate!({ items: [1].extend(extension) }) }
        .to raise_error(ArgumentError, /Array with singleton-class state at data\[:items\]/)
      expect { described_class.validate!({ mapping: { a: 1 }.extend(extension) }) }
        .to raise_error(ArgumentError, /Hash with singleton-class state at data\[:mapping\]/)
    end

    it 'rejects singleton methods on Strings' do
      value = String.new('ok')
      value.define_singleton_method(:extra) { true }

      expect { described_class.validate!({ text: value }) }
        .to raise_error(ArgumentError, /String with singleton-class state at data\[:text\]/)
    end

    it 'rejects recursive Time serialization' do
      time = Time.utc(2026, 1, 1)
      time.instance_variable_set(:@self, time)

      expect { described_class.validate!({ stamp: time }) }
        .to raise_error(ArgumentError, /recursive Time at data\[:stamp\]\.@self/)
    end

    it 'rejects recursive Time serialization through a container' do
      time = Time.utc(2026, 1, 1)
      values = []
      time.instance_variable_set(:@values, values)
      values << time

      expect { described_class.validate!({ stamp: time }) }
        .to raise_error(ArgumentError, /recursive Time at data\[:stamp\]\.@values\[0\]/)
    end

    it 'allows repeated Time references' do
      time = Time.utc(2026, 1, 1)

      expect { described_class.validate!({ started_at: time, seen_at: time }) }.not_to raise_error
    end
  end
end
