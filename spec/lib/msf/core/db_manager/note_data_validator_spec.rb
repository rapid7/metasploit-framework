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
        .to raise_error(ArgumentError, /unsupported Regexp at data\[Symbol key 0\]/)
    end

    it 'rejects a Range value' do
      expect { described_class.validate!({ ports: 1..1024 }) }
        .to raise_error(ArgumentError, /unsupported Range at data\[Symbol key 0\]/)
    end

    it 'rejects nested disallowed values' do
      expect { described_class.validate!({ items: ['ok', { range: 1...5 }] }) }
        .to raise_error(ArgumentError, /unsupported Range at data\[Symbol key 0\]\[1\]\[Symbol key 0\]/)
    end

    it 'rejects arbitrary Ruby objects' do
      expect { described_class.validate!({ object: Object.new }) }
        .to raise_error(ArgumentError, /unsupported Object at data\[Symbol key 0\]/)
    end

    it 'rejects a Hash with an unsupported default value' do
      expect { described_class.validate!({ mapping: Hash.new(/secret/) }) }
        .to raise_error(ArgumentError, /unsupported Regexp at data\[Symbol key 0\]\.default/)
    end

    it 'rejects a Hash with a default proc' do
      expect { described_class.validate!({ mapping: Hash.new { |_hash, key| key } }) }
        .to raise_error(ArgumentError, /Hash with a default proc at data\[Symbol key 0\]/)
    end

    it 'rejects a Hash that compares keys by identity' do
      expect { described_class.validate!({ mapping: {}.compare_by_identity }) }
        .to raise_error(ArgumentError, /Hash with identity comparison at data\[Symbol key 0\]/)
    end

    it 'rejects unsupported values in instance variables' do
      value = String.new('ok')
      value.instance_variable_set(:@pattern, /secret/)

      expect { described_class.validate!({ value: value }) }
        .to raise_error(ArgumentError, /unsupported Regexp at data\[Symbol key 0\]\.@pattern/)
    end

    it 'uses bounded structural labels instead of hash key text' do
      secret = 'top-secret-key'
      data = { secret => /secret/ }

      expect { described_class.validate!(data) }.to raise_error(ArgumentError, /unsupported Regexp at data\[String key 0\]/) do |error|
        expect(error.message).not_to include(secret)
      end
    end

    it 'uses a bounded label for Array keys' do
      key = [1, 2]
      data = { key => { pattern: /secret/ } }

      expect { described_class.validate!(data) }
        .to raise_error(ArgumentError, /unsupported Regexp at data\[Array key 0\]\[Symbol key 0\]/)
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

    it 'accounts for the Marshal wrapper around non-ASCII Symbols at the nesting limit' do
      expect { described_class.validate!({ items: nest.call(510, :é) }) }.not_to raise_error
      expect { described_class.validate!({ items: nest.call(511, :é) }) }
        .to raise_error(ArgumentError, /maximum nesting depth of 512/)
      expect { described_class.validate!({ items: nest.call(511, :ascii) }) }.not_to raise_error
    end

    it 'allows shared Marshal links at the nesting limit' do
      shared_string = 'é'
      shared_symbol = :é
      shared_time = Time.utc(2026, 1, 1)
      data = {
        first_string: shared_string,
        first_symbol: shared_symbol,
        first_time: shared_time,
        items_string: nest.call(511, shared_string),
        items_symbol: nest.call(511, shared_symbol),
        items_time: nest.call(511, shared_time)
      }

      expect { described_class.validate!(data) }.not_to raise_error
    end

    it 'uses the top-level Encoding constant when Msf::Encoding is defined' do
      stub_const('Msf::Encoding', Module.new)

      expect { described_class.validate!({ text: 'é' }) }.not_to raise_error
    end

    it 'rejects Strings, Arrays, Hashes, and Time with singleton-class state' do
      extension = Module.new
      time = Time.utc(2026, 1, 1).extend(extension)

      expect { described_class.validate!({ text: String.new('ok').extend(extension) }) }
        .to raise_error(ArgumentError, /String with singleton-class state at data\[Symbol key 0\]/)
      expect { described_class.validate!({ items: [1].extend(extension) }) }
        .to raise_error(ArgumentError, /Array with singleton-class state at data\[Symbol key 0\]/)
      expect { described_class.validate!({ mapping: { a: 1 }.extend(extension) }) }
        .to raise_error(ArgumentError, /Hash with singleton-class state at data\[Symbol key 0\]/)
      expect { described_class.validate!({ stamp: time }) }
        .to raise_error(ArgumentError, /Time with singleton-class state at data\[Symbol key 0\]/)
    end

    it 'rejects singleton methods on Strings' do
      value = String.new('ok')
      value.define_singleton_method(:extra) { true }

      expect { described_class.validate!({ text: value }) }
        .to raise_error(ArgumentError, /String with singleton-class state at data\[Symbol key 0\]/)
    end

    it 'rejects private singleton methods on Strings, Arrays, and Hashes' do
      values = [String.new('ok'), [1], { a: 1 }]
      values.each do |value|
        value.define_singleton_method(:secret) { true }
        value.singleton_class.send(:private, :secret)

        expect { described_class.validate!({ value: value }) }
          .to raise_error(ArgumentError, /#{value.class} with singleton-class state at data\[Symbol key 0\]/)
      end
    end

    it 'rejects serialization overrides on Time' do
      time = Time.utc(2026, 1, 1)
      time.define_singleton_method(:_dump) { |_depth| 'bad'.b }

      expect { described_class.validate!({ stamp: time }) }
        .to raise_error(ArgumentError, /Time with singleton-class state at data\[Symbol key 0\]/)
    end

    it 'rejects recursive Time serialization' do
      time = Time.utc(2026, 1, 1)
      time.instance_variable_set(:@self, time)

      expect { described_class.validate!({ stamp: time }) }
        .to raise_error(ArgumentError, /recursive Time at data\[Symbol key 0\]\.@self/)
    end

    it 'rejects recursive Time serialization through a container' do
      time = Time.utc(2026, 1, 1)
      values = []
      time.instance_variable_set(:@values, values)
      values << time

      expect { described_class.validate!({ stamp: time }) }
        .to raise_error(ArgumentError, /recursive Time at data\[Symbol key 0\]\.@values\[0\]/)
    end

    it 'allows repeated Time references' do
      time = Time.utc(2026, 1, 1)

      expect { described_class.validate!({ started_at: time, seen_at: time }) }.not_to raise_error
    end
  end
end
