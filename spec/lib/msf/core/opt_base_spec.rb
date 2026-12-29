# -*- coding:binary -*-

require 'spec_helper'

RSpec.describe Msf::OptBase do
  describe '#valid?' do
    context 'when initialized with a string regex containing line anchors' do
      let(:option) { Msf::OptString.new('TEST', [false, 'description'], regex: '^[123](?:,[123])*$') }

      it 'accepts a matching single-line string' do
        expect(option.valid?('1,2,3')).to eq(true)
      end

      it 'rejects a string with a non-matching trailing line' do
        expect(option.valid?("1,2\n9")).to eq(false)
      end

      it 'rejects a string with a non-matching leading line' do
        expect(option.valid?("9\n1,2")).to eq(false)
      end

      it 'rejects a non-matching single-line string' do
        expect(option.valid?('1,2,9')).to eq(false)
      end
    end

    context 'when initialized with a Regexp containing line anchors' do
      let(:option) { Msf::OptString.new('TEST', [false, 'description'], regex: %r{^[^\s/\\]*$}) }

      it 'accepts a matching filename' do
        expect(option.valid?('test.dll')).to eq(true)
      end

      it 'rejects a string with disallowed characters after a newline' do
        expect(option.valid?("ok.dll\n../evil")).to eq(false)
      end

      it 'rejects a string containing a forward slash' do
        expect(option.valid?('a/b')).to eq(false)
      end

      it 'rejects a string containing whitespace' do
        expect(option.valid?('a b')).to eq(false)
      end
    end

    context 'when initialized with an ungrouped string alternation' do
      let(:option) { Msf::OptString.new('TEST', [false, 'description'], regex: 'foo|bar') }

      it 'accepts the first alternative' do
        expect(option.valid?('foo')).to eq(true)
      end

      it 'accepts the second alternative' do
        expect(option.valid?('bar')).to eq(true)
      end

      it 'rejects a concatenation of both alternatives' do
        expect(option.valid?('foobar')).to eq(false)
      end

      it 'rejects a string with an unexpected prefix before an alternative' do
        expect(option.valid?('xbar')).to eq(false)
      end
    end

    context 'when initialized with a case-insensitive Regexp' do
      let(:option) { Msf::OptString.new('TEST', [false, 'description'], regex: /abc/i) }

      it 'accepts a case-insensitive match for the whole string' do
        expect(option.valid?('ABC')).to eq(true)
      end

      it 'rejects a case-insensitive match followed by a newline and extra text' do
        expect(option.valid?("ABC\nx")).to eq(false)
      end
    end
  end
end
