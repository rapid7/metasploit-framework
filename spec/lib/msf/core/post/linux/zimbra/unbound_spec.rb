require 'spec_helper'
require 'msf/core/post/linux/zimbra/unbound'

RSpec.describe Msf::Post::Linux::Zimbra::Unbound do
  let(:path) { '/etc/shadow' }
  let(:config) { '/opt/zimbra/data/tmp/.12345678/test.conf' }
  let(:marker) { 'abcdefghijklmnopqrstuvwx' }
  let(:ending) { "#{config}:8: error: unknown keyword '#{marker}'\n" }

  def parse(text, source = path)
    described_class.parse_errors(source, config, marker, text + ending)
  end

  describe '.read_config' do
    it 'quotes one filename and ends with an unrecognized keyword' do
      text = described_class.read_config('/root/file with spaces', marker)
      expect(text.lines[6]).to eq("include: \"/root/file with spaces\"\n")
      expect(text.lines[7]).to eq("#{marker}: yes\n")
      expect(text).to include('do-daemonize: no')
    end

    {
      'nil' => nil,
      'relative path' => 'relative',
      'newline' => "/root/a\nb",
      'invalid UTF-8' => "/root/\xff".b,
      'quote' => '/root/"x',
      'backslash' => '/root/\\x',
      'wildcard' => '/root/*',
      'single-character wildcard' => '/root/?',
      'glob character class' => '/root/[a]',
      'glob alternatives' => '/root/{a,b}',
      'oversized path' => '/' + ('x' * 4096)
    }.each do |label, value|
      it "rejects #{label}" do
        expect(described_class.valid_path?(value)).to be_falsey
        expect { described_class.read_config(value, marker) }.to raise_error(ArgumentError)
      end
    end
  end

  describe '.parse_errors' do
    it 'retains source line numbers and token order' do
      text = "#{path}:1: error: unknown keyword 'root'\n" \
             "#{path}:1: error: unknown keyword '*'\n" \
             "#{path}:3: error: unknown keyword 'service'\n"
      expect(parse(text)).to eq(lines: [{ line: 1, tokens: ['root', '*'] }, { line: 3, tokens: ['service'] }], reconstructed: "root:*\n\nservice\n")
    end

    it 'uses spaces for files other than the conventional colon records' do
      expect(parse("/root/key:1: error: unknown keyword 'PRIVATE'\n/root/key:1: error: unknown keyword 'KEY'\n", '/root/key')[:reconstructed]).to eq("PRIVATE KEY\n")
    end

    it 'keeps non-UTF-8 token bytes' do
      expect(parse("#{path}:1: error: unknown keyword '\xff'\n".b)[:reconstructed]).to eq("\xff\n".b)
    end

    it 'ignores diagnostics belonging to another include file' do
      expect { parse("/other:1: error: unknown keyword 'secret'\n") }.to raise_error(described_class::ParseError, /no recoverable/)
    end

    it 'rejects incomplete output and the wrong private marker' do
      text = "#{path}:1: error: unknown keyword 'root'\n"
      expect { described_class.parse_errors(path, config, marker, text) }.to raise_error(described_class::ParseError, /forced/)
      expect { described_class.parse_errors(path, config, marker, text + ending.sub(marker, 'wrong')) }.to raise_error(described_class::ParseError, /forced/)
    end

    it 'rejects output above the receive limit' do
      expect { parse('x' * described_class::MAX_PARSER_BYTES) }.to raise_error(described_class::ParseError, /byte limit/)
    end

    it 'rejects a sparse line number that would inflate reconstruction' do
      expect { parse("#{path}:100001: error: unknown keyword 'x'\n") }.to raise_error(described_class::ParseError, /line number/)
    end
  end
end
