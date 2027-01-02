require 'spec_helper'
require 'snmp/mib'

RSpec.describe SNMP::MIB do
  describe '.import_module' do
    it 'raises instead of importing a MIB file' do
      expect { described_class.import_module('any.mib') }.to raise_error(SNMP::MIB::ImportDisabledError, /disabled/)
    end

    it 'raises before touching the filesystem, regardless of the output directory' do
      Dir.mktmpdir do |directory|
        expect { described_class.import_module('any.mib', directory) }.to raise_error(SNMP::MIB::ImportDisabledError)
        expect(Dir.empty?(directory)).to be true
      end
    end
  end

  describe '.import_supported?' do
    it 'raises instead of reporting whether smidump is installed' do
      expect { described_class.import_supported? }.to raise_error(SNMP::MIB::ImportDisabledError, /disabled/)
    end
  end
end
