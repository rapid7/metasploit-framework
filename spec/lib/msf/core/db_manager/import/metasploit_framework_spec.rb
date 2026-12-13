# frozen_string_literal: true

require 'spec_helper'
require 'msf/core/db_manager/import/metasploit_framework'

RSpec.describe Msf::DBManager::Import::MetasploitFramework do
  let(:importer) do
    Class.new do
      include Msf::DBManager::Import::MetasploitFramework

      def dlog(*); end
    end.new
  end

  let(:element_class) { Struct.new(:text, :name, :path) }

  def element_for(marshalled_data)
    element_class.new([marshalled_data].pack('m0'), 'info', '/info')
  end

  describe '#unserialize_object' do
    it 'loads a valid Marshal payload containing Regexp and Range values' do
      value = { 'pattern' => /abc/i, 'range' => 1..3 }
      expect(importer.unserialize_object(element_for(Marshal.dump(value)))).to eq(value)
    end

    it 'raises DBImportError for a recognized Marshal payload that fails to load' do
      # A Regexp record with an invalid pattern: Marshal.load raises RegexpError.
      data = Marshal.dump(/abc/).sub("\x08abc".b, "\x06[".b)

      expect do
        importer.unserialize_object(element_for(data))
      end.to raise_error(Msf::DBImportError, /Failed to deserialize/)
    end
  end
end
