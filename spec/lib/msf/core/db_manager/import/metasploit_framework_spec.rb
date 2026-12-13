# frozen_string_literal: true

require 'spec_helper'
require 'nokogiri'
require 'active_support/core_ext/object/blank'
require 'msf/core/db_import_error'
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

  describe '#import_msf_web_page_element' do
    let(:reported_pages) { [] }

    let(:web_importer) do
      pages = reported_pages
      Class.new do
        include Msf::DBManager::Import::MetasploitFramework

        define_method(:dlog) { |*| }
        define_method(:elog) { |*| }
        define_method(:report_web_page) { |info| pages << info }
      end.new
    end

    def web_page_element(body)
      Nokogiri::XML(<<~XML).at('web_page')
        <web_page>
          <path>/index.html</path>
          <body>#{body}</body>
        </web_page>
      XML
    end

    def import_page(body)
      web_importer.import_msf_web_page_element(web_page_element(body), workspace: :workspace)
    end

    it 'imports a plain String body' do
      import_page(['hello world'].pack('m0'))

      expect(reported_pages.length).to eq(1)
      expect(reported_pages.first[:body]).to eq('hello world')
    end

    it 'rejects a Marshal Range body before reporting the page' do
      expect { import_page([Marshal.dump(1..3)].pack('m0')) }
        .to raise_error(Msf::DBImportError, /Invalid web page body type: Range/)
      expect(reported_pages).to be_empty
    end

    it 'rejects a Marshal Regexp body before reporting the page' do
      expect { import_page([Marshal.dump(/abc/)].pack('m0')) }
        .to raise_error(Msf::DBImportError, /Invalid web page body type: Regexp/)
      expect(reported_pages).to be_empty
    end
  end
end
