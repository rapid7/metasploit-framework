require 'spec_helper'
require 'rex/text'
require 'tmpdir'

RSpec.describe Msf::Auxiliary::Report do
  subject(:reporter) { Object.new.extend(described_class) }

  describe '#store_loot' do
    it 'creates private loot before writing data even with a permissive umask' do
      Dir.mktmpdir do |directory|
        allow(Msf::Config).to receive(:loot_directory).and_return(directory)
        allow(reporter).to receive(:db).and_return(nil)
        expect(File).to receive(:open).and_wrap_original do |open_file, *arguments, &writer|
          open_file.call(*arguments) do |file|
            expect(file.stat.mode & 0o777).to eq(0o600)
            expect(file.size).to eq(0)
            writer.call(file)
          end
        end
        original_umask = File.umask(0)
        path = reporter.store_loot('test.mail', 'message/rfc822', '192.0.2.1', "Subject: Test\r\n\r\nBody", 'message.eml')
        expect(File.stat(path).mode & 0o777).to eq(0o600)
        expect(File.binread(path)).to eq("Subject: Test\r\n\r\nBody")
      ensure
        File.umask(original_umask) if original_umask
      end
    end
  end
end
