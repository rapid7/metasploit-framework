require 'spec_helper'
require 'tmpdir'

RSpec.describe Msf::WebServices::DBManagerProxy do
  let(:loot_directory) { File.join(@sandbox, 'loot') }
  let(:managed_path) { File.join(loot_directory, 'report.txt') }
  let(:outside_path) { File.join(@sandbox, 'loot-backup', 'report.txt') }

  around do |example|
    Dir.mktmpdir do |sandbox|
      @sandbox = sandbox
      example.run
    end
  end

  before do
    Dir.mkdir(loot_directory)
    allow(Msf::Config).to receive(:loot_directory).and_return(loot_directory)
  end

  def write_outside_file
    Dir.mkdir(File.dirname(outside_path))
    File.write(outside_path, 'unmanaged fixture')
  end

  describe '.managed_loot_file?' do
    it 'accepts a regular file in the loot directory' do
      File.write(managed_path, 'managed loot')

      expect(described_class.managed_loot_file?(managed_path)).to be(true)
    end

    it 'rejects a file in a sibling directory with the same prefix' do
      write_outside_file

      expect(described_class.managed_loot_file?(outside_path)).to be(false)
    end

    it 'rejects a symbolic link to an unmanaged file' do
      write_outside_file
      link = File.join(loot_directory, 'report-link.txt')
      File.symlink(outside_path, link)

      expect(described_class.managed_loot_file?(link)).to be(false)
    end

    it 'rejects a file reached through a directory link that leaves the loot directory' do
      write_outside_file
      link = File.join(loot_directory, 'backup')
      File.symlink(File.dirname(outside_path), link)

      expect(described_class.managed_loot_file?(File.join(link, File.basename(outside_path)))).to be(false)
    end

    it 'rejects a missing file' do
      expect(described_class.managed_loot_file?(File.join(loot_directory, 'missing.txt'))).to be(false)
    end
  end
end
