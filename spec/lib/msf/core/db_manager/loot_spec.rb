require 'spec_helper'
require 'tmpdir'

RSpec.describe Msf::DBManager::Loot do
  include_context 'Msf::Simple::Framework'

  let(:db_manager) { framework.db.get_data_service }
  let(:temp_directory) { Dir.mktmpdir('loot-spec') }
  let(:loot_directory) { File.join(temp_directory, 'loot') }
  let(:loot_path) { File.join(loot_directory, 'capture.txt') }
  let(:new_path) { File.join(loot_directory, 'renamed.txt') }
  let(:other_directory) { File.join(temp_directory, 'loot-other') }
  let(:other_path) { File.join(other_directory, 'capture.txt') }
  let(:workspace) { FactoryBot.create(:mdm_workspace) }

  before do
    FileUtils.mkdir_p([loot_directory, other_directory])
    allow(Msf::Config).to receive(:loot_directory).and_return(loot_directory)
  end

  after do
    FileUtils.remove_entry(temp_directory)
  end

  def create_loot(path)
    Mdm::Loot.create!(path: path, ltype: 'test.file', workspace: workspace)
  end

  describe '#update_loot' do
    it 'renames a regular file within the loot directory' do
      File.write(loot_path, 'collected data')
      loot = create_loot(loot_path)

      db_manager.update_loot(id: loot.id, path: new_path)

      expect(loot.reload.path).to eq(File.realpath(new_path))
      expect(File.read(new_path)).to eq('collected data')
      expect(File.exist?(loot_path)).to be(false)
    end

    it 'rejects renaming a file from a sibling directory with the same prefix' do
      File.write(other_path, 'external data')
      loot = create_loot(other_path)

      expect { db_manager.update_loot(id: loot.id, path: new_path) }.to raise_error(ArgumentError, /regular file/)
      expect(File.read(other_path)).to eq('external data')
    end

    it 'rejects a rename destination outside the loot directory' do
      File.write(loot_path, 'collected data')
      loot = create_loot(loot_path)

      expect { db_manager.update_loot(id: loot.id, path: other_path) }.to raise_error(ArgumentError, /new loot path/)
      expect(File.read(loot_path)).to eq('collected data')
    end

    it 'rejects a destination with a trailing separator without overwriting the file' do
      File.write(loot_path, 'collected data')
      File.write(new_path, 'existing data')
      loot = create_loot(loot_path)

      expect { db_manager.update_loot(id: loot.id, path: new_path + File::SEPARATOR) }.to raise_error(ArgumentError, /new loot path/)
      expect(File.read(loot_path)).to eq('collected data')
      expect(File.read(new_path)).to eq('existing data')
      expect(loot.reload.path).to eq(loot_path)
    end

    it 'rejects a symlink as the source of a rename' do
      File.write(other_path, 'external data')
      File.symlink(other_path, loot_path)
      loot = create_loot(loot_path)

      expect { db_manager.update_loot(id: loot.id, path: new_path) }.to raise_error(ArgumentError, /regular file/)
      expect(File.symlink?(loot_path)).to be(true)
    end

    it 'rejects a path whose parent resolves outside the loot directory' do
      File.write(other_path, 'external data')
      linked_directory = File.join(loot_directory, 'linked-directory')
      File.symlink(other_directory, linked_directory)
      loot = create_loot(File.join(linked_directory, File.basename(other_path)))

      expect { db_manager.update_loot(id: loot.id, path: new_path) }.to raise_error(ArgumentError, /regular file/)
      expect(File.read(other_path)).to eq('external data')
    end

    it 'allows a metadata update when the stored path has no file' do
      loot = create_loot(loot_path)

      db_manager.update_loot(id: loot.id, info: 'Updated metadata')

      expect(loot.reload.info).to eq('Updated metadata')
    end
  end

  describe 'the loot destroy callback' do
    it 'removes a regular file in the loot directory' do
      File.write(loot_path, 'collected data')
      loot = create_loot(loot_path)

      expect { loot.destroy! }.to change { File.exist?(loot_path) }.from(true).to(false)
    end

    it 'deletes the database row without touching a file outside the loot directory' do
      File.write(other_path, 'external data')
      loot = create_loot(other_path)

      loot.destroy!

      expect(Mdm::Loot.exists?(loot.id)).to be(false)
      expect(File.read(other_path)).to eq('external data')
    end

    it 'leaves a file intact when the stored path has a trailing separator' do
      File.write(loot_path, 'collected data')
      loot = create_loot(loot_path + File::SEPARATOR)

      loot.destroy!

      expect(Mdm::Loot.exists?(loot.id)).to be(false)
      expect(File.read(loot_path)).to eq('collected data')
    end

    it 'leaves symlinks and their targets intact' do
      File.write(other_path, 'external data')
      File.symlink(other_path, loot_path)
      loot = create_loot(loot_path)

      loot.destroy!

      expect(File.symlink?(loot_path)).to be(true)
      expect(File.read(other_path)).to eq('external data')
    end
  end
end
