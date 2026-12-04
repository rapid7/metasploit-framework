require 'spec_helper'
require 'tmpdir'

RSpec.describe Msf::DBManager::Loot, type: :model do
  describe '#update_loot' do
    let(:manager) do
      Class.new do
        include Msf::DBManager::Loot
        attr_reader :framework
      end.new
    end
    let(:loot_directory) { File.join(@sandbox, 'loot') }
    let(:outside_path) { File.join(@sandbox, 'external.txt') }
    let(:destination) { File.join(loot_directory, 'updated.txt') }
    let(:source_path) { outside_path }
    let(:workspace) { FactoryBot.create(:mdm_workspace) }
    let(:record) { Mdm::Loot.create!(workspace: workspace, path: source_path, ltype: 'example', content_type: 'text/plain') }
    let(:options) { { id: record.id, path: destination } }

    around do |example|
      Dir.mktmpdir do |sandbox|
        @sandbox = sandbox
        example.run
      end
    end

    before do
      Dir.mkdir(loot_directory)
      File.write(source_path, 'fixture loot')
      allow(Msf::Config).to receive(:loot_directory).and_return(loot_directory)
    end

    it 'preserves local database manager support for renaming external loot files' do
      manager.update_loot(options)

      expect(File.binread(destination)).to eq('fixture loot')
    end

    context 'with the web-service file policy' do
      # Exercise the proxy's rename override without initializing its shared singleton.
      let(:proxy) { Msf::WebServices::DBManagerProxy.send(:allocate) }
      let(:manager) do
        db = Msf::DBManager.new(proxy, 'DisableDatabase' => true)
        allow(Msf::DBManager).to receive(:new).with(proxy).and_return(db)
        allow(db).to receive(:init_db)
        proxy.send(:initialize)
        proxy.db
      end

      it 'updates a legacy record without moving the unmanaged file', :aggregate_failures do
        expect(File).not_to receive(:rename).with(outside_path, destination)

        manager.update_loot(options)

        expect(record.reload.path).to eq(destination)
        expect(File.binread(outside_path)).to eq('fixture loot')
      end

      context 'when the file is managed by the web service' do
        let(:source_path) { File.join(loot_directory, 'original.txt') }

        it 'renames the file and stores the new path', :aggregate_failures do
          manager.update_loot(options)

          expect(File.binread(destination)).to eq('fixture loot')
          expect(File).not_to exist(source_path)
          expect(record.reload.path).to eq(destination)
        end
      end
    end
  end
end
