# -*- coding: binary -*-

require 'spec_helper'

# Workspace records created by the examples live in the local transactional
# database, which is not shared with the remote data service used by REMOTE_DB.
unless ENV['REMOTE_DB']
  RSpec.describe Msf::RPC::RPC_Db do
    include_context 'Msf::DBManager'
    include_context 'Metasploit::Framework::Spec::Constants cleaner'
    include_context 'Msf::Framework#threads cleaner', verify_cleanup_required: false

    let(:service) { Msf::RPC::Service.new(framework) }
    let(:rpc_db) { described_class.new(service) }
    let(:workspace_name) { 'rpc_workspace_spec' }

    describe 'workspace endpoints' do
      it 'lists the default workspace with its ID and timestamps' do
        workspace = framework.db.default_workspace

        expect(rpc_db.rpc_workspaces[:workspaces]).to include(
          id: workspace.id,
          name: workspace.name,
          created_at: workspace.created_at.to_i,
          updated_at: workspace.updated_at.to_i
        )
      end

      it 'returns the current workspace name and ID' do
        workspace = framework.db.workspace

        expect(rpc_db.rpc_current_workspace).to eq(
          'workspace' => workspace.name,
          'workspace_id' => workspace.id
        )
      end

      it 'returns an existing workspace by name' do
        workspace = framework.db.add_workspace(workspace_name)

        expect(rpc_db.rpc_get_workspace(workspace_name)[:workspace]).to eq([
          {
            name: workspace.name,
            id: workspace.id,
            created_at: workspace.created_at.to_i,
            updated_at: workspace.updated_at.to_i
          }
        ])
      end

      it 'rejects an unknown workspace name' do
        expect { rpc_db.rpc_get_workspace('missing-rpc-workspace') }
          .to raise_error(Msf::RPC::Exception) { |error| expect(error.code).to eq(500) }
      end

      it 'adds and selects a workspace' do
        expect(rpc_db.rpc_add_workspace(workspace_name)).to eq('result' => 'success')
        workspace = framework.db.find_workspace(workspace_name)

        expect(rpc_db.rpc_set_workspace(workspace_name)).to eq('result' => 'success')
        expect(rpc_db.rpc_current_workspace).to eq(
          'workspace' => workspace_name,
          'workspace_id' => workspace.id
        )
      end

      it 'switches to the default workspace when deleting the current one' do
        rpc_db.rpc_add_workspace(workspace_name)
        rpc_db.rpc_set_workspace(workspace_name)

        expect(rpc_db.rpc_del_workspace(workspace_name)).to eq('result' => 'success')
        expect(framework.db.find_workspace(workspace_name)).to be_nil
        expect(rpc_db.rpc_current_workspace['workspace']).to eq(framework.db.default_workspace.name)
      end
    end
  end
end
