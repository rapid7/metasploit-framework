# -*- coding: binary -*-

require 'spec_helper'

RSpec.describe Msf::RPC::RPC_Module do
  let(:job_status_tracker) { Msf::RPC::RpcJobStatusTracker.new }
  let(:rpc) do
    instance = described_class.allocate
    allow(instance).to receive(:job_status_tracker).and_return(job_status_tracker)
    instance
  end
  let(:uuid) { 'rpc-module-results-spec' }
  let(:mod) { double('module') }

  describe '#rpc_running_stats' do
    it 'reports waiting, running, and completed job IDs' do
      job_status_tracker.waiting('waiting-id')
      job_status_tracker.waiting('running-id')
      job_status_tracker.start('running-id')
      job_status_tracker.completed('completed-id', 'done', mod)

      expect(rpc.rpc_running_stats).to eq(
        'waiting' => ['waiting-id'],
        'running' => ['running-id'],
        'results' => ['completed-id']
      )
    end
  end

  describe '#rpc_results' do
    it 'reports a job waiting to start as ready' do
      job_status_tracker.waiting(uuid)

      expect(rpc.rpc_results(uuid)).to eq('status' => 'ready')
    end

    it 'reports a started job as running' do
      job_status_tracker.waiting(uuid)
      job_status_tracker.start(uuid)

      expect(rpc.rpc_results(uuid)).to eq('status' => 'running')
    end

    it 'returns a single host result without its host key' do
      job_status_tracker.completed(uuid, { '192.0.2.1' => { 'status' => 'ok' } }, mod)

      expect(rpc.rpc_results(uuid)).to eq('status' => 'completed', 'result' => { 'status' => 'ok' })
    end

    it 'keeps the host keys when multiple results are present' do
      results = { '192.0.2.1' => 'first', '192.0.2.2' => 'second' }
      job_status_tracker.completed(uuid, results, mod)

      expect(rpc.rpc_results(uuid)).to eq('status' => 'completed', 'result' => results)
    end

    it 'returns a failed job error' do
      job_status_tracker.failed(uuid, 'module failed', mod)

      expect(rpc.rpc_results(uuid)).to eq('status' => 'errored', 'error' => 'module failed')
    end

    it 'rejects an unknown job ID' do
      expect { rpc.rpc_results(uuid) }
        .to raise_error(Msf::RPC::Exception) { |error| expect(error.code).to eq(500) }
    end
  end

  describe '#rpc_ack' do
    it 'removes a completed result after acknowledging it' do
      job_status_tracker.completed(uuid, 'done', mod)

      expect(rpc.rpc_ack(uuid)).to eq('success' => true)
      expect { rpc.rpc_results(uuid) }.to raise_error(Msf::RPC::Exception)
    end

    it 'returns false when the job ID has no stored result' do
      expect(rpc.rpc_ack(uuid)).to eq('success' => false)
    end
  end
end
