# -*- coding: binary -*-

require 'spec_helper'
require 'tmpdir'

RSpec.describe Msf::Ui::Console::CommandDispatcher::Jobs do
  subject(:dispatcher) { described_class.allocate }

  let(:jobs) { Rex::JobContainer.new }
  let(:framework) { double('Msf::Framework', jobs: jobs) }

  around do |example|
    Dir.mktmpdir do |dir|
      @persist_path = File.join(dir, 'persist')
      File.write(@persist_path, '[{"mod_name":"exploit/test"}]')
      example.run
    end
  end

  before do
    allow(dispatcher).to receive(:framework).and_return(framework)
    allow(dispatcher).to receive(:print_line)
    allow(dispatcher).to receive(:print_status)
    allow(dispatcher).to receive(:print_error)
    allow(dispatcher).to receive(:elog)
    allow(Msf::Config).to receive(:persist_file).and_return(@persist_path)
  end

  describe '#cmd_jobs' do
    it 'stops all remaining jobs and clears persist_file when one job cleanup raises with -K' do
      stopped = []
      jobs.add_job('failing_cleanup', [], proc {}, proc { raise StandardError, 'connection refused' })
      jobs.add_job('second_job', [], proc {}, proc { stopped << :second })
      jobs.add_job('third_job', [], proc {}, proc { stopped << :third })

      expect(dispatcher).to receive(:print_error).with('Failed to stop job 0: connection refused')
      expect(dispatcher).to receive(:elog).with('Failed to stop job 0', error: instance_of(StandardError))

      dispatcher.cmd_jobs('-K')

      expect(stopped).to eq(%i[second third])
      expect(jobs).to be_empty
      expect(File.read(@persist_path)).to eq('')
    end

    it 'continues stopping subsequent jobs when one job cleanup raises with -k' do
      stopped = []
      jobs.add_job('failing_cleanup', [], proc {}, proc { raise StandardError, 'timeout' })
      jobs.add_job('second_job', [], proc {}, proc { stopped << :second })

      expect(dispatcher).to receive(:print_error).with('Failed to stop job 0: timeout')

      dispatcher.cmd_jobs('-k', '0,1')

      expect(stopped).to eq([:second])
      expect(jobs).to be_empty
    end
  end
end
