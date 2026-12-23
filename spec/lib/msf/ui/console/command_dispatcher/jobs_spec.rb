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
      File.write(@persist_path, '[]')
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
    it 'stops all remaining jobs, clears matched persisted entries, and re-raises the first error with -K' do
      stopped = []
      handler_ctx = double('HandlerModule', datastore: { 'LHOST' => '192.0.2.1' })
      File.write(
        @persist_path,
        JSON.pretty_generate([{ 'mod_name' => 'exploit/multi/handler', 'mod_options' => { 'Options' => { 'LHOST' => '192.0.2.1' } } }])
      )

      jobs.add_job('failing_cleanup', [nil, handler_ctx], proc {}, proc { raise StandardError, 'connection refused' })
      jobs.add_job('second_job', [], proc {}, proc { stopped << :second })
      jobs.add_job('third_job', [], proc {}, proc { stopped << :third })

      expect(dispatcher).to receive(:print_error).with('Failed to stop job 0: connection refused')
      expect(dispatcher).to receive(:elog).with('Failed to stop job 0', error: instance_of(StandardError))

      expect { dispatcher.cmd_jobs('-K') }.to raise_error(StandardError, 'connection refused')

      expect(stopped).to eq(%i[second third])
      expect(jobs).to be_empty
      expect(File.read(@persist_path)).to eq('')
    end

    it 'preserves unrelated persisted entries when stopping all jobs with -K' do
      handler_ctx = double('HandlerModule', datastore: { 'LHOST' => '192.0.2.1' })
      unrelated_entry = { 'mod_name' => 'exploit/multi/handler', 'mod_options' => { 'Options' => { 'LHOST' => '192.0.2.2' } } }
      File.write(
        @persist_path,
        JSON.pretty_generate([
          { 'mod_name' => 'exploit/multi/handler', 'mod_options' => { 'Options' => { 'LHOST' => '192.0.2.1' } } },
          unrelated_entry
        ])
      )

      jobs.add_job('local_handler', [nil, handler_ctx], proc {}, proc {})

      dispatcher.cmd_jobs('-K')

      expect(jobs).to be_empty
      expect(JSON.parse(File.read(@persist_path))).to eq([unrelated_entry])
    end

    it 'continues stopping subsequent jobs and re-raises the first error with -k' do
      stopped = []
      jobs.add_job('failing_cleanup', [], proc {}, proc { raise StandardError, 'timeout' })
      jobs.add_job('second_job', [], proc {}, proc { stopped << :second })

      expect(dispatcher).to receive(:print_error).with('Failed to stop job 0: timeout')

      expect { dispatcher.cmd_jobs('-k', '0,1') }.to raise_error(StandardError, 'timeout')

      expect(stopped).to eq([:second])
      expect(jobs).to be_empty
    end

    it 'resolves negative job indices once before removing jobs with -k' do
      stopped = []
      jobs.add_job('first_job', [], proc {}, proc { stopped << :first })
      jobs.add_job('second_job', [], proc {}, proc { stopped << :second })
      jobs.add_job('third_job', [], proc {}, proc { stopped << :third })

      dispatcher.cmd_jobs('-k', '2,-2')

      expect(stopped).to eq(%i[second third])
      expect(jobs.keys).to eq(['0'])
    end

    it 'still stops all jobs and preserves persist_file when atomic replacement fails with -K' do
      stopped = []
      original_content = '[{"mod_name":"exploit/existing"}]'
      File.write(@persist_path, original_content)
      handler_ctx = double('HandlerModule', datastore: { 'LHOST' => '192.0.2.1' })
      jobs.add_job('first_job', [nil, handler_ctx], proc {}, proc { stopped << :first })
      jobs.add_job('second_job', [], proc {}, proc { stopped << :second })

      allow(File).to receive(:rename).with(anything, @persist_path).and_raise(Errno::ENOSPC, 'No space left')
      expect(dispatcher).to receive(:print_error).with(/Failed to update persistence file/)

      expect { dispatcher.cmd_jobs('-K') }.to raise_error(Errno::ENOSPC)

      expect(stopped).to eq(%i[first second])
      expect(jobs).to be_empty
      expect(File.read(@persist_path)).to eq(original_content)
      expect(Dir.children(File.dirname(@persist_path))).to eq([File.basename(@persist_path)])
    end

    it 'unlinks the temp file and preserves the write error if close also raises during persist update' do
      original_content = '[{"mod_name":"exploit/existing"}]'
      File.write(@persist_path, original_content)
      jobs.add_job('first_job', [], proc {}, proc {})

      tmp_file = Tempfile.new(['.persist', '.tmp'], File.dirname(@persist_path))
      allow(Tempfile).to receive(:new).and_return(tmp_file)
      allow(tmp_file).to receive(:write).and_raise(Errno::ENOSPC, 'No space left')
      allow(tmp_file).to receive(:close).and_raise(Errno::EIO, 'Input/output error')

      expect { dispatcher.cmd_jobs('-K') }.to raise_error(Errno::ENOSPC, /No space left/)
      expect(File.exist?(tmp_file.path)).to be(false)
      expect(File.read(@persist_path)).to eq(original_content)
    end

    it 'stops jobs with nil or non-array contexts without aborting jobs -K' do
      stopped = []
      jobs.add_job('nil_ctx_job', nil, proc {}, proc { stopped << :nil_ctx })
      jobs.add_job('second_job', [], proc {}, proc { stopped << :second })

      expect { dispatcher.cmd_jobs('-K') }.not_to raise_error

      expect(stopped).to eq(%i[nil_ctx second])
      expect(jobs).to be_empty
    end

    it 'skips persisted entries with non-Hash mod_options and still stops jobs' do
      handler_ctx = double('HandlerModule', datastore: { 'LHOST' => '192.0.2.1' })
      malformed_entry = { 'mod_name' => 'exploit/multi/handler', 'mod_options' => 'invalid' }
      File.write(
        @persist_path,
        JSON.pretty_generate([
          { 'mod_name' => 'exploit/multi/handler', 'mod_options' => { 'Options' => { 'LHOST' => '192.0.2.1' } } },
          malformed_entry
        ])
      )

      jobs.add_job('local_handler', [nil, handler_ctx], proc {}, proc {})

      expect { dispatcher.cmd_jobs('-K') }.not_to raise_error
      expect(jobs).to be_empty
      expect(JSON.parse(File.read(@persist_path))).to eq([malformed_entry])
    end
  end
end
