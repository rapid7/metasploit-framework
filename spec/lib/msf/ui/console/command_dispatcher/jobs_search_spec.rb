# frozen_string_literal: true

require 'spec_helper'

RSpec.describe Msf::Ui::Console::CommandDispatcher::Jobs do
  include_context 'Msf::UIDriver'

  subject(:jobs_dispatcher) { described_class.new(driver) }

  let(:job_container) { Rex::JobContainer.new }
  let(:framework) { instance_double(Msf::Framework, jobs: job_container) }
  let(:mock_mod) { double('Module', datastore: {}) }

  before(:each) do
    reset_logging!
    job_container.add_job('alpha', [mock_mod], nil, nil)
    job_container.add_job('beta', [mock_mod], nil, nil)
  end

  describe '#cmd_jobs' do
    it 'filters jobs with -S' do
      jobs_dispatcher.cmd_jobs('-S', 'alpha')
      output = @output.join("\n")

      expect(output).to include('alpha')
      expect(output).not_to include('beta')
    end

    it 'filters jobs with --search' do
      jobs_dispatcher.cmd_jobs('--search', 'beta')
      output = @output.join("\n")

      expect(output).to include('beta')
      expect(output).not_to include('alpha')
    end

    it 'supports combining -v with --search' do
      jobs_dispatcher.cmd_jobs('-v', '--search', 'alpha')
      output = @output.join("\n")

      expect(output).to include('URIPATH')
      expect(output).to include('alpha')
      expect(output).not_to include('beta')
    end

    it 'documents -S and --search in help output' do
      jobs_dispatcher.cmd_jobs('-h')
      output = @output.join("\n")

      expect(output).to include('-S, --search <filter>')
    end
  end
end
