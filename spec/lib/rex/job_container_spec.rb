# -*- coding: binary -*-

require 'spec_helper'

RSpec.describe Rex::JobContainer do
  subject(:container) { described_class.new }

  describe '#stop_job' do
    it 'removes and returns the job after stopping it normally' do
      job = container.add_job('clean_job', [], proc {}, proc {})

      expect(container.stop_job(job.jid)).to eq(job)
      expect(container).to be_empty
    end

    it 'returns nil for an unknown job identifier' do
      expect(container.stop_job('999')).to be_nil
    end

    it 'still removes the job from the container when cleanup raises an error' do
      failing_cleanup = proc { raise StandardError, 'connection refused' }
      job = container.add_job('failing_job', [], proc {}, failing_cleanup)

      expect { container.stop_job(job.jid) }.to raise_error(StandardError, 'connection refused')
      expect(container).not_to have_key(job.jid.to_s)
    end
  end

  describe '#each_key' do
    it 'returns an Enumerator when called without a block' do
      expect(container.each_key).to be_an(Enumerator)
    end

    it 'stops every job safely when jobs are removed during iteration' do
      first_job = container.add_job('job_one', [], proc {}, proc {})
      second_job = container.add_job('job_two', [], proc {}, proc {})
      third_job = container.add_job('job_three', [], proc {}, proc {})
      visited = []

      container.each_key do |jid|
        visited << jid
        container.stop_job(jid)
      end

      expect(visited).to eq([first_job.jid.to_s, second_job.jid.to_s, third_job.jid.to_s])
      expect(container).to be_empty
    end
  end
end
