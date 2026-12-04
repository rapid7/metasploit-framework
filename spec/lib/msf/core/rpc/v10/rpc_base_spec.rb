require 'spec_helper'

RSpec.describe Msf::RPC::RPC_Base do
  let(:framework) { double('framework') }
  let(:tokens) { double('tokens') }
  let(:users) { double('users') }
  let(:job_status_tracker) { double('job_status_tracker') }
  let(:service) do
    double(
      'service',
      framework: framework,
      tokens: tokens,
      users: users,
      job_status_tracker: job_status_tracker
    )
  end

  subject(:handler) { described_class.new(service) }

  describe '#initialize' do
    it 'exposes service, framework, tokens, users, and job_status_tracker from service' do
      expect(handler.service).to eq(service)
      expect(handler.framework).to eq(framework)
      expect(handler.tokens).to eq(tokens)
      expect(handler.users).to eq(users)
      expect(handler.job_status_tracker).to eq(job_status_tracker)
    end
  end

  describe '#error' do
    it 'raises Msf::RPC::Exception with the provided code and message' do
      raised = nil
      begin
        handler.error(404, 'Not found')
      rescue Msf::RPC::Exception => e
        raised = e
      end

      expect(raised).to be_a(Msf::RPC::Exception)
      expect(raised.code).to eq(404)
      expect(raised.message).to eq('Not found')
    end
  end
end
