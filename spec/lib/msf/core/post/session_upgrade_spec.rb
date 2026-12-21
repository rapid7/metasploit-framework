# frozen_string_literal: true

require 'spec_helper'

# rubocop:disable Metrics/BlockLength
RSpec.describe Msf::Post::SessionUpgrade do
  subject do
    context_described_class = described_class

    klass = Class.new(Msf::Post) do
      include context_described_class
    end

    klass.new
  end

  describe 'option registration' do
    describe 'LHOST' do
      it 'is registered as an OptAddressLocal' do
        expect(subject.options['LHOST']).to be_a(Msf::OptAddressLocal)
      end

      it 'is not required' do
        expect(subject.options['LHOST'].required?).to be(false)
      end
    end

    describe 'LPORT' do
      it 'is registered as an OptInt' do
        expect(subject.options['LPORT']).to be_a(Msf::OptInt)
      end

      it 'has a default value of 4444' do
        expect(subject.options['LPORT'].default).to eq(4444)
      end

      it 'is required' do
        expect(subject.options['LPORT'].required?).to be(true)
      end
    end

    describe 'HANDLER' do
      it 'is registered as an OptBool' do
        expect(subject.options['HANDLER']).to be_a(Msf::OptBool)
      end

      it 'has a default value of true' do
        expect(subject.options['HANDLER'].default).to eq(true)
      end

      it 'is required' do
        expect(subject.options['HANDLER'].required?).to be(true)
      end
    end

    describe 'HANDLE_TIMEOUT' do
      it 'is registered as an OptInt' do
        expect(subject.options['HANDLE_TIMEOUT']).to be_a(Msf::OptInt)
      end

      it 'has a default value of 30' do
        expect(subject.options['HANDLE_TIMEOUT'].default).to eq(30)
      end

      it 'is required' do
        expect(subject.options['HANDLE_TIMEOUT'].required?).to be(true)
      end

      it 'is an advanced option' do
        expect(subject.options['HANDLE_TIMEOUT'].advanced?).to be(true)
      end
    end
  end

  describe '#resolve_lhost' do
    let(:mock_session) { double('session', tunnel_local: '') }
    let(:framework_datastore) { {} }

    before do
      allow(subject).to receive(:session).and_return(mock_session)
      allow(subject.framework).to receive(:datastore).and_return(framework_datastore)
      allow(subject).to receive(:print_error)
    end

    context 'when module datastore LHOST is set' do
      before do
        subject.datastore['LHOST'] = '10.0.0.1'
      end

      it 'returns the module datastore LHOST' do
        expect(subject.send(:resolve_lhost)).to eq('10.0.0.1')
      end
    end

    context 'when module LHOST is blank but framework LHOST is set' do
      let(:framework_datastore) { { 'LHOST' => '10.0.0.2' } }

      before do
        subject.datastore['LHOST'] = ''
      end

      it 'returns the framework datastore LHOST' do
        expect(subject.send(:resolve_lhost)).to eq('10.0.0.2')
      end
    end

    context 'when both datastores are blank but session tunnel_local has a host' do
      let(:mock_session) { double('session', tunnel_local: '192.168.1.5:4444') }

      before do
        subject.datastore['LHOST'] = ''
      end

      it 'returns the host extracted from tunnel_local' do
        expect(subject.send(:resolve_lhost)).to eq('192.168.1.5')
      end
    end

    context 'when both datastores are blank and tunnel_local is "Local Pipe"' do
      let(:mock_session) { double('session', tunnel_local: 'Local Pipe') }

      before do
        subject.datastore['LHOST'] = ''
      end

      it 'returns nil' do
        expect(subject.send(:resolve_lhost)).to be_nil
      end

      it 'prints an error' do
        subject.send(:resolve_lhost)
        expect(subject).to have_received(:print_error).with(/Cannot determine LHOST/)
      end
    end

    context 'when both datastores are blank and tunnel_local host portion is blank' do
      let(:mock_session) { double('session', tunnel_local: ':4444') }

      before do
        subject.datastore['LHOST'] = ''
      end

      it 'returns nil' do
        expect(subject.send(:resolve_lhost)).to be_nil
      end

      it 'prints an error' do
        subject.send(:resolve_lhost)
        expect(subject).to have_received(:print_error).with(/Cannot determine LHOST/)
      end
    end

    context 'when all sources are blank' do
      let(:mock_session) { double('session', tunnel_local: '') }

      before do
        subject.datastore['LHOST'] = ''
      end

      it 'returns nil' do
        expect(subject.send(:resolve_lhost)).to be_nil
      end

      it 'prints an error' do
        subject.send(:resolve_lhost)
        expect(subject).to have_received(:print_error).with(/Unable to determine LHOST/)
      end
    end
  end

  describe '#start_upgrade_handler' do
    let(:handler_mod) do
      double(
        'handler_module',
        datastore: {},
        job_id: 42
      )
    end
    let(:mock_exploits) { double('exploits') }
    let(:mock_jobs) { double('jobs', :[] => double('job')) }

    before do
      allow(subject).to receive(:print_status)
      allow(subject).to receive(:print_error)
      allow(subject).to receive(:user_input).and_return(nil)
      allow(subject).to receive(:user_output).and_return(nil)
      allow(Rex::ThreadSafe).to receive(:sleep)

      subject.datastore['HANDLER'] = true
      subject.datastore['PAYLOAD'] = 'windows/meterpreter/reverse_tcp'
      subject.datastore['LPORT'] = 4433

      allow(subject).to receive(:framework).and_return(
        double('framework', exploits: mock_exploits, jobs: mock_jobs)
      )
      allow(mock_exploits).to receive(:create).with('multi/handler').and_return(handler_mod)
      allow(handler_mod).to receive(:exploit_simple)
      allow(subject).to receive(:check_for_listener).and_return(false)
    end

    it 'raises failure when port is already in use' do
      allow(subject).to receive(:check_for_listener).and_return(true)
      expect {
        subject.send(:start_upgrade_handler, '192.0.2.1')
      }.to raise_error(Msf::Post::Failed, /already in use/)
    end

    it 'records the job before waiting, so cleanup can stop it if the wait is interrupted' do
      allow(Rex::ThreadSafe).to receive(:sleep).and_raise(Interrupt)

      expect { subject.send(:start_upgrade_handler, '192.0.2.1') }.to raise_error(Interrupt)

      expect(subject.instance_variable_get(:@upgrade_handler_job_id)).to eq('42')
    end

    it 'holds back an interrupt that arrives while the job is being created' do
      main = Thread.current
      allow(handler_mod).to receive(:exploit_simple) do
        Thread.new { main.raise(Interrupt) }.join
        sleep 0.2
        expect(subject.instance_variable_get(:@upgrade_handler_job_id)).to be_nil
      end

      expect { subject.send(:start_upgrade_handler, '192.0.2.1') }.to raise_error(Interrupt)

      expect(subject.instance_variable_get(:@upgrade_handler_job_id)).to eq('42')
    end

    it 'does not keep a job that is gone after the wait' do
      allow(mock_jobs).to receive(:[]).and_return(nil)

      expect { subject.send(:start_upgrade_handler, '192.0.2.1') }.to raise_error(Msf::Post::Failed)

      expect(subject.instance_variable_get(:@upgrade_handler_job_id)).to be_nil
    end

    it 'raises failure when handler job disappears after start' do
      allow(mock_jobs).to receive(:[]).and_return(nil)
      expect {
        subject.send(:start_upgrade_handler, '192.0.2.1')
      }.to raise_error(Msf::Post::Failed, /failed to start/)
    end

    context 'when LPORT was not set by the user' do
      let(:assigned_job) { double('job', ctx: [handler_mod, assigned_payload]) }
      let(:assigned_payload) { double('payload', datastore: { 'LPORT' => 43_210 }) }

      let(:framework_datastore) do
        double('framework datastore', :[] => nil, search_for: Msf::DataStore::DataStoreSearchResult.new(:not_found, nil, namespace: :module_data_store))
      end

      before do
        allow(subject.framework).to receive(:datastore).and_return(framework_datastore)
        subject.datastore.unset('LPORT')
        allow(subject).to receive(:poll_until_truthy) { |**, &block| block.call }
        allow(mock_jobs).to receive(:[]).with('42').and_return(assigned_job)
      end

      context 'when ReverseListenerBindPort is set for the handler' do
        before do
          allow(framework_datastore).to receive(:[]).with('ReverseListenerBindPort').and_return('5555')
          allow(mock_exploits).to receive(:create).with('multi/handler').and_return(handler_mod)
        end

        it 'refuses a busy default port without starting a handler' do
          allow(subject).to receive(:check_for_listener).and_return(true)

          expect { subject.send(:start_upgrade_handler, '192.0.2.1') }.to raise_error(Msf::Post::Failed, /Port 4444 is already in use.*ReverseListenerBindPort is set/)

          expect(mock_exploits).not_to have_received(:create)
          expect(subject.instance_variable_get(:@upgrade_handler_job_id)).to be_nil
          expect(subject.datastore['LPORT']).to eq(4444)
        end

        it 'does not retry on port 0 when the first handler fails to start' do
          allow(mock_jobs).to receive(:[]).with('42').and_return(nil)

          expect { subject.send(:start_upgrade_handler, '192.0.2.1') }.to raise_error(Msf::Post::Failed, /Handler failed to start on port 4444/)

          expect(mock_exploits).to have_received(:create).once
          expect(subject.datastore['LPORT']).to eq(4444)
        end
      end

      it 'keeps the default port when it is free' do
        subject.send(:start_upgrade_handler, '192.0.2.1')

        expect(handler_mod.datastore['LPORT']).to eq(4444)
        expect(subject.datastore['LPORT']).to eq(4444)
      end

      it 'starts the handler on port 0 when another handler holds the default port' do
        allow(subject).to receive(:check_for_listener).and_return(true)

        subject.send(:start_upgrade_handler, '192.0.2.1')

        expect(handler_mod.datastore['LPORT']).to eq(0)
      end

      it 'stores the port assigned by the operating system in LPORT' do
        allow(subject).to receive(:check_for_listener).and_return(true)

        subject.send(:start_upgrade_handler, '192.0.2.1')

        expect(subject.datastore['LPORT']).to eq(43_210)
      end

      it 'tells the user that the operating system chose the port' do
        allow(subject).to receive(:check_for_listener).and_return(true)

        subject.send(:start_upgrade_handler, '192.0.2.1')

        expect(subject).to have_received(:print_status).with(/already in use by another handler, asking the operating system/)
        expect(subject).to have_received(:print_status).with(/Using port 43210 assigned by the operating system/)
      end

      it 'retries on port 0 when the default port cannot be bound by another process' do
        allow(mock_jobs).to receive(:[]).with('42').and_return(nil, assigned_job)

        subject.send(:start_upgrade_handler, '192.0.2.1')

        expect(subject.datastore['LPORT']).to eq(43_210)
        expect(subject).to have_received(:print_status).with(/Port 4444 is not available/)
      end

      it 'generates the upgrade payload for the assigned port and clears it afterwards' do
        allow(subject).to receive(:check_for_listener).and_return(true)
        allow(subject).to receive(:resolve_lhost).and_return('192.0.2.1')
        allow(subject).to receive(:wait_for_upgrade_session)
        allow(mock_jobs).to receive(:stop_job)
        allow(subject.framework).to receive(:sessions).and_return({})
        ports_used = []
        allow(subject).to receive(:execute_upgrade) { ports_used << subject.datastore['LPORT'] }

        subject.run_upgrade

        expect(ports_used).to eq([43_210])
        expect(subject.datastore.default?('LPORT')).to be(true)
        expect(subject.datastore['LPORT']).to eq(4444)
      end

      # Msf::Simple::Post.run_simple calls validate, and that stores every option value in the module datastore.
      # The provenance of LPORT has to survive that step.
      it 'still treats an unset LPORT as automatic after the run validation' do
        subject.validate

        expect(subject.send(:automatic_lport?)).to be(true)
      end

      it 'never replaces an explicit LPORT of 4444 after the run validation' do
        subject.datastore['LPORT'] = 4444
        allow(subject).to receive(:check_for_listener).and_return(true)
        subject.validate

        expect(subject.send(:automatic_lport?)).to be(false)
        expect { subject.send(:start_upgrade_handler, '192.0.2.1') }.to raise_error(Msf::Post::Failed, /Port 4444 is already in use/)
      end

      it 'takes the fallback for an unset LPORT after the run validation' do
        allow(subject).to receive(:check_for_listener).and_return(true)
        allow(mock_jobs).to receive(:stop_job)
        subject.validate

        subject.send(:start_upgrade_handler, '192.0.2.1')

        expect(subject.datastore['LPORT']).to eq(43_210)
      end

      it 'unsets an LPORT that was not set by the user again after the run validation' do
        allow(subject).to receive(:check_for_listener).and_return(true)
        allow(mock_jobs).to receive(:stop_job)
        subject.validate

        subject.send(:start_upgrade_handler, '192.0.2.1')
        subject.send(:cleanup_upgrade_handler)

        expect(subject.datastore.user_defined.key?('LPORT')).to be(false)
        expect(subject.datastore['LPORT']).to eq(4444)
      end

      it 'puts back an explicit LPORT of 0 after the run validation' do
        subject.datastore['LPORT'] = 0
        allow(mock_jobs).to receive(:stop_job)
        subject.validate

        subject.send(:start_upgrade_handler, '192.0.2.1')
        subject.send(:cleanup_upgrade_handler)

        expect(subject.datastore['LPORT']).to eq(0)
        expect(subject.datastore.user_defined.key?('LPORT')).to be(true)
      end

      it 'puts back an explicit LPORT of 0 after the run' do
        subject.datastore['LPORT'] = 0
        allow(mock_jobs).to receive(:stop_job)

        subject.send(:start_upgrade_handler, '192.0.2.1')
        expect(subject.datastore['LPORT']).to eq(43_210)
        subject.send(:cleanup_upgrade_handler)

        expect(subject.datastore['LPORT']).to eq(0)
        expect(subject.datastore.default?('LPORT')).to be(false)
      end

      it 'restores LPORT when an interrupt arrives while the assigned port is being stored' do
        subject.datastore['LPORT'] = 0
        allow(mock_jobs).to receive(:stop_job)
        datastore = subject.datastore
        allow(datastore).to receive(:[]=).and_wrap_original do |original, name, value|
          original.call(name, value)
          raise Interrupt if name == 'LPORT' && value == 43_210
        end

        expect { subject.send(:start_upgrade_handler, '192.0.2.1') }.to raise_error(Interrupt)
        subject.send(:cleanup_upgrade_handler)

        expect(subject.datastore['LPORT']).to eq(0)
        expect(subject.instance_variable_get(:@upgrade_lport_adopted)).to be(false)
      end

      context 'when LPORT is 0 in the global datastore only' do
        let(:framework_datastore) do
          result = Msf::DataStore::DataStoreSearchResult.new(:found, 0, namespace: :global_data_store)
          double('framework datastore', search_for: result)
        end

        it 'leaves no module-local LPORT after the run and still reads the global value' do
          allow(mock_jobs).to receive(:stop_job)
          expect(subject.datastore.user_defined).not_to have_key('LPORT')

          subject.send(:start_upgrade_handler, '192.0.2.1')
          expect(subject.datastore['LPORT']).to eq(43_210)
          subject.send(:cleanup_upgrade_handler)

          expect(subject.datastore.user_defined).not_to have_key('LPORT')
          expect(subject.datastore['LPORT']).to eq(0)
        end

        # The run validation copies the global value into the module datastore. That copy is not a local choice.
        it 'leaves no module-local LPORT after a run that was validated first' do
          allow(mock_jobs).to receive(:stop_job)
          subject.datastore['LHOST'] = '192.0.2.1'
          subject.validate

          subject.send(:start_upgrade_handler, '192.0.2.1')
          subject.send(:cleanup_upgrade_handler)

          expect(subject.datastore.user_defined).not_to have_key('LPORT')
          expect(subject.datastore['LPORT']).to eq(0)
        end
      end

      it 'unsets the temporary value instead of writing a local 0 when LPORT came from the global datastore' do
        subject.instance_variable_set(:@upgrade_lport_adopted, true)
        subject.instance_variable_set(:@upgrade_lport_original, { value: 0, local: false })
        subject.datastore['LPORT'] = 43_210

        subject.send(:cleanup_upgrade_handler)

        expect(subject.datastore.user_defined).not_to have_key('LPORT')
      end

      it 'does not clear an LPORT that was never adopted' do
        subject.datastore['LPORT'] = 5555
        allow(subject).to receive(:resolve_lhost).and_return('192.0.2.1')
        allow(subject).to receive(:wait_for_upgrade_session)
        allow(subject).to receive(:execute_upgrade)
        allow(mock_jobs).to receive(:stop_job)
        allow(subject.framework).to receive(:sessions).and_return({})

        subject.run_upgrade

        expect(subject.datastore['LPORT']).to eq(5555)
      end

      it 'fails when the handler cannot start even on port 0' do
        allow(subject).to receive(:check_for_listener).and_return(true)
        allow(mock_jobs).to receive(:[]).with('42').and_return(nil)

        expect do
          subject.send(:start_upgrade_handler, '192.0.2.1')
        end.to raise_error(Msf::Post::Failed, /failed to start on a port assigned by the operating system/)
      end

      it 'fails when the assigned port cannot be read back' do
        allow(subject).to receive(:check_for_listener).and_return(true)
        allow(assigned_payload).to receive(:datastore).and_return({ 'LPORT' => 0 })
        allow(subject).to receive(:poll_until_truthy).and_return(nil)

        expect do
          subject.send(:start_upgrade_handler, '192.0.2.1')
        end.to raise_error(Msf::Post::Failed, /assigned port is unknown/)
      end

      it 'still records the job so cleanup can stop it after a failure to read the port' do
        allow(subject).to receive(:check_for_listener).and_return(true)
        allow(subject).to receive(:poll_until_truthy).and_return(nil)

        expect { subject.send(:start_upgrade_handler, '192.0.2.1') }.to raise_error(Msf::Post::Failed)

        expect(subject.instance_variable_get(:@upgrade_handler_job_id)).to eq('42')
      end
    end

    context 'when LPORT was set by the user' do
      it 'does not fall back to another port when the port is in use' do
        allow(subject).to receive(:check_for_listener).and_return(true)

        expect do
          subject.send(:start_upgrade_handler, '192.0.2.1')
        end.to raise_error(Msf::Post::Failed, /Port 4433 is already in use/)
        expect(mock_exploits).not_to have_received(:create)
      end

      it 'does not retry on another port when the bind fails' do
        allow(mock_jobs).to receive(:[]).and_return(nil)

        expect do
          subject.send(:start_upgrade_handler, '192.0.2.1')
        end.to raise_error(Msf::Post::Failed, /failed to start on port 4433/)
        expect(mock_exploits).to have_received(:create).once
      end

      it 'does not fall back to another port when LPORT was set to the default value and the port is in use' do
        subject.datastore['LPORT'] = 4444
        allow(subject).to receive(:check_for_listener).and_return(true)

        expect do
          subject.send(:start_upgrade_handler, '192.0.2.1')
        end.to raise_error(Msf::Post::Failed, /Port 4444 is already in use/)
        expect(mock_exploits).not_to have_received(:create)
      end

      it 'does not change LPORT' do
        subject.send(:start_upgrade_handler, '192.0.2.1')

        expect(subject.datastore['LPORT']).to eq(4433)
      end
    end

    it 'configures the handler with correct payload, LHOST, and LPORT' do
      subject.send(:start_upgrade_handler, '192.0.2.1')
      expect(handler_mod.datastore['PAYLOAD']).to eq('windows/meterpreter/reverse_tcp')
      expect(handler_mod.datastore['LHOST']).to eq('192.0.2.1')
      expect(handler_mod.datastore['LPORT']).to eq(4433)
    end

    it 'returns the job ID string on success' do
      result = subject.send(:start_upgrade_handler, '192.0.2.1')
      expect(result).to eq('42')
    end

    it 'stores the job ID in @upgrade_handler_job_id' do
      subject.send(:start_upgrade_handler, '192.0.2.1')
      expect(subject.instance_variable_get(:@upgrade_handler_job_id)).to eq('42')
    end
  end

  describe '#cleanup_upgrade_handler' do
    let(:mock_jobs) { double('jobs') }

    before do
      allow(subject).to receive(:print_status)
      allow(subject).to receive(:print_error)
      allow(subject).to receive(:framework).and_return(
        double('framework', jobs: mock_jobs)
      )
    end

    it 'stops the job when @upgrade_handler_job_id is set and job exists' do
      allow(mock_jobs).to receive(:[]).with('42').and_return(double('job'))
      allow(mock_jobs).to receive(:stop_job).with('42')
      subject.instance_variable_set(:@upgrade_handler_job_id, '42')

      subject.send(:cleanup_upgrade_handler)
      expect(mock_jobs).to have_received(:stop_job).with('42')
    end

    it 'clears @upgrade_handler_job_id after stopping' do
      allow(mock_jobs).to receive(:[]).with('42').and_return(double('job'))
      allow(mock_jobs).to receive(:stop_job).with('42')
      subject.instance_variable_set(:@upgrade_handler_job_id, '42')

      subject.send(:cleanup_upgrade_handler)
      expect(subject.instance_variable_get(:@upgrade_handler_job_id)).to be_nil
    end

    it 'does nothing when @upgrade_handler_job_id is nil' do
      subject.instance_variable_set(:@upgrade_handler_job_id, nil)
      expect { subject.send(:cleanup_upgrade_handler) }.not_to raise_error
    end

    it 'handles case where job ID is set but job no longer exists' do
      allow(mock_jobs).to receive(:[]).with('42').and_return(nil)
      subject.instance_variable_set(:@upgrade_handler_job_id, '42')

      expect { subject.send(:cleanup_upgrade_handler) }.not_to raise_error
      expect(subject.instance_variable_get(:@upgrade_handler_job_id)).to be_nil
    end
  end

  describe '#generate_upgrade_payload' do
    let(:mock_payloads) { double('payloads') }

    before do
      allow(subject).to receive(:print_error)
      allow(subject).to receive(:framework).and_return(
        double('framework', payloads: mock_payloads)
      )
    end

    context 'when a valid payload name is provided' do
      let(:payload_obj) { double('payload', generate_simple: "\x90\x90\xcc") }

      before do
        allow(mock_payloads).to receive(:create).with('windows/meterpreter/reverse_tcp').and_return(payload_obj)
      end

      it 'returns raw payload bytes' do
        result = subject.generate_upgrade_payload('192.0.2.1', 4433, 'windows/meterpreter/reverse_tcp')
        expect(result).to eq("\x90\x90\xcc")
      end

      it 'calls generate_simple with LHOST and LPORT' do
        expect(payload_obj).to receive(:generate_simple).with('OptionStr' => 'LHOST=192.0.2.1 LPORT=4433')
        subject.generate_upgrade_payload('192.0.2.1', 4433, 'windows/meterpreter/reverse_tcp')
      end
    end

    context 'when an invalid payload name is provided' do
      before do
        allow(mock_payloads).to receive(:create).with('invalid/payload').and_return(nil)
      end

      it 'returns nil' do
        result = subject.generate_upgrade_payload('192.0.2.1', 4433, 'invalid/payload')
        expect(result).to be_nil
      end

      it 'prints an error message' do
        subject.generate_upgrade_payload('192.0.2.1', 4433, 'invalid/payload')
        expect(subject).to have_received(:print_error).with(/Invalid payload/)
      end
    end

    context 'when payload does not respond to generate_simple' do
      let(:payload_obj) { double('payload') }

      before do
        allow(mock_payloads).to receive(:create).with('windows/meterpreter/reverse_tcp').and_return(payload_obj)
      end

      it 'returns nil' do
        result = subject.generate_upgrade_payload('192.0.2.1', 4433, 'windows/meterpreter/reverse_tcp')
        expect(result).to be_nil
      end

      it 'prints an error message' do
        subject.generate_upgrade_payload('192.0.2.1', 4433, 'windows/meterpreter/reverse_tcp')
        expect(subject).to have_received(:print_error).with(/does not support generate_simple/)
      end
    end
  end

  describe '#wait_for_upgrade_session' do
    let(:mock_sessions) { double('sessions') }

    before do
      allow(subject).to receive(:print_status)
      allow(subject).to receive(:print_good)
      allow(subject).to receive(:print_error)
      allow(Rex::ThreadSafe).to receive(:sleep)

      subject.datastore['HANDLE_TIMEOUT'] = 2

      allow(subject).to receive(:framework).and_return(
        double('framework', sessions: mock_sessions)
      )
    end

    context 'when a new session appears within timeout' do
      before do
        allow(mock_sessions).to receive(:keys).and_return([1, 2], [1, 2, 3])
      end

      it 'returns true' do
        result = subject.send(:wait_for_upgrade_session, Set[1, 2])
        expect(result).to be(true)
      end

      it 'prints a success message' do
        subject.send(:wait_for_upgrade_session, Set[1, 2])
        expect(subject).to have_received(:print_good).with(/session opened/)
      end
    end

    context 'when no new session appears within timeout' do
      before do
        allow(mock_sessions).to receive(:keys).and_return([1, 2])
      end

      it 'returns false' do
        result = subject.send(:wait_for_upgrade_session, Set[1, 2])
        expect(result).to be(false)
      end

      it 'prints an error message' do
        subject.send(:wait_for_upgrade_session, Set[1, 2])
        expect(subject).to have_received(:print_error).with(/No session received/)
      end
    end

    context 'when pre-existing sessions are present' do
      before do
        # Sessions 1 and 2 already exist; no new ones appear
        allow(mock_sessions).to receive(:keys).and_return([1, 2])
      end

      it 'ignores pre-existing sessions and returns false on timeout' do
        result = subject.send(:wait_for_upgrade_session, Set[1, 2])
        expect(result).to be(false)
      end
    end
  end

  describe '#execute_upgrade' do
    it 'raises NotImplementedError when not implemented by consuming module' do
      expect do
        subject.execute_upgrade('192.0.2.1')
      end.to raise_error(NotImplementedError, /Consuming modules must implement execute_upgrade/)
    end
  end
end
# rubocop:enable Metrics/BlockLength
