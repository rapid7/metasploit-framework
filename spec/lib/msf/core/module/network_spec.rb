# -*- coding: binary -*-

require 'spec_helper'
require 'msf/core/module/network'

RSpec.describe Msf::Module::Network do
  let(:sessions) { double('sessions') }
  let(:framework) { double('framework', sessions: sessions) }
  let(:datastore) { {} }

  subject(:network_obj) do
    fw = framework
    ds = datastore
    Class.new do
      include Msf::Module::Network

      define_method(:framework) { fw }
      define_method(:datastore) { ds }
    end.new
  end

  describe '#_determine_server_comm' do
    it 'returns Rex::Socket::Comm::Local when srv_comm is local' do
      expect(network_obj._determine_server_comm('127.0.0.1', 'local')).to eq(Rex::Socket::Comm::Local)
    end

    it 'defaults to Rex::Socket::Comm::Local when srv_comm is blank and SwitchBoard returns nil' do
      allow(Rex::Socket::SwitchBoard).to receive(:best_comm).with('127.0.0.1').and_return(nil)
      expect(network_obj._determine_server_comm('127.0.0.1', '')).to eq(Rex::Socket::Comm::Local)
      expect(network_obj._determine_server_comm('127.0.0.1', nil)).to eq(Rex::Socket::Comm::Local)
    end

    it 'returns SwitchBoard.best_comm when srv_comm is blank and a route exists' do
      pivot_comm = double('PivotComm')
      allow(Rex::Socket::SwitchBoard).to receive(:best_comm).with('10.0.0.5').and_return(pivot_comm)
      expect(network_obj._determine_server_comm('10.0.0.5', '')).to eq(pivot_comm)
    end

    it 'defaults to Rex::Socket::Comm::Local when ip is nil and srv_comm is blank' do
      expect(Rex::Socket::SwitchBoard).not_to receive(:best_comm)
      expect(network_obj._determine_server_comm(nil, '')).to eq(Rex::Socket::Comm::Local)
    end

    it 'returns the session when srv_comm is a valid session id implementing Rex::Socket::Comm' do
      session_comm = Class.new { include Rex::Socket::Comm }.new
      allow(sessions).to receive(:get).with(1).and_return(session_comm)
      expect(network_obj._determine_server_comm('127.0.0.1', '1')).to eq(session_comm)
    end

    it 'raises when the specified session does not exist' do
      allow(sessions).to receive(:get).with(99).and_return(nil)
      expect { network_obj._determine_server_comm('127.0.0.1', '99') }
        .to raise_error(RuntimeError, /Session 99.*does not exist/)
    end

    it 'raises when the specified session does not implement Rex::Socket::Comm' do
      non_comm_session = double('NonCommSession')
      allow(sessions).to receive(:get).with(2).and_return(non_comm_session)
      expect { network_obj._determine_server_comm('127.0.0.1', '2') }
        .to raise_error(RuntimeError, /does not implement Rex::Socket::Comm/)
    end

    it 'raises when srv_comm is invalid' do
      expect { network_obj._determine_server_comm('127.0.0.1', 'invalid_comm') }
        .to raise_error(RuntimeError, /is invalid/)
    end
  end
end
