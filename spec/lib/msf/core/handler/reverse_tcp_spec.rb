require 'spec_helper'

RSpec.describe Msf::Handler::ReverseTcp do
  let(:socket_factory) { Rex::Socket::TcpServer }

  it_behaves_like 'a reverse handler listener'

  describe '#setup_handler' do
    subject(:handler) do
      klass = Class.new(Msf::Payload)
      klass.include described_class
      klass.new
    end

    let(:listener_socket) { instance_double(socket_factory) }
    let(:resolved_address) { '192.0.2.10' }
    let(:datastore) do
      {
        'LHOST' => 'callback.example',
        'LPORT' => 4444
      }
    end

    before do
      datastore.each { |name, value| handler.datastore[name] = value }
      allow(Rex::Socket).to receive(:resolv_nbo).and_call_original
      allow(Rex::Socket).to receive(:resolv_nbo).with(datastore['LHOST']).and_return(IPAddr.new(resolved_address).hton)
    end

    context 'when LPORT is 0 so the operating system assigns the port' do
      let(:datastore) { super().merge('LPORT' => 0) }

      it 'binds with port 0 and stores the assigned port in LPORT' do
        allow(listener_socket).to receive(:localport).and_return(43_210)
        expect(socket_factory).to receive(:create)
          .with(hash_including('LocalHost' => resolved_address, 'LocalPort' => 0))
          .once.and_return(listener_socket)

        handler.setup_handler

        expect(handler.datastore['LPORT']).to eq(43_210)
      end

      it 'reports the assigned port in payload_uri' do
        allow(listener_socket).to receive(:localport).and_return(43_210)
        allow(socket_factory).to receive(:create).and_return(listener_socket)

        handler.setup_handler

        expect(handler.payload_uri).to eq('tcp://callback.example:43210')
      end

      it 'reads the port from the socket address when localport stays 0' do
        # A real listener is a ::Socket extended with the Rex module, so local_address is not a method of the Rex class.
        bound_socket = double('bound socket', localport: 0, local_address: double('address', ip_port: 43_210))
        allow(socket_factory).to receive(:create).and_return(bound_socket)

        handler.setup_handler

        expect(handler.datastore['LPORT']).to eq(43_210)
      end

      it 'reads the port from the parameters of a pivot channel that has no localport' do
        channel = double('channel', params: double('params', localport: 43_210))
        allow(socket_factory).to receive(:create).and_return(channel)

        handler.setup_handler

        expect(handler.datastore['LPORT']).to eq(43_210)
      end

      it 'leaves LPORT at 0 when a pivot channel has parameters but no localport' do
        channel = double('channel', params: double('params'))
        allow(socket_factory).to receive(:create).and_return(channel)

        expect { handler.setup_handler }.not_to raise_error

        expect(handler.datastore['LPORT']).to eq(0)
      end

      it 'leaves LPORT at 0 when a pivot channel has no parameters at all' do
        channel = double('channel', params: nil)
        allow(socket_factory).to receive(:create).and_return(channel)

        expect { handler.setup_handler }.not_to raise_error

        expect(handler.datastore['LPORT']).to eq(0)
      end

      it 'leaves LPORT at 0 when the listener does not report the assigned port' do
        allow(listener_socket).to receive(:localport).and_return(0)
        expect(socket_factory).to receive(:create).once.and_return(listener_socket)

        handler.setup_handler

        expect(handler.datastore['LPORT']).to eq(0)
      end
    end

    context 'when LPORT is 0 and ReverseListenerBindPort is set' do
      let(:datastore) { super().merge('LPORT' => 0, 'ReverseListenerBindPort' => 5555) }

      it 'binds the bind port and does not read a port back or change LPORT' do
        expect(socket_factory).to receive(:create)
          .with(hash_including('LocalPort' => 5555))
          .once.and_return(listener_socket)
        expect(listener_socket).not_to receive(:localport)

        handler.setup_handler

        expect(handler.datastore['LPORT']).to eq(0)
      end
    end

    context 'when LPORT is set and ReverseListenerBindPort is 0' do
      let(:datastore) { super().merge('ReverseListenerBindPort' => 0) }

      it 'binds LPORT and does not change it' do
        expect(socket_factory).to receive(:create)
          .with(hash_including('LocalPort' => 4444))
          .once.and_return(listener_socket)
        expect(listener_socket).not_to receive(:localport)

        handler.setup_handler

        expect(handler.datastore['LPORT']).to eq(4444)
      end
    end

    context 'when LPORT is set to a port' do
      it 'does not read the port back from the listener' do
        expect(socket_factory).to receive(:create).once.and_return(listener_socket)
        expect(listener_socket).not_to receive(:localport)

        handler.setup_handler

        expect(handler.datastore['LPORT']).to eq(4444)
      end
    end
  end
end
