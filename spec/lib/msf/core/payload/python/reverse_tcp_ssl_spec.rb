require 'spec_helper'

RSpec.describe Msf::Payload::Python::ReverseTcpSsl do
  def create_payload(datastore = {})
    klass = Class.new(Msf::Payload)
    klass.include Msf::Handler::ReverseTcpSsl
    klass.include described_class
    mod = klass.new({})
    mod.datastore['LHOST'] = '192.0.2.1'
    mod.datastore['LPORT'] = '4444'
    datastore.each { |key, value| mod.datastore[key] = value }
    mod
  end

  describe '#generate' do
    context 'when StagerRetryWait is disabled' do
      subject(:payload) { create_payload('SSLVersion' => 'TLS1.2', 'StagerRetryWait' => '') }

      it 'passes SSLVersion to the socket wrapper' do
        expect(payload).to receive(:py_ssl_wrap_socket).with('so', 's', ssl_version: 'TLS1.2').and_return('')
        payload.generate
      end
    end

    context 'when retries are enabled' do
      subject(:payload) { create_payload('SSLVersion' => 'TLS1.2', 'StagerRetryCount' => '1') }

      it 'passes SSLVersion and the retry indentation to the socket wrapper' do
        expect(payload).to receive(:py_ssl_wrap_socket).with('so', 's', "\t\t", ssl_version: 'TLS1.2').and_return('')
        payload.generate
      end
    end

    context 'when SSLVersion is not set' do
      subject(:payload) { create_payload }

      it 'passes the default SSLVersion to the socket wrapper' do
        expect(payload).to receive(:py_ssl_wrap_socket).with('so', 's', "\t\t", ssl_version: 'Auto').and_return('')
        payload.generate
      end
    end
  end
end
