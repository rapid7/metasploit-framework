require 'spec_helper'

RSpec.describe Msf::Payload::Python::ReverseHttp do
  def create_payload(info = {}, handler: Msf::Handler::ReverseHttp)
    klass = Class.new(Msf::Payload)
    klass.include handler
    klass.include Msf::Payload::Python
    klass.include described_class
    mod = klass.new(info)
    datastore.each { |k, v| mod.datastore[k] = v }
    mod
  end

  let(:datastore) do
    {
      'LHOST' => '127.0.0.1',
      'HttpUserAgent' => 'HttpUserAgent',
    }
  end

  let(:cached_size) { 500 }
  let(:is_dynamic_size) { false }

  before(:each) do
    allow(subject).to receive(:cached_size).and_return(cached_size)
    allow(subject).to receive(:dynamic_size?).and_return(is_dynamic_size)
  end

  describe '#generate' do
    let(:subject) { create_payload }

    context 'when the payload is static' do
      let(:cached_size) { 500 }
      let(:is_dynamic_size) { false }

      context 'when available space is nil' do
        it 'generates a payload' do
          expect(subject.generate).to be_a(String)
        end
      end

      context 'when available space is defined' do
        it 'generates a payload' do
          subject.available_space = 2000
          expect(subject.generate).to be_a(String)
        end
      end
    end

    context 'when the payload is dynamic' do
      let(:cached_size) { nil }
      let(:is_dynamic_size) { true }

      context 'when available space is nil' do
        it 'generates a payload' do
          expect(subject.generate).to be_a(String)
        end
      end

      context 'when available space is defined' do
        it 'generates a payload' do
          subject.available_space = 2000
          expect(subject.generate).to be_a(String)
        end
      end
    end

    context 'when scheme is https' do
      let(:subject) { create_payload({}, handler: Msf::Handler::ReverseHttps) }

      def decode_stub(stub)
        b64 = stub.scan(/'([^']+)'/).last.first
        Zlib::Inflate.inflate(Rex::Text.decode_base64(b64))
      end

      context 'when SSLVersion is TLS1.2' do
        let(:datastore) do
          {
            'LHOST' => '192.0.2.1',
            'HttpUserAgent' => 'HttpUserAgent',
            'SSLVersion' => 'TLS1.2'
          }
        end

        it 'pins TLSv1_2 with context bound checks and protocol fallback' do
          code = decode_stub(subject.generate(scheme: 'https'))
          expect(code).to include("if hasattr(ssl,'TLSVersion') and hasattr(ssl.SSLContext,'minimum_version') and hasattr(ssl.SSLContext,'maximum_version'):")
          expect(code).to include('sc.minimum_version=ssl.TLSVersion.TLSv1_2')
          expect(code).to include('sc.maximum_version=ssl.TLSVersion.TLSv1_2')
          expect(code).to include('sc=ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)')
        end
      end

      context 'when SSLVersion is Auto' do
        let(:datastore) do
          {
            'LHOST' => '192.0.2.1',
            'HttpUserAgent' => 'HttpUserAgent',
            'SSLVersion' => 'Auto'
          }
        end

        it 'uses default auto-negotiation without pinning a TLS version' do
          code = decode_stub(subject.generate(scheme: 'https'))
          expect(code).to include('sc=ssl.SSLContext(ssl.PROTOCOL_SSLv23)')
          expect(code).not_to include('TLSVersion')
          expect(code).not_to include('PROTOCOL_TLSv1_2')
        end
      end
    end
  end
end
