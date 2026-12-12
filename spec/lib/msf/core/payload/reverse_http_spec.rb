require 'spec_helper'

RSpec.describe Msf::Payload::Python::ReverseHttp do
  def create_payload(info = {})
    klass = Class.new(Msf::Payload)
    klass.include Msf::Handler::ReverseHttp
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

    context 'when SSLVersion is set' do
      let(:datastore) do
        {
          'LHOST' => '127.0.0.1',
          'HttpUserAgent' => 'HttpUserAgent',
          'SSLVersion' => 'TLS1.2'
        }
      end

      before(:each) do
        allow(subject).to receive(:py_create_exec_stub) { |code| code }
      end

      it 'restricts the HTTPS handler to the requested protocol constant' do
        expect(subject.generate(scheme: 'https')).to include("getattr(ssl,'PROTOCOL_TLSv1_2'")
      end

      it 'falls back to the requested TLSVersion bounds' do
        code = subject.generate(scheme: 'https')
        expect(code).to include("if not hasattr(ssl,'PROTOCOL_TLSv1_2'):")
        expect(code).to include("sc.minimum_version=getattr(ssl.TLSVersion,'TLSv1_2')")
        expect(code).to include("sc.maximum_version=getattr(ssl.TLSVersion,'TLSv1_2')")
      end
    end

    context 'when SSLVersion is not set' do
      before(:each) do
        allow(subject).to receive(:py_create_exec_stub) { |code| code }
      end

      it 'uses the auto-negotiating SSL context' do
        code = subject.generate(scheme: 'https')
        expect(code).to include('sc=ssl.SSLContext(ssl.PROTOCOL_SSLv23)')
        expect(code).not_to include('TLSVersion')
      end
    end
  end
end
