# frozen_string_literal: true

require 'rex/parser/dbeaver'

RSpec.describe Rex::Parser::Dbeaver do
  subject(:parser) { Object.new.extend(described_class) }

  describe '#parse_data_sources' do
    let(:data_sources) do
      {
        'connections' => {
          'normal' => { 'configuration' => { 'host' => '192.0.2.1' } },
          'other' => { 'configuration' => { 'host' => '192.0.2.2' } }
        }
      }.to_json
    end
    let(:normal_credentials) { { '#connection' => { 'user' => 'root', 'password' => 'secret' } } }
    let(:credentials) { { 'normal' => normal_credentials, 'other' => other_credentials }.compact }
    let(:encrypted_credentials) do
      cipher = OpenSSL::Cipher.new('AES-128-CBC')
      cipher.encrypt
      cipher.key = described_class::AES_KEY
      cipher.iv = "\x00" * 16
      # The parser does not set an IV and discards everything before the JSON, so prepend one block
      cipher.update(('x' * 16) + credentials.to_json) + cipher.final
    end

    let(:results) { parser.parse_data_sources(data_sources, encrypted_credentials) }

    shared_examples 'a connection without saved credentials' do
      it 'returns the connection with an empty user and password' do
        expect(results['other']).to include('host' => '192.0.2.2', 'user' => '', 'password' => '')
      end

      it 'still returns the credentials of the other connections' do
        expect(results['normal']).to include('host' => '192.0.2.1', 'user' => 'root', 'password' => 'secret')
      end
    end

    context 'when a connection has its own credentials' do
      let(:other_credentials) { { '#connection' => { 'user' => 'admin', 'password' => 'hunter2' } } }

      it 'returns its user and password' do
        expect(results['other']).to include('user' => 'admin', 'password' => 'hunter2')
      end
    end

    context 'when a connection has no credentials entry' do
      let(:other_credentials) { nil }

      it_behaves_like 'a connection without saved credentials'
    end

    context 'when a connection only has SSH tunnel credentials' do
      let(:other_credentials) { { 'network/ssh_tunnel' => { 'user' => 'jump', 'password' => 'secret2' } } }

      it_behaves_like 'a connection without saved credentials'
    end

    context 'when the saved connection credentials have no password' do
      let(:other_credentials) { { '#connection' => { 'user' => 'admin' } } }

      it 'returns an empty password' do
        expect(results['other']).to include('user' => 'admin', 'password' => '')
      end
    end
  end
end
