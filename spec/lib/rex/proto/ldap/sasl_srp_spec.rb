require 'spec_helper'
require 'json'
require 'rex/proto/ldap/sasl_srp'

RSpec.describe Rex::Proto::LDAP::SaslSrp do
  # The challenge was captured from vCenter 8.0.2.00400. The response was
  # independently encoded by the pinned public PoC with a fixed private value.
  let(:fixture) { JSON.parse(File.read(File.expand_path('../../../../file_fixtures/ldap/sasl_srp.json', __dir__))) }
  let(:credentials) { [fixture.fetch('challenge')].pack('H*') }
  let(:challenge) { described_class.parse_challenge(credentials) }
  let(:proof) { "\x00".b * 20 }

  describe '.initial_response' do
    it 'matches the reference initial response with both identities populated' do
      expect(described_class.initial_response(username: 'administrator@vsphere.local').unpack1('H*')).to eq(fixture.fetch('initial'))
    end

    it 'encodes distinct UTF-8 identities using their byte lengths' do
      expect(described_class.initial_response(username: 'ü', authorization_id: 'admin')).to eq(
        ['0000000e0002c3bc000561646d696e000000'].pack('H*')
      )
    end

    it 'rejects an identity too large for the protocol field' do
      expect { described_class.initial_response(username: 'a' * 65_536) }.to raise_error(described_class::Error, /exceeds/)
    end
  end

  describe '.parse_challenge' do
    it 'decodes the captured server challenge without losing integer or binary fields' do
      expect(challenge).to eq(
        modulus: fixture.fetch('modulus').to_i(16),
        generator: fixture.fetch('generator'),
        salt: [fixture.fetch('salt')].pack('H*'),
        server_public: fixture.fetch('server_public').to_i(16),
        options: fixture.fetch('options')
      )
    end

    it 'rejects missing SASL credentials' do
      expect { described_class.parse_challenge(nil) }.to raise_error(described_class::Error, /Missing/)
    end

    it 'rejects a truncated framed message' do
      expect { described_class.parse_challenge(credentials[0...-1]) }.to raise_error(described_class::Error, /length/)
    end

    it 'rejects a truncated field even when the outer length matches' do
      malformed = [4].pack('N') + "\x00\x00\x08\x01".b
      expect { described_class.parse_challenge(malformed) }.to raise_error(described_class::Error, /Truncated/)
    end

    it 'rejects trailing data inside the frame' do
      malformed = [credentials.bytesize - 3].pack('N') + credentials[4..] + "\x00".b
      expect { described_class.parse_challenge(malformed) }.to raise_error(described_class::Error, /Trailing/)
    end

    it 'rejects an unsupported reauthentication response' do
      malformed = credentials.dup
      malformed.setbyte(4, 1)
      expect { described_class.parse_challenge(malformed) }.to raise_error(described_class::Error, /reauthentication/)
    end
  end

  describe '.proof_response' do
    it 'matches the independently encoded invalid-proof response' do
      result = described_class.proof_response(
        challenge: challenge, proof: proof,
        private_value: fixture.fetch('private_value'),
        client_iv: [fixture.fetch('client_iv')].pack('H*')
      )
      expect(result.unpack1('H*')).to eq(fixture.fetch('invalid_proof_response'))
    end

    it 'rejects an oversized modulus before exponentiation' do
      expect { described_class.proof_response(challenge: challenge.merge(modulus: 1 << 8192), proof: proof) }.to raise_error(described_class::Error, /group/)
    end

    it 'rejects a generator outside the group' do
      expect { described_class.proof_response(challenge: challenge.merge(generator: challenge[:modulus]), proof: proof) }.to raise_error(described_class::Error, /group/)
    end

    it 'rejects a zero private exponent' do
      expect { described_class.proof_response(challenge: challenge, proof: proof, private_value: 0) }.to raise_error(described_class::Error, /exponent/)
    end

    it 'rejects evidence too large for its octet-string field' do
      expect { described_class.proof_response(challenge: challenge, proof: 'a' * 256) }.to raise_error(described_class::Error, /exceeds/)
    end
  end
end
