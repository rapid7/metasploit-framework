# frozen_string_literal: true

require 'spec_helper'
require 'rex/proto/kerberos/kerberos_trace_serializer'

RSpec.describe Rex::Proto::Kerberos::KerberosTraceSerializer do
  subject(:serializer) { described_class.new }

  describe '#serialize' do
    it 'serializes Kerberos message types and redacts binary values' do
      message = double(
        'Kerberos message',
        attributes: %i[msg_type payload],
        msg_type: Rex::Proto::Kerberos::Model::AP_REQ,
        payload: "\x00\xff".b
      )

      expect(serializer.serialize(message, redact_binary: true)).to eq(
        'msg_type' => '14 (AP-REQ)',
        'payload' => '[binary 2 bytes]'
      )
    end

    it 'includes binary contents when redaction is disabled' do
      message = double(
        'Kerberos message',
        attributes: [:payload],
        payload: "\x00\xff".b
      )

      expect(serializer.serialize(message, redact_binary: false)).to eq(
        'payload' => '[binary 2 bytes: 00ff]'
      )
    end
  end

  describe '#serialize sensitive attribute redaction' do
    it 'redacts EncryptionKey#value even when printable' do
      key = Rex::Proto::Kerberos::Model::EncryptionKey.new(
        type: Rex::Proto::Kerberos::Crypto::Encryption::AES256,
        value: 'AAAAAAAAAAAAAAAA'
      )

      result = serializer.serialize(key, redact_binary: true)
      expect(result['value']).to eq('[binary 16 bytes]')
    end

    it 'shows EncryptionKey#value when redaction is disabled' do
      key = Rex::Proto::Kerberos::Model::EncryptionKey.new(
        type: Rex::Proto::Kerberos::Crypto::Encryption::AES256,
        value: 'AAAAAAAAAAAAAAAA'
      )

      result = serializer.serialize(key, redact_binary: false)
      expect(result['value']).to eq('AAAAAAAAAAAAAAAA')
    end

    it 'redacts Checksum#checksum even when printable' do
      checksum = Rex::Proto::Kerberos::Model::Checksum.new(
        type: 7,
        checksum: 'SECRETMATERIAL16'
      )

      result = serializer.serialize(checksum, redact_binary: true)
      expect(result['checksum']).to eq('[binary 16 bytes]')
    end

    it 'redacts EncryptedData#cipher even when printable' do
      enc_data = Rex::Proto::Kerberos::Model::EncryptedData.new(
        etype: Rex::Proto::Kerberos::Crypto::Encryption::AES256,
        cipher: 'PRINTABLECIPHER!'
      )

      result = serializer.serialize(enc_data, redact_binary: true)
      expect(result['cipher']).to eq('[binary 16 bytes]')
    end

    it 'still shows non-sensitive printable strings normally' do
      message = double(
        'Kerberos message',
        attributes: %i[realm],
        realm: 'KERBEROS.ISSUE'
      )

      result = serializer.serialize(message, redact_binary: true)
      expect(result['realm']).to eq('KERBEROS.ISSUE')
    end
  end

  describe '#encryption_type_name' do
    it 'returns UNKNOWN for unsupported encryption types' do
      expect(serializer.encryption_type_name(-1)).to eq('UNKNOWN')
    end
  end
end
