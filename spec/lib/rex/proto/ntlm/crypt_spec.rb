# -*- coding: binary -*-

require 'spec_helper'
require 'rex/text'

# Test vectors from [MS-NLMP] 4.2.2 (NTLMv1 Authentication) and 4.2.3
# (NTLMv1 with Client Challenge): user "User", domain "Domain",
# password "Password", server challenge 0123456789abcdef and
# client challenge aaaaaaaaaaaaaaaa.
RSpec.describe Rex::Proto::NTLM::Crypt do
  let(:password) { 'Password' }
  let(:server_challenge) { ['0123456789abcdef'].pack('H*') }
  let(:client_challenge) { ['aaaaaaaaaaaaaaaa'].pack('H*') }
  let(:lm_owf) { ['e52cac67419a9a224a3b108f3fa6cb6d'].pack('H*') }
  let(:nt_owf) { ['a4f49c406510bdcab6824ee7c30fd852'].pack('H*') }
  let(:lm_v1_response) { ['98def7b87f88aa5dafe2df779688a172def11c7d5ccdef13'].pack('H*') }
  let(:ntlm_v1_response) { ['67c43011f30298a2ad35ece64f16331c44bdbed927841f94'].pack('H*') }
  let(:ntlm2_session_response) { ['7537f803ae367128ca458204bde7caf81e97ed2683267232'].pack('H*') }

  describe '.apply_des' do
    it 'returns one 8 byte DES-ECB block per key' do
      keys = described_class.gen_keys('PASSWORD'.ljust(14, "\x00"))
      expect(described_class.apply_des(Rex::Proto::NTLM::Constants::LM_MAGIC, keys).map(&:bytesize)).to eq([8, 8])
    end
  end

  describe '.lm_hash' do
    it 'returns LMOWFv1 (MS-NLMP 4.2.2.1.1)' do
      expect(described_class.lm_hash(password)).to eq(lm_owf)
    end

    it 'returns the well known LM hash of an empty password' do
      expect(described_class.lm_hash('')).to eq(['aad3b435b51404eeaad3b435b51404ee'].pack('H*'))
    end
  end

  describe '.ntlm_hash' do
    it 'returns NTOWFv1 (MS-NLMP 4.2.2.1.2)' do
      expect(described_class.ntlm_hash(password)).to eq(nt_owf)
    end
  end

  describe '.lm_response' do
    it 'returns the LMv1 response (MS-NLMP 4.2.2.2.2)' do
      expect(described_class.lm_response(lm_hash: lm_owf, challenge: server_challenge)).to eq(lm_v1_response)
    end
  end

  describe '.lanman_des' do
    it 'returns the LMv1 response for a password (MS-NLMP 4.2.2.2.2)' do
      expect(described_class.lanman_des(password, server_challenge)).to eq(lm_v1_response)
    end
  end

  describe '.ntlm_response' do
    it 'returns the NTLMv1 response (MS-NLMP 4.2.2.2.1)' do
      expect(described_class.ntlm_response(ntlm_hash: nt_owf, challenge: server_challenge)).to eq(ntlm_v1_response)
    end
  end

  describe '.ntlm_md4' do
    it 'returns the NTLMv1 response for a password (MS-NLMP 4.2.2.2.1)' do
      expect(described_class.ntlm_md4(password, server_challenge)).to eq(ntlm_v1_response)
    end
  end

  describe '.ntlm2_session' do
    it 'returns the LMv1 and NTLMv1 responses with client challenge (MS-NLMP 4.2.3.2.1, 4.2.3.2.2)' do
      lm, ntlm = described_class.ntlm2_session(
        { ntlm_hash: nt_owf, challenge: server_challenge },
        { client_challenge: client_challenge }
      )
      expect(lm).to eq(client_challenge + ("\x00" * 16))
      expect(ntlm).to eq(ntlm2_session_response)
    end
  end

  describe '.lmv1_user_session_key' do
    it 'returns the first 8 bytes of LMOWFv1 padded with zeros (MS-NLMP 4.2.2.1.3, NON_NT_SESSION_KEY)' do
      expect(described_class.lmv1_user_session_key(password)).to eq(lm_owf[0, 8] + ("\x00" * 8))
    end
  end

  describe '.lanman_session_key' do
    it 'returns the key exchange key used with NTLMSSP_NEGOTIATE_LM_KEY (MS-NLMP 4.2.2.1.3)' do
      expect(described_class.lanman_session_key(password, server_challenge)).to eq(['b09e379f7fbecb1eaf0afdcb0383c8a0'].pack('H*'))
    end
  end

  describe '.is_hash_from_empty_pwd?' do
    # Responses computed for an empty password with the server challenge above
    it 'detects an NTLMv1 response from an empty password' do
      hash = ['3a2eb2b1b13b01b8491ab00c070dd7e1da0b98040b02c03f'].pack('H*')
      expect(
        described_class.is_hash_from_empty_pwd?(
          hash: hash, srv_challenge: server_challenge, type: 'ntlm',
          ntlm_ver: Rex::Proto::NTLM::Constants::NTLM_V1_RESPONSE
        )
      ).to be(true)
    end

    it 'detects an LMv1 response from an empty password' do
      hash = ['bada4716c630d691180e163fbdd87cde5f3231384d879388'].pack('H*')
      expect(
        described_class.is_hash_from_empty_pwd?(
          hash: hash, srv_challenge: server_challenge, type: 'lm',
          ntlm_ver: Rex::Proto::NTLM::Constants::NTLM_V1_RESPONSE
        )
      ).to be(true)
    end

    it 'detects an NTLM2 session response from an empty password' do
      hash = ['83d37901e536a45027d95bfd36b08c58bbfc2d6978555475'].pack('H*')
      expect(
        described_class.is_hash_from_empty_pwd?(
          hash: hash, srv_challenge: server_challenge, cli_challenge: client_challenge, type: 'ntlm',
          ntlm_ver: Rex::Proto::NTLM::Constants::NTLM_2_SESSION_RESPONSE
        )
      ).to be(true)
    end

    it 'does not flag an NTLMv1 response from a non-empty password' do
      expect(
        described_class.is_hash_from_empty_pwd?(
          hash: ntlm_v1_response, srv_challenge: server_challenge, type: 'ntlm',
          ntlm_ver: Rex::Proto::NTLM::Constants::NTLM_V1_RESPONSE
        )
      ).to be(false)
    end
  end
end
