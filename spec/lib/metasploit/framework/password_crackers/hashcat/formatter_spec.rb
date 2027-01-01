require 'spec_helper'
require 'metasploit/framework/password_crackers/hashcat/formatter'

RSpec.describe Metasploit::Framework::PasswordCracker::Hashcat::Formatter do
  describe '.hash_to_hashcat' do
    let(:hash_data) { '$A$005$MetasploitTestSalt012/9dFda.WeWrneqLyyFQj4Zv5QZPvTGKIdFa6uHxqYA' }
    let(:private_cred) do
      double(
        type: 'Metasploit::Credential::NonreplayableHash',
        jtr_format: 'mysql-caching-sha2',
        data: hash_data
      )
    end
    let(:cred) { double(id: 42, private: private_cred) }

    it 'converts mysql caching_sha2_password hashes to hashcat mode 7401 format' do
      expected = '42:$mysql$A$005*4D65746173706C6F69745465737453616C743031*322F39644664612E576557726E65714C797946516A345A7635515A507654474B4964466136754878715941'
      expect(described_class.hash_to_hashcat(cred)).to eq(expected)
    end

    context 'when the salt contains non-printable bytes' do
      let(:hash_data) { "$A$005$(bJ5F;]J\x1FO[&#\x01\x1EF\x1C]T[FxJsWHiQcBQPbGDesC8iICji9hNZasSeG6JhAFrTSX8".b }

      it 'hex-encodes the salt for hashcat' do
        expected = '42:$mysql$A$005*28624A35463B5D4A1F4F5B2623011E461C5D545B*46784A735748695163425150624744657343386949436A6939684E5A6173536547364A6841467254535838'
        expect(described_class.hash_to_hashcat(cred)).to eq(expected)
      end
    end
  end
end
