require 'rex/exceptions'
require 'rex/proto/global_protect'
require 'nokogiri'

RSpec.describe Rex::Proto::GlobalProtect do
  let(:key) { OpenSSL::PKey::RSA.new(1024) }
  let(:parameters) do
    {
      public_key: key.public_key, username: 'labuser', domain: 'LAB', client_os: 'Windows',
      host_id: 'lab-host', timestamp: 1_781_645_400, client_ip: '192.0.2.10'
    }
  end

  describe '.forge_auth_cookie' do
    it 'encrypts the six protocol fields with RSA PKCS#1 v1.5 padding' do
      ciphertext = Rex::Text.decode_base64(described_class.forge_auth_cookie(**parameters))
      expect(key.private_decrypt(ciphertext, OpenSSL::PKey::RSA::PKCS1_PADDING)).to eq('labuser;LAB;Windows;lab-host;1781645400;192.0.2.10')
    end

    it 'rejects non-RSA public keys' do
      parameters[:public_key] = OpenSSL::PKey::EC.generate('prime256v1')
      expect { described_class.forge_auth_cookie(**parameters) }.to raise_error(ArgumentError, /RSA public key/)
    end

    it 'rejects a delimiter inside an identity' do
      parameters[:username] = 'lab;user'
      expect { described_class.forge_auth_cookie(**parameters) }.to raise_error(ArgumentError, /semicolons/)
    end

    it 'rejects NUL bytes in cookie fields' do
      parameters[:domain] = "LAB\x00"
      expect { described_class.forge_auth_cookie(**parameters) }.to raise_error(ArgumentError, /NUL/)
    end

    it 'rejects a missing identity' do
      parameters[:username] = ''
      expect { described_class.forge_auth_cookie(**parameters) }.to raise_error(ArgumentError, /username/)
    end

    it 'rejects non-integer timestamps' do
      parameters[:timestamp] = '1781645400'
      expect { described_class.forge_auth_cookie(**parameters) }.to raise_error(ArgumentError, /timestamp/)
    end

    it 'accepts the exact RSA plaintext size limit' do
      parameters[:username] = ''
      other_fields_size = 'LAB;Windows;lab-host;1781645400;192.0.2.10'.bytesize + 1
      parameters[:username] = 'a' * (117 - other_fields_size)
      ciphertext = Rex::Text.decode_base64(described_class.forge_auth_cookie(**parameters))
      expect(key.private_decrypt(ciphertext).bytesize).to eq(117)
    end

    it 'rejects plaintext exceeding the RSA size limit by one byte' do
      other_fields_size = 'LAB;Windows;lab-host;1781645400;192.0.2.10'.bytesize + 1
      parameters[:username] = 'a' * (118 - other_fields_size)
      expect { described_class.forge_auth_cookie(**parameters) }.to raise_error(ArgumentError, /118 bytes.*117/)
    end
  end

  describe '.login_parameters' do
    it 'keeps the forged cookie in the form field expected by GlobalProtect' do
      result = described_class.login_parameters(server: '192.0.2.10', username: 'labuser', cookie: 'ab+c/==', context: 'gateway')
      expect(result).to include('portal-userauthcookie' => 'ab+c/==', 'user' => 'labuser', 'passwd' => '', 'context' => 'gateway')
    end

    it 'preserves the computer name needed to reuse the issued gateway token' do
      result = described_class.login_parameters(server: '192.0.2.10', username: 'labuser', cookie: 'ab+c/==', context: 'gateway', computer: 'lab-client')
      expect(result['computer']).to eq('lab-client')
    end

    it 'rejects an unsupported authentication context' do
      expect { described_class.login_parameters(server: '192.0.2.10', username: 'labuser', cookie: '', context: 'invalid') }.to raise_error(ArgumentError, /context/)
    end
  end

  describe '.parse_login_response' do
    # Captured from PAN-OS 10.2.8 on ESXi. User and bearer tokens are sanitized.
    let(:fixture_directory) { File.expand_path('../../../file_fixtures/rex/proto/global_protect', __dir__) }
    let(:document) { Nokogiri::XML(File.binread(File.join(fixture_directory, 'login.xml'))) }

    it 'extracts the issued credentials from the captured JNLP response' do
      expect(described_class.parse_login_response(document, username: 'labuser')).to eq(
        authcookie: '0123456789abcdef0123456789abcdef', portal: 'gp-tunnel', user: 'labuser', domain: '(empty_domain)'
      )
    end

    it 'rejects the real authentication-failure response' do
      failure = Nokogiri::XML(File.binread(File.join(fixture_directory, 'authentication-failure.html')))
      expect(described_class.parse_login_response(failure, username: 'labuser')).to be_nil
    end

    it 'rejects credentials issued for another identity' do
      expect(described_class.parse_login_response(document, username: 'another-user')).to be_nil
    end

    it 'rejects a username echo without an issued authentication token' do
      document.xpath('/jnlp/application-desc/argument')[1].content = ''
      expect(described_class.parse_login_response(document, username: 'labuser')).to be_nil
    end

    it 'rejects a truncated response' do
      truncated = Nokogiri::XML(File.binread(File.join(fixture_directory, 'login.xml')).delete_suffix('</jnlp>'))
      expect(described_class.parse_login_response(truncated, username: 'labuser')).to be_nil
    end

    it 'decodes URL-escaped connection fields' do
      document.xpath('/jnlp/application-desc/argument')[7].content = '%28empty_domain%29'
      expect(described_class.parse_login_response(document, username: 'labuser')[:domain]).to eq('(empty_domain)')
    end

    it 'rejects invalid percent-encoding in connection fields' do
      document.xpath('/jnlp/application-desc/argument')[7].content = '%ZZ'
      expect(described_class.parse_login_response(document, username: 'labuser')).to be_nil
    end

    it 'rejects missing response documents' do
      expect(described_class.parse_login_response(nil, username: 'labuser')).to be_nil
    end
  end

  describe '.parse_portal_response' do
    # Captured with gateway cookie acceptance disabled and portal acceptance on.
    let(:document) do
      path = File.expand_path('../../../file_fixtures/rex/proto/global_protect/portal-policy.xml', __dir__)
      Nokogiri::XML(File.binread(path))
    end

    it 'extracts the authenticated portal policy and gateway addresses' do
      expect(described_class.parse_portal_response(document, username: 'labuser')).to include(
        user: 'labuser', portal: 'gp-portal', gateways: ['192.0.2.10']
      )
    end

    it 'preserves the complete authenticated policy' do
      expect(described_class.parse_portal_response(document, username: 'labuser')[:policy]).to eq(document.to_xml)
    end

    it 'accepts an authenticated policy when cookie generation is disabled' do
      document.at_xpath('/policy/portal-userauthcookie').content = ''
      expect(described_class.parse_portal_response(document, username: 'labuser')[:portal_userauthcookie]).to eq('')
    end

    it 'rejects an invalid issued override cookie' do
      document.at_xpath('/policy/portal-userauthcookie').content = 'invalid!'
      expect(described_class.parse_portal_response(document, username: 'labuser')).to be_nil
    end

    it 'rejects a policy without an authenticated client role' do
      document.at_xpath('/policy/client-role').remove
      expect(described_class.parse_portal_response(document, username: 'labuser')).to be_nil
    end

    it 'rejects a generic success response' do
      expect(described_class.parse_portal_response(Nokogiri::XML('<response><status>Success</status></response>'), username: 'labuser')).to be_nil
    end
  end
end
