require 'spec_helper'
# Not autoloaded (see lib/msf_autoload.rb); Framework requires it explicitly in framework.rb
require 'msf/core/cert_provider'

RSpec.describe Msf::Ssl::CertProvider do
  # Find one extension on a certificate by its short name, e.g. 'basicConstraints'
  def extension(cert, oid)
    cert.extensions.find { |ext| ext.oid == oid }
  end

  # Turn a certificate subject into a hash such as { 'CN' => 'example.com' }
  def subject_fields(cert)
    cert.subject.to_a.to_h { |name, value, _type| [name, value] }
  end

  describe '.ssl_generate_certificate' do
    context 'with no options' do
      subject(:result) { described_class.ssl_generate_certificate }

      let(:key) { result[0] }
      let(:cert) { result[1] }

      it 'returns a key, a certificate and a nil chain' do
        expect(result).to match([an_instance_of(OpenSSL::PKey::RSA), an_instance_of(OpenSSL::X509::Certificate), nil])
      end

      it 'uses a 2048-bit RSA key' do
        expect(key.n.num_bits).to eq(2048)
      end

      it 'uses the returned key as the certificate public key' do
        expect(cert.public_key.to_pem).to eq(key.public_key.to_pem)
      end

      it 'signs the certificate with the returned key' do
        expect(cert.verify(key)).to be(true)
      end

      it 'is self-signed' do
        expect(cert.issuer).to eq(cert.subject)
      end

      it 'creates an X.509 v3 certificate' do
        # The version field is zero-based, so 2 means v3
        expect(cert.version).to eq(2)
      end

      it 'is valid at the time it is generated' do
        expect(cert.not_before..cert.not_after).to cover(Time.now)
      end

      it 'sets a non-empty CN in the subject' do
        expect(subject_fields(cert)['CN']).to be_a(String).and(satisfy { |cn| !cn.empty? })
      end

      it 'sets a basicConstraints extension marked critical' do
        expect(extension(cert, 'basicConstraints')).to have_attributes(critical?: true)
      end

      it 'sets a subjectKeyIdentifier extension' do
        expect(extension(cert, 'subjectKeyIdentifier')).not_to be_nil
      end

      # Current behaviour: cert_type defaults to :ca when no ca_cert is given.
      # See #22011 before changing this.
      it 'marks the certificate as a CA' do
        expect(extension(cert, 'basicConstraints').value).to eq('CA:TRUE')
      end
    end

    context 'with options' do
      it 'uses the given key size' do
        key, = described_class.ssl_generate_certificate(ksize: 1024)

        expect(key.n.num_bits).to eq(1024)
      end

      it 'uses the given key' do
        given_key = OpenSSL::PKey::RSA.new(1024)
        key, cert, = described_class.ssl_generate_certificate(key: given_key)

        expect(key).to equal(given_key)
        expect(cert.public_key.to_pem).to eq(given_key.public_key.to_pem)
      end

      it 'uses the given subject' do
        _key, cert, = described_class.ssl_generate_certificate(subject: '/C=US/O=Example/CN=example.com')

        expect(cert.subject.to_s).to eq('/C=US/O=Example/CN=example.com')
      end

      it 'uses the given cert_vars when building the subject' do
        _key, cert, = described_class.ssl_generate_certificate(cert_vars: { cn: 'example.com', org: 'Example' })

        expect(subject_fields(cert)).to include('CN' => 'example.com', 'O' => 'Example')
      end

      it 'uses the given not_before and not_after' do
        not_before = Time.utc(2025, 1, 1)
        not_after = Time.utc(2030, 1, 1)
        _key, cert, = described_class.ssl_generate_certificate(not_before: not_before, not_after: not_after)

        expect([cert.not_before, cert.not_after]).to eq([not_before, not_after])
      end

      it 'uses the given serial' do
        _key, cert, = described_class.ssl_generate_certificate(serial: 12_345)

        expect(cert.serial).to eq(12_345)
      end
    end

    # Each example below asserts the correct behaviour. They fail today, so they are
    # marked pending; RSpec will flag them once the follow-up fix in #22011 lands.
    context 'when behaviour is known to be broken' do
      it 'produces a server certificate when cert_type: :server is given' do
        pending 'cert_type is ignored because of operator precedence on the ctype line (#22011)'
        _key, cert, = described_class.ssl_generate_certificate(cert_type: :server)

        expect(extension(cert, 'basicConstraints').value).to eq('CA:FALSE')
      end

      it 'adds a keyUsage extension' do
        pending 'cert.extensions returns a copy, so appending to it is discarded (#22011)'
        _key, cert, = described_class.ssl_generate_certificate

        expect(extension(cert, 'keyUsage')).not_to be_nil
      end

      it 'adds an extendedKeyUsage extension to a server certificate' do
        pending 'cert_type is ignored and cert.extensions returns a copy (#22011)'
        _key, cert, = described_class.ssl_generate_certificate(cert_type: :server)

        expect(extension(cert, 'extendedKeyUsage')&.value).to eq('TLS Web Server Authentication')
      end
    end
  end

  describe '.ssl_generate_subject' do
    it 'uses the given values' do
      subject_string = described_class.ssl_generate_subject(
        cc: 'GB', st: 'LDN', org: 'Example', ou: 'IT', cn: 'example.com', email: 'it@example.com'
      )

      expect(subject_string).to eq('/C=GB/ST=LDN/O=Example/OU=IT/CN=example.com/emailAddress=it@example.com')
    end

    it 'fills in every field when no values are given' do
      fields = OpenSSL::X509::Name.parse(described_class.ssl_generate_subject).to_a.map(&:first)

      expect(fields).to eq(%w[C ST O OU CN emailAddress])
    end

    it 'produces a subject that OpenSSL can parse' do
      expect { OpenSSL::X509::Name.parse(described_class.ssl_generate_subject) }.not_to raise_error
    end
  end
end
