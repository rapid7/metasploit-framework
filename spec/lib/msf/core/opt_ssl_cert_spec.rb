# -*- coding:binary -*-

require 'spec_helper'
require 'tempfile'

RSpec.describe Msf::OptSslCert do
  subject(:option) { described_class.new('SSLCert', [false, 'A description here']) }

  def self_signed_cert(key)
    OpenSSL::X509::Certificate.new.tap do |c|
      c.version = 2
      c.serial = 1
      c.subject = OpenSSL::X509::Name.parse('/CN=test')
      c.issuer = c.subject
      c.public_key = key
      c.not_before = Time.now - 1
      c.not_after = Time.now + 3600
      c.sign(key, OpenSSL::Digest.new('SHA256'))
    end
  end

  def pem_file(contents)
    file = Tempfile.new(['cert', '.pem'])
    file.write(contents)
    file.close
    @files << file
    file.path
  end

  let(:key) { OpenSSL::PKey::RSA.new(2048) }
  let(:cert) { self_signed_cert(key) }

  before { @files = [] }
  after { @files.each(&:unlink) }

  it 'is a path option' do
    expect(option.type).to eq('path')
  end

  it 'is valid when not set' do
    expect(option.valid?(nil)).to be(true)
    expect(option.valid?('')).to be(true)
  end

  it 'is not valid when required and not set' do
    required = described_class.new('SSLCert', [true, 'A description here'])

    expect(required.valid?(nil)).to be(false)
  end

  it 'is valid for a private key followed by its certificate' do
    expect(option.valid?(pem_file(key.to_pem + cert.to_pem))).to be(true)
  end

  it 'is valid for a certificate followed by its private key' do
    expect(option.valid?(pem_file(cert.to_pem + key.to_pem))).to be(true)
  end

  it 'is not valid for a file that does not exist' do
    expect(option.valid?('/does/not/exist.pem')).to be(false)
  end

  it 'is not valid for a file that is not in PEM format' do
    expect(option.valid?(pem_file("NAME=\"Linux\"\nID=linux\n"))).to be(false)
  end

  it 'is not valid for a directory' do
    expect(option.valid?(Dir.tmpdir)).to be(false)
  end

  it 'is not valid for a certificate without a private key' do
    expect(option.valid?(pem_file(cert.to_pem))).to be(false)
  end

  it 'is not valid for a private key without a certificate' do
    expect(option.valid?(pem_file(key.to_pem))).to be(false)
  end

  it 'is not valid when the private key does not match the certificate' do
    other_key = OpenSSL::PKey::RSA.new(2048)

    expect(option.valid?(pem_file(other_key.to_pem + cert.to_pem))).to be(false)
  end

  it 'is not valid for an encrypted private key' do
    encrypted_key = key.to_pem(OpenSSL::Cipher.new('aes-256-cbc'), 'password')

    expect(option.valid?(pem_file(encrypted_key + cert.to_pem))).to be(false)
  end
end
