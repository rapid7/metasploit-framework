# frozen_string_literal: true

require 'spec_helper'
require 'tmpdir'
require_relative '../../plugins/session_notifier'

RSpec.describe Msf::Plugin::SessionNotifier::SessionNotifierCommandDispatcher do
  subject(:dispatcher) { described_class.allocate }

  let(:settings) do
    {
      'smtp_address' => 'smtp.example.invalid',
      'smtp_port' => '2525',
      'smtp_username' => 'fixture-user',
      'smtp_password' => 'fixture-password',
      'smtp_from' => 'test@example.invalid',
      'sms_number' => '0102030405',
      'sms_carrier' => 'fixture'
    }
  end

  around do |example|
    Dir.mktmpdir do |directory|
      @path = File.join(directory, 'config')
      example.run
    end
  end

  before do
    config = Rex::Parser::Ini.new
    config['SessionNotifier'] = settings
    config.to_file(@path)
    allow(Msf::Config).to receive(:config_file).and_return(@path)
    allow(dispatcher).to receive(:print_status)

    first_read = true
    allow(IO).to receive(:readlines).and_call_original
    allow(IO).to receive(:readlines).with(@path).and_wrap_original do |read, *args|
      if first_read
        first_read = false
        raise Errno::EIO, @path
      end

      read.call(*args)
    end
    dispatcher.send(:load_settings_from_config)
  end

  it 'keeps all stored settings if the initial load failed' do
    dispatcher.cmd_save_session_notifier_settings

    expect(Rex::Parser::Ini.new(@path)['SessionNotifier']).to eq(settings)
  end

  it 'changes only the setting explicitly assigned after the failed load' do
    dispatcher.cmd_set_session_smtp_address('updated.example.invalid')
    dispatcher.cmd_save_session_notifier_settings

    expect(Rex::Parser::Ini.new(@path)['SessionNotifier']).to eq(settings.merge('smtp_address' => 'updated.example.invalid'))
  end

  it 'clears a setting explicitly assigned an empty value without removing other settings' do
    dispatcher.cmd_set_session_smtp_username('')
    dispatcher.cmd_save_session_notifier_settings

    expect(Rex::Parser::Ini.new(@path)['SessionNotifier']).to eq(settings.except('smtp_username'))
  end

  describe '#cmd_set_session_maximum_ip' do
    it 'sets maximum_ip when given a valid dotted IPv4 address' do
      allow(Rex::Socket).to receive(:dotted_ip?).with('192.0.2.50').and_return(true)

      dispatcher.cmd_set_session_maximum_ip('192.0.2.50')

      expect(dispatcher.maximum_ip).to eq(IPAddr.new('192.0.2.50'))
    end

    it 'prints an error for an invalid IP address' do
      allow(Rex::Socket).to receive(:dotted_ip?).with('not-an-ip').and_return(false)
      expect(dispatcher).to receive(:print_error).with('Invalid IP format')

      dispatcher.cmd_set_session_maximum_ip('not-an-ip')
    end

    it 'prints an error and preserves maximum_ip for zero-padded IPv4 addresses rejected by IPAddr' do
      dispatcher.cmd_set_session_maximum_ip('192.0.2.50')
      expect(dispatcher).to receive(:print_error).with('Invalid IP format')

      dispatcher.cmd_set_session_maximum_ip('192.000.2.50')

      expect(dispatcher.maximum_ip).to eq(IPAddr.new('192.0.2.50'))
    end
  end

  describe '#send_text_to_gotify' do
    let(:session) { double('session', platform: 'linux', type: 'shell', tunnel_to_s: '192.0.2.10:4444', arch: 'x64', info: 'uid=0') }
    let(:http) { instance_double(Net::HTTP, :use_ssl= => nil, :verify_mode= => nil, :cert_store= => nil) }
    let(:response) { instance_double(Net::HTTPOK, body: '{"priority":10}') }

    before do
      allow(Net::HTTP).to receive(:new).and_return(http)
      allow(http).to receive(:request).and_return(response)
    end

    it 'enables SSL for https Gotify URLs without a custom certificate' do
      dispatcher.instance_variable_set(:@gotify_address, 'https://192.0.2.20/message?token=abc')
      dispatcher.instance_variable_set(:@gotify_sslcert_path, nil)

      expect(http).to receive(:use_ssl=).with(true)

      dispatcher.send(:send_text_to_gotify, session)
    end

    it 'assigns the X509 cert store when gotify_sslcert_path is readable' do
      cert_path = File.join(File.dirname(@path), 'gotify.pem')
      File.write(cert_path, 'dummy-cert')
      store = instance_double(OpenSSL::X509::Store, add_file: nil)
      allow(OpenSSL::X509::Store).to receive(:new).and_return(store)

      dispatcher.instance_variable_set(:@gotify_address, 'https://192.0.2.20/message?token=abc')
      dispatcher.instance_variable_set(:@gotify_sslcert_path, cert_path)

      expect(store).to receive(:add_file).with(cert_path)
      expect(http).to receive(:verify_mode=).with(OpenSSL::SSL::VERIFY_PEER)
      expect(http).to receive(:cert_store=).with(store)

      dispatcher.send(:send_text_to_gotify, session)
    end

    it 'reports Gotify TLS verification errors without blocking ServerJang notifications' do
      dispatcher.instance_variable_set(:@gotify_address, 'https://192.0.2.20/message?token=abc')
      dispatcher.instance_variable_set(:@serverjang_webhook, 'https://192.0.2.30/send')
      allow(dispatcher).to receive(:in_range?).with(session).and_return(true)
      allow(dispatcher).to receive(:validate_sms_settings?).and_return(false)
      allow(http).to receive(:request).and_raise(OpenSSL::SSL::SSLError, 'certificate verify failed')

      expect(dispatcher).to receive(:print_error).with('Failed to send Gotify notification: certificate verify failed')
      expect(dispatcher).to receive(:send_text_to_serverjang).with(session)

      dispatcher.send(:notify_session, session, 'subject', 'msg')
    end

    it 'fails closed without sending when a configured gotify_sslcert_path is missing' do
      missing_cert = File.join(File.dirname(@path), 'missing-gotify.pem')
      dispatcher.instance_variable_set(:@gotify_address, 'https://192.0.2.20/message?token=abc')
      dispatcher.instance_variable_set(:@gotify_sslcert_path, missing_cert)

      expect(dispatcher).to receive(:print_error).with(/missing or unreadable/)
      expect(http).not_to receive(:request)

      expect(dispatcher.send(:send_text_to_gotify, session)).to be_nil
    end

    it 'deletes gotify_sslcert_path from the saved INI config when cleared' do
      cert_path = File.join(File.dirname(@path), 'gotify.pem')
      File.write(cert_path, 'dummy-cert')
      dispatcher.cmd_set_session_gotify_sslcert_path(cert_path)
      dispatcher.cmd_save_session_notifier_settings
      expect(Rex::Parser::Ini.new(@path)['SessionNotifier']['gotify_sslcert_path']).to eq(cert_path)

      dispatcher.cmd_set_session_gotify_sslcert_path('')
      dispatcher.cmd_save_session_notifier_settings

      expect(Rex::Parser::Ini.new(@path)['SessionNotifier']).not_to have_key('gotify_sslcert_path')

      ini = Rex::Parser::Ini.new(@path)
      ini['SessionNotifier']['gotify_sslcert_path'] = cert_path
      ini.to_file(@path)
      dispatcher.cmd_save_session_notifier_settings

      expect(Rex::Parser::Ini.new(@path)['SessionNotifier']['gotify_sslcert_path']).to eq(cert_path)
    end

    it 'does not force SSL for http Gotify URLs even when gotify_sslcert_path is set' do
      cert_path = File.join(File.dirname(@path), 'gotify.pem')
      File.write(cert_path, 'dummy-cert')
      dispatcher.instance_variable_set(:@gotify_address, 'http://192.0.2.20/message?token=abc')
      dispatcher.instance_variable_set(:@gotify_sslcert_path, cert_path)

      expect(http).to receive(:use_ssl=).with(false)
      expect(http).not_to receive(:cert_store=)
      expect(http).to receive(:request).and_return(response)

      dispatcher.send(:send_text_to_gotify, session)
    end

    it 'preserves existing gotify_sslcert_path when given a non-blank unreadable replacement path' do
      cert_path = File.join(File.dirname(@path), 'gotify.pem')
      File.write(cert_path, 'dummy-cert')
      dispatcher.cmd_set_session_gotify_sslcert_path(cert_path)
      missing_path = File.join(File.dirname(@path), 'nonexistent.pem')

      expect(dispatcher).to receive(:print_error).with("Invalid or unreadable Gotify SSL certificate path: #{missing_path}")

      dispatcher.cmd_set_session_gotify_sslcert_path(missing_path)

      expect(dispatcher.gotify_sslcert_path).to eq(cert_path)
    end

    it 'handles non-hash JSON responses from Gotify without raising' do
      dispatcher.instance_variable_set(:@gotify_address, 'https://192.0.2.20/message?token=abc')
      allow(http).to receive(:request).and_return(instance_double(Net::HTTPOK, body: 'null'))

      expect(dispatcher).to receive(:print_status).with('Failed to send notification.')

      dispatcher.send(:send_text_to_gotify, session)
    end

    it 'retains the pending certificate clear when ini.to_file raises so a retry removes the INI key' do
      cert_path = File.join(File.dirname(@path), 'gotify.pem')
      File.write(cert_path, 'dummy-cert')
      dispatcher.cmd_set_session_gotify_sslcert_path(cert_path)
      dispatcher.cmd_save_session_notifier_settings
      dispatcher.cmd_set_session_gotify_sslcert_path('')

      fail_once = true
      allow_any_instance_of(Rex::Parser::Ini).to receive(:to_file).and_wrap_original do |orig, *args|
        if fail_once
          fail_once = false
          raise Errno::EIO, @path
        end

        orig.call(*args)
      end

      expect(dispatcher).to receive(:print_error).with(/Failed to save Session Notifier settings/)
      expect(dispatcher.cmd_save_session_notifier_settings).to be(false)
      expect(Rex::Parser::Ini.new(@path)['SessionNotifier']['gotify_sslcert_path']).to eq(cert_path)

      dispatcher.cmd_save_session_notifier_settings
      expect(Rex::Parser::Ini.new(@path)['SessionNotifier']).not_to have_key('gotify_sslcert_path')
    end

    it 'does not rewrite a loaded gotify_sslcert_path when saving another setting' do
      cert_path = File.join(File.dirname(@path), 'gotify.pem')
      File.write(cert_path, 'dummy-cert')
      ini = Rex::Parser::Ini.new(@path)
      ini['SessionNotifier']['gotify_sslcert_path'] = cert_path
      ini.to_file(@path)

      second_dispatcher = described_class.allocate
      allow(second_dispatcher).to receive(:print_status)
      second_dispatcher.send(:load_settings_from_config)

      dispatcher.cmd_set_session_gotify_sslcert_path('')
      dispatcher.cmd_save_session_notifier_settings
      expect(Rex::Parser::Ini.new(@path)['SessionNotifier']).not_to have_key('gotify_sslcert_path')

      second_dispatcher.cmd_set_session_smtp_address('other.example.invalid')
      second_dispatcher.cmd_save_session_notifier_settings
      expect(Rex::Parser::Ini.new(@path)['SessionNotifier']).not_to have_key('gotify_sslcert_path')
    end
  end
end
