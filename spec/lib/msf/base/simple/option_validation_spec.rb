# frozen_string_literal: true

require 'spec_helper'
require 'msf/base/simple/evasion'
require 'msf/base/simple/exploit'
require 'msf/core/evasion_driver'
require 'msf/core/exploit_driver'

RSpec.describe 'Module and driver datastore validation' do
  describe Msf::Simple::Evasion, '.run_simple' do
    it 'invokes evasion#validate before launching the evasion driver' do
      validate_called = false
      evasion_class = Class.new(Msf::Evasion) do
        include Msf::Module::Options
        include Msf::Module::DataStore
        include Msf::Simple::Evasion

        attr_accessor :user_input, :user_output, :run_uuid, :job_id, :error

        define_method(:validate) do
          validate_called = true
          raise Msf::OptionValidateError.new(message: 'Custom validation failed')
        end

        def print_error(_msg); end

        def replicant
          copy = clone
          copy.datastore = datastore.copy
          copy
        end
      end

      evasion = evasion_class.new
      evasion.run_simple('Payload' => 'generic/shell_reverse_tcp')

      expect(validate_called).to be(true)
    end
  end

  describe Msf::ExploitDriver, '#validate' do
    it 'calls #validate on both the exploit and payload instances' do
      framework = instance_double(Msf::Framework)
      driver = described_class.new(framework)
      exploit = double(
        'Exploit',
        targets: [double('Target')],
        compatible_payloads: [['generic/shell_reverse_tcp', double('PayloadClass')]],
        needs_cleanup: false,
        allow_no_cleanup: true,
        validate: true
      )
      payload = double(
        'Payload',
        refname: 'generic/shell_reverse_tcp',
        :assoc_exploit= => nil,
        validate: true
      )

      driver.exploit = exploit
      driver.payload = payload
      driver.target_idx = 0

      expect(driver.validate).to be(true)
      expect(exploit).to have_received(:validate)
      expect(payload).to have_received(:validate)
    end
  end

  describe Msf::EvasionDriver, '#validate' do
    it 'calls #validate on both the evasion and payload instances' do
      framework = instance_double(Msf::Framework)
      driver = described_class.new(framework)
      evasion = double(
        'Evasion',
        compatible_payloads: [['generic/shell_reverse_tcp', double('PayloadClass')]],
        validate: true
      )
      payload = double(
        'Payload',
        refname: 'generic/shell_reverse_tcp',
        :assoc_exploit= => nil,
        validate: true
      )

      driver.evasion = evasion
      driver.payload = payload

      expect(driver.validate).to be(true)
      expect(evasion).to have_received(:validate)
      expect(payload).to have_received(:validate)
    end
  end
end
