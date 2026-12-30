require 'spec_helper'
require 'open3'
require 'rbconfig'

RSpec.describe Msf::OptAddressRoutable do
  it 'validates and normalizes an address without another address option loading its dependencies' do
    script = <<~'RUBY'
      require 'msfenv'

      option = Msf::OptAddressRoutable.new('FETCH_SRVHOST', [true, 'Fetch server address'])
      raise 'A different address option unexpectedly loaded' if $LOADED_FEATURES.any? { |path| path.end_with?('/opt_address_local.rb', '/opt_address_or_hostname.rb') }
      raise 'Address validation failed' unless option.valid?('192.0.2.1')
      raise 'Address normalization failed' unless option.normalize('192.0.2.1') == '192.0.2.1'
    RUBY

    stdout, stderr, status = Open3.capture3(RbConfig.ruby, '-Ilib', '-e', script, chdir: Msf::Config.install_root)

    expect(status.success?).to be(true), "#{stdout}\n#{stderr}"
  end
end
