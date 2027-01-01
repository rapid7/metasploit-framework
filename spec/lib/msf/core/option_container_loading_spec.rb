require 'spec_helper'
require 'open3'
require 'rbconfig'

RSpec.describe 'Msf::OptionContainer loading' do
  it 'loads condition validation when required directly' do
    script = <<~'RUBY'
      require 'msf/core/option_container'

      option = Msf::OptString.new('WRITE_DIR', required: true, conditions: %w[MODE == disk])
      options = Msf::OptionContainer.new([option])
      raise 'Inactive conditional option was rejected' unless options.validate({ 'MODE' => 'memory', 'WRITE_DIR' => nil })
    RUBY
    stdout, stderr, status = Open3.capture3(RbConfig.ruby, '-Ilib', '-e', script, chdir: Msf::Config.install_root)

    expect(status.success?).to be(true), "#{stdout}\n#{stderr}"
  end
end
