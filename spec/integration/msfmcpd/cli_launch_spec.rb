# frozen_string_literal: true

require 'open3'
require 'rbconfig'
require 'tmpdir'

RSpec.describe 'msfmcpd launcher' do
  let(:script_path) { File.expand_path('../../../msfmcpd', __dir__) }

  it 'runs from outside the repository root' do
    env = {
      'BUNDLE_GEMFILE' => nil,
      'BUNDLE_BIN_PATH' => nil,
      'BUNDLER_SETUP' => nil,
      'RUBYOPT' => nil,
      'RUBYLIB' => nil
    }
    env['GEM_PATH'] = nil if ENV['GEM_PATH'].to_s.empty?

    Dir.mktmpdir do |working_dir|
      stdout, stderr, status = Open3.capture3(env, RbConfig.ruby, script_path, '--version', chdir: working_dir)

      expect(status).to be_success, "msfmcpd failed:\nstdout:\n#{stdout}\nstderr:\n#{stderr}"
      expect(stdout).to eq('')
      expect(stderr).to include('msfmcp version')
    end
  end
end
