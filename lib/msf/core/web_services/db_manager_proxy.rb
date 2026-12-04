require 'singleton'
require 'metasploit/framework/database'
require 'rails'

class Msf::WebServices::DBManagerProxy
  include Singleton

  attr_reader :db
  attr_reader :modules

  # @param path [String, nil] Stored loot path
  # @return [Boolean] Whether the path names a regular file directly in the loot directory
  def self.managed_loot_file?(path)
    return false if path.nil? || path.empty?

    File.realpath(File.dirname(path)) == File.realpath(Msf::Config.loot_directory) && File.ftype(path) == 'file'
  rescue ArgumentError, SystemCallError
    false
  end

  private

  def initialize
    @modules = Msf::ModuleManager.new(self, Msf::MODULE_TYPES)
    @db = Msf::DBManager.new(self)
    class << @db
      private

      def loot_file_rename_allowed?(path)
        Msf::WebServices::DBManagerProxy.managed_loot_file?(path)
      end
    end
    @db.init_db(parse_opts)
  end

  def parse_opts
    opts = {}
    opts['DatabaseYAML'] = Metasploit::Framework::Database.configurations_pathname.try(:to_path)
    opts
  end
end