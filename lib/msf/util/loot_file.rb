# frozen_string_literal: true

require 'pathname'

module Msf
  module Util
    # Checks filesystem paths before mutating files in the configured loot directory.
    module LootFile
      PATH_SEPARATORS = [File::SEPARATOR, File::ALT_SEPARATOR].compact.freeze

      # Resolve a direct child of the configured loot directory without following the final entry.
      # The directory must be writable only by trusted processes.
      #
      # @param path [String] Absolute path to verify.
      # @return [String, nil] Canonical path in the loot directory, or nil if outside it or invalid.
      def self.path_in_directory(path)
        return unless path.is_a?(String) && !path.include?("\0") && Pathname.new(path).absolute?

        # File.basename drops trailing separators, which would change a directory path into a file path.
        return if path.end_with?(*PATH_SEPARATORS)

        root = File.realpath(Msf::Config.loot_directory)
        return unless File.realpath(File.dirname(path)) == root

        filename = File.basename(path)
        return if filename == '.' || filename == '..'

        File.join(root, filename)
      rescue Errno::ENOENT, Errno::ENOTDIR, Errno::ELOOP
        nil
      end

      # @param path [String] Absolute path to verify.
      # @return [String, nil] Verified path to an existing regular loot file, or nil.
      def self.existing_path(path)
        candidate = path_in_directory(path)
        # Unlike File.file?, lstat does not follow a symlink at the final entry.
        candidate if candidate && File.lstat(candidate).file?
      rescue Errno::ENOENT, Errno::ENOTDIR
        nil
      end
    end
  end
end
