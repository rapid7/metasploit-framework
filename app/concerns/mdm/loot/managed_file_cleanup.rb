# frozen_string_literal: true

require 'msf/util/loot_file'

# Restricts file cleanup when Framework destroys a loot record.
module Mdm::Loot::ManagedFileCleanup
  extend ActiveSupport::Concern

  included do
    # The data models gem's callback unlinks the stored path without checking it.
    skip_callback :destroy, :before, :delete_file
    before_destroy :delete_managed_file
  end

  private

  def delete_managed_file
    file = Msf::Util::LootFile.existing_path(path)
    File.unlink(file) if file
  rescue SystemCallError => e
    elog('Failed to remove the loot file', error: e)
  end
end
