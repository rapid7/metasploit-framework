# -*- coding: binary -*-
# frozen_string_literal: true

require 'rex/version'

#
# Provides version compatibility checks between exploit targets and payloads.
#
module Msf::Module::VersionCompatibility
  # Check version compatibility between a payload and the current exploit target.
  #
  # A payload declares its supported versions as a Hash of platform name to an Array of
  # VersionRange objects (PlatformVersions). A target version is considered compatible
  # when it falls within at least one of the declared ranges for that platform.
  #
  # @param payload_instance [Msf::Payload] A payload module instance.
  # @return [Array<String>] An array of warning strings. Empty means the payload is compatible.
  def version_compatibility_warnings(payload_instance)
    warnings = []

    supported = payload_instance.platform_versions
    return warnings unless supported.is_a?(Hash) && !supported.empty?

    active_target = respond_to?(:target) ? target : nil
    automatic = automatic_version_target?(active_target)
    automatic_warnings = Hash.new { |entries, key| entries[key] = [] }

    compatibility_targets(active_target).each do |candidate|
      target_versions = candidate.platform_versions
      next unless target_versions.is_a?(Hash) && !target_versions.empty?

      supported.each do |platform, ranges|
        next unless target_versions.key?(platform)
        next unless ranges.is_a?(Array) && !ranges.empty?

        target_ver = to_version(target_versions[platform])

        # Each possible target must fall within a supported range. Checking only
        # the oldest target misses gaps and upper bounds in the payload ranges.
        next if ranges.any? { |range| range.contains?(target_ver) }

        requirements = ranges.map do |range|
          range.description { |version| human_readable_version_string(platform, version) }
        end.join(' or ')
        target_name = human_readable_version_string(platform, target_ver)
        platform_name = Msf::Module::Platform.find_platform(platform).realname
        if automatic
          automatic_warnings[[platform_name, requirements]] << target_name
        else
          warnings << "Payload supports #{platform_name} versions #{requirements}, but the target provides #{target_name}"
        end
      end
    end

    automatic_warnings.each do |(platform_name, requirements), targets|
      warnings << "Payload supports #{platform_name} versions #{requirements}, but the automatic target may provide #{targets.uniq.join(', ')}"
    end

    warnings.uniq
  end

  private

  # Normalize a value to Rex::Version
  #
  # @param value [String, Rex::Version] The version to normalize.
  # @return [Rex::Version]
  def to_version(value)
    value.is_a?(Rex::Version) ? value : Rex::Version.new(value.to_s)
  end

  # Map a platform (Windows, Python etc.) and a version to a human-readable string.
  # For example 'win', '5.1.2600.2' would get mapped to 'Windows XP Service Pack 2 (5.1.2600.2)'
  #
  # @param platform [String] The platform key (e.g., 'win', 'python').
  # @param version [Rex::Version] The version to look up.
  # @return [String] A human-readable string
  def human_readable_version_string(platform, version)
    case platform
    when 'win'
      name = windows_version_name(version)
      return "#{name} (#{version})" if name
    end

    version.to_s
  end

  # Look up a Windows version's human-readable name from the WindowsVersion mappings.
  #
  # @param version [Rex::Version] The version to look up.
  # @return [String, nil] The friendly name, or nil if not found.
  def windows_version_name(version)
    names = []

    [
      { klass: Msf::WindowsVersion::WorkstationSpecificVersions, mapping: Msf::WindowsVersion::WorkstationNameMapping },
      { klass: Msf::WindowsVersion::ServerSpecificVersions, mapping: Msf::WindowsVersion::ServerNameMapping }
    ].each do |h|
      h[:klass].constants.each do |const|
        names << h[:mapping][const] if h[:klass].const_get(const) == version
      end
    end

    names = names.compact.uniq
    names.empty? ? nil : names.join('/')
  end

  # Retrieve the targets that may be selected. Automatic targets must check
  # every concrete candidate, including candidates above the lowest version.
  #
  # @param active_target [Msf::Module::Target, nil] The selected target.
  # @return [Array<Msf::Module::Target>] The active target or automatic candidates.
  def compatibility_targets(active_target)
    return [] unless active_target
    return [active_target] unless automatic_version_target?(active_target) && respond_to?(:targets) && targets.is_a?(Array)

    candidates = targets.reject { |candidate| automatic_version_target?(candidate) }
    candidates.empty? ? [active_target] : candidates
  end

  # Identify both module-defined and framework-generated automatic targets.
  #
  # @param candidate [Msf::Module::Target, nil] The target to inspect.
  # @return [Boolean] Whether the target represents multiple concrete targets.
  def automatic_version_target?(candidate)
    return false unless candidate

    candidate.opts['auto'] || candidate.opts['AutoGenerated'] || candidate.name.to_s.match?(/\AAuto(?:matic)?(?:\s|$)/i)
  end
end
