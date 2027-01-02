#!/usr/bin/env ruby

require "open3"

#
# Check that modules actually pass msftidy checks before committing
# or after merging.
#
# Simply symlink this script to your local .git/hooks/pre-commit script
# and your .git/hooks/post-merge scripts. Note the lack of a trailing
# .rb
#
# If you are in the top-level dir, the symlink commands would be:
#
# ln -sf ../../tools/dev/pre-commit-hook.rb .git/hooks/pre-commit
# ln -sf ../../tools/dev/pre-commit-hook.rb .git/hooks/post-merge
#
# That way, you will track changes to this script when it updates
# (rarely). If you'd prefer to copy it directly, that's okay, too (mark
# it +x and don't name it filename.rb, just filename).
#

def run(command, exception: true)
  puts command
  stdout, status = ::Open3.capture2(command)
  if !status.success? && exception
    raise "Command failed with status (#{status.exitstatus}): #{command}"
  end

  stdout
end

def merge_error_message
  msg = []
  msg << "[*] This merge contains modules failing msftidy.rb"
  msg << "[*] Please fix this if you intend to publish these"
  msg << "[*] modules to a popular metasploit-framework repo"
  puts "-" * 72
  puts msg.join("\n")
  puts "-" * 72
end

def docs_merge_error_message
  msg = []
  msg << "[*] This merge contains documentation failing msftidy_docs.rb"
  msg << "[*] Please fix this if you intend to publish these"
  msg << "[*] docs to a popular metasploit-framework repo"
  puts "-" * 72
  puts msg.join("\n")
  puts "-" * 72
end

valid = true # Presume validity
files_to_check = []
doc_files_to_check = []

# MSFTIDY_TARGET lets CI run the module and documentation checks as
# separate jobs. Unset (the default, e.g. local hooks) checks both.
#   MSFTIDY_TARGET=modules  only run msftidy.rb
#   MSFTIDY_TARGET=docs     only run msftidy_docs.rb
target = ENV.fetch('MSFTIDY_TARGET', 'all')
unless %w[all modules docs].include?(target)
  puts "[!] Invalid MSFTIDY_TARGET '#{target}', expected one of: all, modules, docs"
  exit(0x01)
end
check_modules = %w[all modules].include?(target)
check_docs = %w[all docs].include?(target)

# Who called us? If it's a post-merge check things operate a little
# differently.
puts "[*] Running msftidy.rb in #{$0} mode"

case $0
when /post-merge/
  base_caller = :post_merge
when /pre-commit/
  base_caller = :pre_commit
else
  base_caller = :msftidy
end

if base_caller == :post_merge
  changed_files = run('git diff --name-only HEAD^ HEAD')
  # Docs are only checked when newly added, existing docs still have a lot
  # of pre-existing msftidy_docs.rb violations that are being cleaned up separately
  added_files = run('git diff --name-only --diff-filter=A HEAD^ HEAD')
else
  changed_files = run('git diff --cached --name-only')
  added_files = run('git diff --cached --name-only --diff-filter=A')
end

changed_files.each_line do |fname|
  fname.strip!
  next unless File.exist?(fname)
  next unless File.file?(fname)
  next unless fname =~ /^modules.+\.rb/
  files_to_check << fname
end

added_files.each_line do |fname|
  fname.strip!
  next unless File.exist?(fname)
  next unless File.file?(fname)
  # msftidy_docs.rb only understands module docs (it looks for the matching
  # module), so other docs such as documentation/cli/ are not checked
  next unless fname =~ /^documentation\/modules\/.+\.md$/
  doc_files_to_check << fname
end

if !check_modules
  puts "--- Skipping Metasploit modules (MSFTIDY_TARGET=#{target}) ---"
elsif files_to_check.empty?
  puts "--- No Metasploit modules to check ---"
else
  puts "--- Checking new and changed module syntax with tools/dev/msftidy.rb ---"

  command = %w[bundle exec ruby ./tools/dev/msftidy.rb] + files_to_check
  msftidy_output, status = ::Open3.capture2(*command)
  valid = false unless status.success?
  puts "#{fname} - msftidy check passed" if msftidy_output.empty?
  msftidy_output.each_line do |line|
    puts line
  end

  puts "-" * 72
end

docs_valid = true # Presume validity

if !check_docs
  puts "--- Skipping documentation (MSFTIDY_TARGET=#{target}) ---"
elsif doc_files_to_check.empty?
  puts "--- No new documentation to check ---"
else
  puts "--- Checking new documentation with tools/dev/msftidy_docs.rb ---"

  command = %w[bundle exec ruby ./tools/dev/msftidy_docs.rb] + doc_files_to_check
  msftidy_docs_output, status = ::Open3.capture2(*command)
  docs_valid = false unless status.success?
  puts "msftidy_docs check passed" if msftidy_docs_output.empty?
  msftidy_docs_output.each_line do |line|
    puts line
  end

  puts "-" * 72
end

unless valid && docs_valid
  if base_caller == :post_merge
    puts merge_error_message unless valid
    puts docs_merge_error_message unless docs_valid
    exit(0x10)
  else
    puts "[!] msftidy.rb objected, aborting commit" unless valid
    puts "[!] msftidy_docs.rb objected, aborting commit" unless docs_valid
    puts "[!] To bypass this check use: git commit --no-verify"
    puts "-" * 72
    exit(0x01)
  end

end
