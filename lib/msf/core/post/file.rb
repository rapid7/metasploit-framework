# -*- coding: binary -*-

require 'shellwords'
require 'rex/post/meterpreter/extensions/stdapi/command_ids'
require 'rex/post/file_stat'

module Msf::Post::File
  include Msf::Post::Common

  def initialize(info = {})
    super(
      update_info(
        info,
        'Compat' => {
          'Meterpreter' => {
            'Commands' => %w[
              core_channel_eof
              core_channel_open
              core_channel_read
              core_channel_write
              stdapi_fs_chdir
              stdapi_fs_chmod
              stdapi_fs_delete_dir
              stdapi_fs_delete_file
              stdapi_fs_file_expand_path
              stdapi_fs_file_move
              stdapi_fs_getwd
              stdapi_fs_ls
              stdapi_fs_mkdir
              stdapi_fs_separator
              stdapi_fs_stat
            ]
          }
        }
      )
      )
  end

  #
  # Change directory in the remote session to +path+, which may be relative or
  # absolute.
  #
  # @return [void]
  def cd(path)
    e_path = begin
      expand_path(path)
    rescue StandardError
      path
    end
    if session.type == 'meterpreter'
      session.fs.dir.chdir(e_path)
    elsif session.type == 'powershell'
      cmd_exec("Set-Location -LiteralPath #{_powershell_literal(e_path)};[System.IO.Directory]::SetCurrentDirectory($(Get-Location))")
    elsif session.platform == 'windows'
      session.shell_command_token("cd #{_windows_shell_command_path(e_path)}")
    else
      session.shell_command_token("cd #{Shellwords.escape(_unix_command_path(e_path))}")
    end
    nil
  end

  #
  # Returns the current working directory in the remote session
  #
  # @note This may be inaccurate on shell sessions running on Windows before
  #   XP/2k3
  #
  # @return [String]
  def pwd
    if session.type == 'meterpreter'
      return session.fs.dir.getwd
    elsif session.type == 'powershell'
      return cmd_exec('(Get-Location).Path').strip
    elsif session.platform == 'windows'
      return session.shell_command_token('echo %CD%').to_s.strip
    # XXX: %CD% only exists on XP and newer, figure something out for NT4
    # and 2k
    elsif command_exists?('pwd')
      return session.shell_command_token('pwd').to_s.strip
    else
      # Result on systems without pwd command
      return session.shell_command_token('echo $PWD').to_s.strip
    end
  end

  # Returns a list of the contents of the specified directory
  # @param directory [String] the directory to list
  # @return [Array] the contents of the directory
  def dir(directory)
    if session.type == 'meterpreter'
      return session.fs.dir.entries(directory)
    end

    if session.type == 'powershell'
      return cmd_exec("Get-ChildItem -LiteralPath #{_powershell_literal(directory)} -Name").split(/[\r\n]+/)
    end

    if session.platform == 'windows'
      return session.shell_command_token("dir /b #{_windows_shell_command_path(directory)}")&.split(/[\r\n]+/)
    end

    if command_exists?('ls')
      return session.shell_command_token("ls #{Shellwords.escape(_unix_command_path(directory))}").split(/[\r\n]+/)
    end

    # Result on systems without ls command
    if directory[-1] != '/'
      directory += '/'
    end
    result = []
    data = session.shell_command_token("for fn in #{Shellwords.escape(directory)}*; do printf '%s\n' \"$fn\"; done")
    parts = data.split("\n")
    parts.each do |line|
      line = line.split('/')[-1]
      result.insert(-1, line)
    end

    result
  end

  alias ls dir

  # create and mark directory for cleanup
  def mkdir(path, cleanup: true)
    result = nil
    vprint_status("Creating directory #{path}")
    if session.type == 'meterpreter'
      # behave like mkdir -p and don't throw an error if the directory exists
      result = session.fs.dir.mkdir(path) unless directory?(path)
    elsif session.type == 'powershell'
      result = cmd_exec("New-Item #{_powershell_literal(path)} -itemtype directory")
    elsif session.platform == 'windows'
      result = cmd_exec("mkdir #{_windows_shell_command_path(path)}")
    else
      result = cmd_exec("mkdir -p #{Shellwords.escape(_unix_command_path(path))}")
    end
    vprint_status("#{path} created")
    register_dir_for_cleanup(path) if cleanup
    result
  end

  #
  # See if +path+ exists on the remote system and is a directory
  #
  # @param path [String] Remote filename to check
  def directory?(path)
    if session.type == 'meterpreter'
      stat = begin
        session.fs.file.stat(path)
      rescue StandardError
        nil
      end
      return false unless stat

      return stat.directory?
    elsif session.type == 'powershell'
      return cmd_exec("Test-Path -LiteralPath #{_powershell_literal(path)} -PathType Container").include?('True')
    else
      if session.platform == 'windows'
        f = cmd_exec("cmd.exe /C IF exist #{_windows_shell_command_path("#{path}\\*")} ( echo true )")
      else
        f = session.shell_command_token("test -d #{Shellwords.escape(path)} && echo true")
      end
      return false if f.nil? || f.empty?
      return false unless f =~ /true/

      true
    end
  end

  #
  # Expand any environment variables to return the full path specified by +path+.
  #
  # @return [String]
  def expand_path(path)
    if session.type == 'meterpreter'
      return session.fs.file.expand_path(path)
    elsif session.type == 'powershell'
      return cmd_exec("[Environment]::ExpandEnvironmentVariables(#{_powershell_literal(path)})")
    elsif session.platform == 'windows'
      environment = {}
      # ProgramFiles(x86) is a standard name. Keep parentheses out of the
      # general selector because names enter cmd.exe.
      variable_pattern = /%(ProgramFiles\(x86\)|[A-Za-z_][A-Za-z0-9_]*)%/
      return path.to_s.gsub(variable_pattern) do
        variable = Regexp.last_match(1)
        environment[variable] ||= cmd_exec("echo %#{variable}%")
      end
    else
      expanded_path = path.to_s

      # Expand only recognized tilde and environment-variable forms. Passing the
      # whole path to the shell would also evaluate substitutions and operators.
      if (match = expanded_path.match(%r{\A~([A-Za-z0-9_.-]*)(?=/|\z)}))
        home = cmd_exec("printf '%s' #{match[0]}")
        expanded_path = "#{home}#{expanded_path[match[0].length..]}"
      end

      environment = {}
      return expanded_path.gsub(/\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))/) do
        variable = Regexp.last_match(1) || Regexp.last_match(2)
        environment[variable] ||= cmd_exec("printf '%s' \"${#{variable}-}\"")
      end
    end
  end

  #
  # See if +path+ exists on the remote system and is a regular file
  #
  # @param path [String] Remote filename to check
  def file?(path)
    return false if path.nil?

    if session.type == 'meterpreter'
      stat = begin
        session.fs.file.stat(path)
      rescue StandardError
        nil
      end
      return false unless stat

      return stat.file?
    elsif session.type == 'powershell'
      return cmd_exec("[System.IO.File]::Exists(#{_powershell_literal(path)})")&.include?('True')
    else
      if session.platform == 'windows'
        f = cmd_exec("cmd.exe /C IF exist #{_windows_shell_command_path(path)} ( echo true )")
        if f =~ /true/
          f = cmd_exec("cmd.exe /C IF exist #{_windows_shell_command_path("#{path}\\\\")} ( echo false ) ELSE ( echo true )")
        end
      else
        f = session.shell_command_token("test -f #{Shellwords.escape(path)} && echo true")
      end
      return false if f.nil? || f.empty?
      return false unless f =~ /true/

      true
    end
  end

  alias file_exist? file?

  #
  # See if +path+ on the remote system is a setuid file
  #
  # @param path [String] Remote filename to check
  def setuid?(path)
    stat = stat(path)
    stat.setuid?
  end

  #
  # See if +path+ on the remote system exists and is executable
  #
  # @param path [String] Remote path to check
  #
  # @return [Boolean] true if +path+ exists and is executable
  #
  def executable?(path)
    raise "`executable?' method does not support Windows systems" if session.platform == 'windows'

    cmd_exec("test -x #{Shellwords.escape(path)} && echo true").to_s.include? 'true'
  end

  #
  # See if +path+ on the remote system exists and is writable
  #
  # @param path [String] Remote path to check
  #
  # @return [Boolean] true if +path+ exists and is writable
  #
  def writable?(path)
    if session.type == 'powershell'
      return _writable_powershell?(path)
    end

    if session.platform == 'windows'
      if session.type == 'meterpreter'
        return _writable_windows_meterpreter?(path)
      end

      return _writable_windows_shell?(path)
    end

    _writable_unix?(path)
  end

  #
  # See if +path+ on the remote system exists and is immutable
  #
  # @param path [String] Remote path to check
  #
  # @return [Boolean] true if +path+ exists and is immutable
  #
  def immutable?(path)
    raise "`immutable?' method does not support Windows systems" if session.platform == 'windows'

    attributes(path).include?('Immutable')
  end

  #
  # See if +path+ on the remote system exists and is readable
  #
  # @param path [String] Remote path to check
  #
  # @return [Boolean] true if +path+ exists and is readable
  #
  def readable?(path)
    verification_token = Rex::Text.rand_text_alpha(8)
    return false unless exists?(path)

    if session.type == 'powershell'
      if directory?(path)
        return cmd_exec("[System.IO.Directory]::GetFiles(#{_powershell_literal(path)}); if($?) {echo #{verification_token}}").include?(verification_token)
      else
        return cmd_exec("[System.IO.File]::OpenRead(#{_powershell_literal(path)});if($?){echo\
          #{verification_token}}").include?(verification_token)
      end
    end

    raise "`readable?' method does not support Windows systems" if session.platform == 'windows'

    cmd_exec("test -r #{Shellwords.escape(path)} && echo #{verification_token}").to_s.include?(verification_token)
  end

  #
  # Check for existence of +path+ on the remote file system
  #
  # @param path [String] Remote filename to check
  def exist?(path)
    if session.type == 'meterpreter'
      stat = begin
        session.fs.file.stat(path)
      rescue StandardError
        nil
      end
      return !!stat
    elsif session.type == 'powershell'
      return cmd_exec("Test-Path -LiteralPath #{_powershell_literal(path)}")&.include?('True')
    else
      if session.platform == 'windows'
        f = cmd_exec("cmd.exe /C IF exist #{_windows_shell_command_path(path)} ( echo true )")
      elsif session.platform == 'solaris'
        escaped_path = Shellwords.escape(path)
        f = cmd_exec("(test -f #{escaped_path} || test -d #{escaped_path} || test -c #{escaped_path} || test -b #{escaped_path} || test -p #{escaped_path} || (test ! -h #{escaped_path} && ls -d -- #{escaped_path} >/dev/null 2>&1)) && echo true")
      else
        f = cmd_exec("test -e #{Shellwords.escape(path)} && echo true")
      end
      return false if f.nil? || f.empty?
      return false unless f =~ /true/

      true
    end
  end

  alias exists? exist?

  #
  # Retrieve file attributes for +path+ on the remote system
  #
  # @param path [String] Remote filename to check
  def attributes(path)
    raise "`attributes' method does not support Windows systems" if session.platform == 'windows'

    command_path = _unix_command_path(path)
    cmd_exec("lsattr -l #{Shellwords.escape(command_path)}").to_s.scan(/^#{Regexp.escape(command_path)}\s+(.+)$/).flatten.first.to_s.split(', ')
  end

  #
  # Writes a given string to a given local file
  #
  # @param local_file_name [String]
  # @param data [String]
  # @return [void]
  def file_local_write(local_file_name, data)
    fname = Rex::FileUtils.clean_path(local_file_name)
    unless ::File.exist?(fname)
      ::FileUtils.touch(fname)
    end
    output = ::File.open(fname, 'a')
    data.each_line do |d|
      output.puts(d)
    end
    output.close
  end

  #
  # Returns a MD5 checksum of a given remote file
  #
  # @note For shell sessions,
  #       this method downloads the file from the remote host
  #       unless a hashing utility for use on the remote host is specified.
  #
  # @param file_name [String] Remote file name
  # @option util [String] Remote file hashing utility
  # @return [String] Hex digest of file contents
  def file_remote_digestmd5(file_name, util: nil)
    if session.type == 'meterpreter'
      begin
        return session.fs.file.md5(file_name)&.unpack('H*').flatten.first
      rescue StandardError => e
        print_error("Exception while running #{__method__}: #{e}")
        return nil
      end
    end

    # Note: This will fail on files larger than 2GB
    if session.type == 'powershell'
      data = cmd_exec("$md5 = New-Object -TypeName System.Security.Cryptography.MD5CryptoServiceProvider; [System.BitConverter]::ToString($md5.ComputeHash([System.IO.File]::ReadAllBytes(#{_powershell_literal(file_name)})))")
      return unless data

      chksum = data.scan(/^([A-F0-9-]+)$/).flatten.first
      return chksum&.gsub('-', '')&.downcase
    end

    case util
    when 'md5'
      command = session.platform == 'windows' ? "md5 -q #{_windows_shell_command_path(file_name)}" : "md5 -q < #{Shellwords.escape(file_name)}"
      chksum = session.shell_command_token(command)&.strip
    when 'md5sum'
      command = session.platform == 'windows' ? "md5sum #{_windows_shell_command_path(file_name)}" : "md5sum < #{Shellwords.escape(file_name)}"
      chksum = session.shell_command_token(command)&.strip.split.first
    when 'certutil'
      command = session.platform == 'windows' ? "certutil -hashfile #{_windows_shell_command_path(file_name)} MD5" : "certutil -hashfile #{Shellwords.escape(_unix_command_path(file_name))} MD5"
      data = session.shell_command_token(command)
      return unless data
      chksum = data.scan(/^([a-f0-9 ]{47})\r?\n/).flatten.first&.gsub(/\s*/, '')
    else
      data = read_file(file_name)
      return unless data
      chksum = Digest::MD5.hexdigest(data)
    end

    return unless chksum =~ /\A[a-f0-9]{32}\z/

    chksum
  end

  #
  # Returns a SHA1 checksum of a given remote file
  #
  # @note For shell sessions,
  #       this method downloads the file from the remote host
  #       unless a hashing utility for use on the remote host is specified.
  #
  # @param file_name [String] Remote file name
  # @option util [String] Remote file hashing utility
  # @return [String] Hex digest of file contents
  def file_remote_digestsha1(file_name, util: nil)
    if session.type == 'meterpreter'
      begin
        return session.fs.file.sha1(file_name)&.unpack('H*').flatten.first
      rescue StandardError => e
        print_error("Exception while running #{__method__}: #{e}")
        return nil
      end
    end

    # Note: This will fail on files larger than 2GB
    if session.type == 'powershell'
      data = cmd_exec("$sha1 = New-Object -TypeName System.Security.Cryptography.SHA1CryptoServiceProvider; [System.BitConverter]::ToString($sha1.ComputeHash([System.IO.File]::ReadAllBytes(#{_powershell_literal(file_name)})))")
      return unless data
      chksum = data.scan(/^([A-F0-9-]+)$/).flatten.first
      return chksum&.gsub('-', '')&.downcase
    end

    case util
    when 'sha1'
      command = session.platform == 'windows' ? "sha1 -q #{_windows_shell_command_path(file_name)}" : "sha1 -q < #{Shellwords.escape(file_name)}"
      chksum = session.shell_command_token(command)&.strip
    when 'sha1sum'
      command = session.platform == 'windows' ? "sha1sum #{_windows_shell_command_path(file_name)}" : "sha1sum < #{Shellwords.escape(file_name)}"
      chksum = session.shell_command_token(command)&.strip.split.first
    when 'certutil'
      command = session.platform == 'windows' ? "certutil -hashfile #{_windows_shell_command_path(file_name)} SHA1" : "certutil -hashfile #{Shellwords.escape(_unix_command_path(file_name))} SHA1"
      data = session.shell_command_token(command)
      return unless data
      chksum = data.scan(/^([a-f0-9 ]{59})\r?\n/).flatten.first&.gsub(/\s*/, '')
    else
      data = read_file(file_name)
      return unless data
      chksum = Digest::SHA1.hexdigest(data)
    end

    return unless chksum =~ /\A[a-f0-9]{40}\z/

    chksum
  end

  #
  # Returns a SHA2 checksum of a given remote file
  #
  # @note THIS DOWNLOADS THE FILE
  # @param file_name [String] Remote file name
  # @return [String] Hex digest of file contents
  def file_remote_digestsha2(file_name)
    data = read_file(file_name)
    chksum = nil
    if data
      chksum = Digest::SHA256.hexdigest(data)
    end
    return chksum
  end

  #
  # Platform-agnostic file read.  Returns contents of remote file +file_name+
  # as a String.
  #
  # @param file_name [String] Remote file name to read
  # @return [String] Contents of the file
  #
  # @return [Array] of strings(lines)
  #
  def read_file(file_name)
    if session.type == 'meterpreter'
      return _read_file_meterpreter(file_name)
    end

    return unless %w[shell powershell].include?(session.type)

    if session.type == 'powershell'
      return _read_file_powershell(file_name)
    end

    if session.platform == 'windows'
      return session.shell_command_token("type #{_windows_shell_command_path(file_name)}")
    end

    return nil unless readable?(file_name)

    if command_exists?('cat')
      return session.shell_command_token("cat < #{Shellwords.escape(file_name)}")
    end

    # Result on systems without cat command
    session.shell_command_token("while read line; do echo $line; done < #{Shellwords.escape(file_name)}")
  end

  # Platform-agnostic file write. Writes given object content to a remote file.
  #
  # @param file_name [String] Remote file name to write
  # @param data [String] Contents to put in the file
  # @return bool
  def write_file(file_name, data)
    if session.type == 'meterpreter'
      return _write_file_meterpreter(file_name, data)
    elsif session.type == 'powershell'
      return _write_file_powershell(file_name, data)
    elsif session.respond_to? :shell_command_token
      if session.platform == 'windows'
        if _can_echo?(data)
          return _win_ansi_write_file(file_name, data)
        else
          return _win_bin_write_file(file_name, data)
        end
      else
        return _write_file_unix_shell(file_name, data)
      end
    else
      return false
    end
  end

  #
  # Platform-agnostic file append. Appends given object content to a remote file.
  #
  # @param file_name [String] Remote file name to write
  # @param data [String] Contents to put in the file
  # @return bool
  def append_file(file_name, data)
    if session.type == 'meterpreter'
      return _write_file_meterpreter(file_name, data, 'ab')
    elsif session.type == 'powershell'
      return _append_file_powershell(file_name, data)
    elsif session.respond_to? :shell_command_token
      if session.platform == 'windows'
        if _can_echo?(data)
          return _win_ansi_append_file(file_name, data)
        else
          return _win_bin_append_file(file_name, data)
        end
      else
        return _append_file_unix_shell(file_name, data)
      end
    end
  end

  #
  # Read a local file +local+ and write it as +remote+ on the remote file
  # system
  #
  # @param remote [String] Destination file name on the remote filesystem
  # @param local [String] Local file whose contents will be uploaded
  # @return (see #write_file)
  def upload_file(remote, local)
    write_file(remote, ::File.read(local, mode: 'rb'))
  end

  #
  # Upload a binary and write it as an executable file +remote+ on the
  # remote filesystem.
  #
  # @param path [String] Path to the destination file on the remote filesystem
  # @param data [String] Data to be uploaded
  def upload_and_chmodx(path, data)
    print_status "Writing '#{path}' (#{data.size} bytes) ..."
    write_file path, data
    chmod(path)
  end

  #
  # Sets the permissions on a remote file
  #
  # @param path [String] Path on the remote filesystem
  # @param mode [Fixnum] Mode as an octal number
  def chmod(path, mode = 0o700)
    if session.platform == 'windows'
      raise "`chmod' method does not support Windows systems"
    end

    if session.type == 'meterpreter' && session.commands.include?(Rex::Post::Meterpreter::Extensions::Stdapi::COMMAND_ID_STDAPI_FS_CHMOD)
      session.fs.file.chmod(path, mode)
    elsif session.type == 'meterpreter'
      create_process('chmod', args: [mode.to_s(8), path])
    else
      cmd_exec("chmod #{mode.to_s(8)} #{Shellwords.escape(_unix_command_path(path))}")
    end
  end

  #
  # Read a local exploit file binary from the data directory
  #
  # @param data_directory [String] Name of data directory within the exploits folder
  # @param file [String] Filename in the data folder to use.
  def exploit_data(data_directory, file)
    file_path = ::File.join(::Msf::Config.data_directory, 'exploits', data_directory, file)
    ::File.binread(file_path)
  end

  #
  # Read a local exploit source file from the external exploits directory
  #
  # @param source_directory [String] Directory in the external/source/exploits directory to use as the source directory.
  # @param file [String] Filename in the source folder to use.
  def exploit_source(source_directory, file)
    file_path = ::File.join( Msf::Config.install_root, 'external', 'source', 'exploits', source_directory, file)
    ::File.read(file_path)
  end

  #
  # Delete remote files
  #
  # @param remote_files [Array<String>] List of remote filenames to
  #   delete
  # @return [void]
  def rm_f(*remote_files)
    remote_files.each do |remote|
      if session.type == 'meterpreter'
        session.fs.file.delete(remote) if file?(remote)
      elsif session.type == 'powershell'
        cmd_exec("[System.IO.File]::Delete(#{_powershell_literal(remote)})") if file?(remote)
      elsif session.platform == 'windows'
        cmd_exec("del /q /f #{_windows_shell_command_path(remote)}")
      else
        cmd_exec("rm -f #{Shellwords.escape(_unix_command_path(remote))}")
      end
    end
  end

  #
  # Delete remote directories
  #
  # @param remote_dirs [Array<String>] List of remote directories to
  #   delete
  # @return [void]
  def rm_rf(*remote_dirs)
    remote_dirs.each do |remote|
      if session.type == 'meterpreter'
        session.fs.dir.rmdir(remote) if exist?(remote)
      elsif session.type == 'powershell'
        cmd_exec("Remove-Item -LiteralPath #{_powershell_literal(remote)} -Force -Recurse")
      elsif session.platform == 'windows'
        cmd_exec("rd /s /q #{_windows_shell_command_path(remote)}")
      else
        cmd_exec("rm -rf #{Shellwords.escape(_unix_command_path(remote))}")
      end
    end
  end
  alias file_rm rm_f
  alias dir_rm rm_rf

  #
  # Renames a remote file. If the new file path is a directory, the file will be
  # moved into that directory with the same name.
  #
  # @param old_file [String] Remote file name to move
  # @param new_file [String] The new name for the remote file
  # @return [Boolean] Return true on success and false on failure
  def rename_file(old_file, new_file)
    verification_token = Rex::Text.rand_text_alphanumeric(8)
    if session.type == 'meterpreter'
      begin
        new_file = new_file + session.fs.file.separator + session.fs.file.basename(old_file) if directory?(new_file)
        return (session.fs.file.mv(old_file, new_file).result == 0)
      rescue Rex::Post::Meterpreter::RequestError => e
        return false
      end
    elsif session.type == 'powershell'
      cmd_exec("Move-Item -LiteralPath #{_powershell_literal(old_file)} -Destination #{_powershell_literal(new_file)} -Force; if($?){echo #{verification_token}}").include?(verification_token)
    elsif session.platform == 'windows'
      return false unless file?(old_file) # adding this because when the old_file is not present it hangs for a while, should be removed after this issue is fixed.

      replace = directory?(new_file) ? '' : '/y '
      cmd_exec("move #{replace}#{_windows_shell_command_path(old_file)} #{_windows_shell_command_path(new_file)} & if not errorlevel 1 echo #{verification_token}").include?(verification_token)
    else
      force = directory?(new_file) ? '' : '-f '
      cmd_exec("mv #{force}#{Shellwords.escape(_unix_command_path(old_file))} #{Shellwords.escape(_unix_command_path(new_file))} && echo #{verification_token}").include?(verification_token)
    end
  end
  alias move_file rename_file
  alias mv_file rename_file

  #
  #
  # Copy a remote file.
  #
  # @param src_file [String] Remote source file name to copy
  # @param dst_file [String] The name for the remote destination file
  # @return [Boolean] Return true on success and false on failure
  def copy_file(src_file, dst_file)
    return false if directory?(dst_file) || directory?(src_file)

    verification_token = Rex::Text.rand_text_alpha_upper(8)
    if session.type == 'meterpreter'
      begin
        return (session.fs.file.cp(src_file, dst_file).result == 0)
      rescue Rex::Post::Meterpreter::RequestError => e # when the source file is not present meterpreter will raise an error
        return false
      end
    elsif session.type == 'powershell'
      cmd_exec("Copy-Item -LiteralPath #{_powershell_literal(src_file)} -Destination #{_powershell_literal(dst_file)}; if($?){echo #{verification_token}}").include?(verification_token)
    elsif session.platform == 'windows'
      cmd_exec("copy /y #{_windows_shell_command_path(src_file)} #{_windows_shell_command_path(dst_file)} & if not errorlevel 1 echo #{verification_token}").include?(verification_token)
    else
      cmd_exec("cp -f #{Shellwords.escape(_unix_command_path(src_file))} #{Shellwords.escape(_unix_command_path(dst_file))} && echo #{verification_token}").include?(verification_token)
    end
  end
  alias cp_file copy_file

  #
  # Find writable directories under +path+ on a Unix system.
  #
  # Uses find's +-writable+ flag which checks effective access for the current user.
  #
  # @param path [String] Absolute base path to search from (default: '/')
  # @param max_depth [Integer] Maximum directory depth to search (0 = base directory only)
  # @param timeout [Integer] Maximum seconds for the remote command to wait (default: 15).
  #   Note: if the command times out, the remote find process may continue
  #   running and tie up the shell channel until it finishes.
  # @return [Array<String>, nil] Array of writable directory paths, or nil on failure
  #
  def find_writable_directories(path: '/', max_depth: 2, timeout: 15)
    raise "`find_writable_directories' method does not support Windows systems" if session.platform == 'windows'

    path = path.to_s
    raise ArgumentError, 'path must be an absolute path' unless path.start_with?('/')

    max_depth = max_depth.to_i
    raise ArgumentError, 'max_depth must not be negative' if max_depth < 0

    timeout = timeout.to_i

    if max_depth > 2
      print_warning("Large max_depth (#{max_depth}) may cause the find command to run for a long time and hang the session")
    end

    exec_timeout = timeout > 0 ? timeout : 15
    find_args = ['-maxdepth', max_depth.to_s, '-type', 'd', '-writable']

    begin
      if session.type == 'meterpreter'
        output = create_process('find', args: [path] + find_args, time_out: exec_timeout)
      else
        escaped_path = Shellwords.escape(path)
        output = cmd_exec("find #{escaped_path} #{find_args.join(' ')}", nil, exec_timeout)
      end
      output.to_s.lines.map(&:strip).select { |p| p.start_with?('/') }
    rescue ::StandardError => e
      elog("Failed to find writable directories in #{path}", error: e)
      print_error("Failed to find writable directories in #{path}")
      nil
    end
  end

  protected

  # Return a literal path argument for a PowerShell script.
  def _powershell_literal(path)
    escaped_path = path.to_s.gsub("'", "''")

    # PowerShell recognizes U+2018 through U+201B as single-quote delimiters.
    ["\u2018", "\u2019", "\u201A", "\u201B"].each do |single_quote|
      single_quote = single_quote.b if escaped_path.encoding == Encoding::BINARY
      escaped_path.gsub!(single_quote) { |quote| quote * 2 }
    end

    "'#{escaped_path}'"
  end

  # Return a literal path argument for cmd.exe. Its encoder rejects line breaks,
  # which cmd.exe evaluates before it applies quoting.
  def _windows_shell_command_path(path)
    escaped_path = session.to_cmd([path.to_s])
    escaped_path == path.to_s ? "\"#{escaped_path}\"" : escaped_path
  end

  # Prefix relative paths beginning with a dash so command-line utilities do not
  # interpret the literal filename as an option.
  def _unix_command_path(path)
    path = path.to_s
    path.start_with?('-') ? "./#{path}" : path
  end

  # Check writability via PowerShell session by attempting to create/open a file.
  #
  # @param path [String] Remote path to check
  # @return [Boolean] true if +path+ is writable
  def _writable_powershell?(path)
    verification_token = Rex::Text.rand_text_alpha_upper(8)
    if directory?(path)
      tmp_file = "#{path}\\#{Rex::Text.rand_text_alpha(8)}.tmp"
      literal_tmp_file = _powershell_literal(tmp_file)
      script = "$f=[System.IO.File]::Create(#{literal_tmp_file});if($?){$f.Close();[System.IO.File]::Delete(#{literal_tmp_file});echo #{verification_token}}"
      return create_process('powershell.exe', args: ['-NoProfile', '-Command', script]).to_s.include?(verification_token)
    end
    return false unless file?(path)

    script = "$a=[System.IO.File]::OpenWrite(#{_powershell_literal(path)});if($?){echo #{verification_token}};$a.Close()"
    create_process('powershell.exe', args: ['-NoProfile', '-Command', script]).to_s.include?(verification_token)
  end

  # Check writability on Windows via Meterpreter by attempting to open a file handle.
  #
  # @param path [String] Remote path to check
  # @return [Boolean] true if +path+ is writable
  def _writable_windows_meterpreter?(path)
    if directory?(path)
      tmp_file = "#{path}\\#{Rex::Text.rand_text_alpha(8)}.tmp"
      begin
        fd = session.fs.file.new(tmp_file, 'wb')
        fd.close
        session.fs.file.rm(tmp_file)
        return true
      rescue ::Rex::Post::Meterpreter::RequestError
        return false
      end
    end
    return false unless file?(path)

    begin
      fd = session.fs.file.new(path, 'wb')
      fd.close
      true
    rescue ::Rex::Post::Meterpreter::RequestError
      false
    end
  end

  # Check writability on Windows via a shell session using cmd.exe redirects.
  #
  # @param path [String] Remote path to check
  # @return [Boolean] true if +path+ is writable
  def _writable_windows_shell?(path)
    verification_token = Rex::Text.rand_text_alpha_upper(8)
    if directory?(path)
      tmp_file = "#{path}\\#{Rex::Text.rand_text_alpha(8)}.tmp"
      escaped_tmp_file = _windows_shell_command_path(tmp_file)
      return create_process('cmd.exe', args: ['/C', "type nul >> #{escaped_tmp_file} 2>nul && del #{escaped_tmp_file} && echo #{verification_token}"]).to_s.include?(verification_token)
    end
    return false unless file?(path)

    create_process('cmd.exe', args: ['/C', "type nul >> #{_windows_shell_command_path(path)} 2>nul && echo #{verification_token}"]).to_s.include?(verification_token)
  end

  # Check writability on Unix using test(1) builtins.
  #
  # @param path [String] Remote path to check
  # @return [Boolean] true if +path+ is writable
  def _writable_unix?(path)
    escaped_path = Shellwords.escape(path)
    command = "(test -w #{escaped_path} || test -O #{escaped_path}) && echo true"
    output = session.type == 'meterpreter' ? create_process('sh', args: ['-c', command]) : cmd_exec(command)
    output.to_s.include?('true')
  end

  def _append_file_powershell(file_name, data)
    _write_file_powershell(file_name, data, true)
  end

  def _write_file_powershell(file_name, data, append = false)
    offset = 0
    chunk_size = 1000
    loop do
      success = _write_file_powershell_fragment(file_name, data, offset, chunk_size, append)
      unless success
        unless offset == 0
          print_warning("Write partially succeeded then failed. May need to manually clean up #{file_name}")
        end
        return false
      end

      # Future writes will then append, regardless of whether this is an append or write operation
      append = true
      offset += chunk_size
      break if offset >= data.length
    end

    true
  end

  def _write_file_powershell_fragment(file_name, data, offset, chunk_size, append = false)
    token = "_#{::Rex::Text.rand_text_alpha(32)}"
    chunk = data[offset..(offset + chunk_size-1)]
    length = chunk.length
    compressed_chunk = Rex::Text.gzip(chunk)
    encoded_chunk = Base64.strict_encode64(compressed_chunk)
    if append
      file_mode = 'Append'
    else
      file_mode = 'Create'
    end
    literal_file_name = _powershell_literal(file_name)
    pwsh_code = <<~PSH
      try {
      $encoded='#{encoded_chunk}';
      $gzip_bytes=[System.Convert]::FromBase64String($encoded);
      $mstream = New-Object System.IO.MemoryStream(,$gzip_bytes);
      $gzipstream = New-Object System.IO.Compression.GzipStream $mstream, ([System.IO.Compression.CompressionMode]::Decompress);
      $filestream = [System.IO.File]::Open(#{literal_file_name}, [System.IO.FileMode]::#{file_mode});
      $file_bytes=[System.Byte[]]::CreateInstance([System.Byte],#{length});
      $gzipstream.Read($file_bytes,0,$file_bytes.Length);
      $filestream.Write($file_bytes,0,$file_bytes.Length);
      $filestream.Close();
      $gzipstream.Close();
      echo Done
      } catch {
      echo #{token}
      }
    PSH
    result = cmd_exec(pwsh_code)

    return result.include?(length.to_s) && !result.include?(token) && result.include?('Done')
  end

  def _read_file_powershell(filename)
    data = ''
    offset = 0
    chunk_size = 65536
    loop do
      chunk = _read_file_powershell_fragment(filename, chunk_size, offset)
      break if chunk.nil?

      data << chunk
      offset += chunk_size
      break if chunk.length < chunk_size
    end
    return data
  end

  def _read_file_powershell_fragment(filename, chunk_size, offset = 0)
    literal_filename = _powershell_literal(filename)
    pwsh_code = <<~PSH
      $mstream = New-Object System.IO.MemoryStream;
      $gzipstream = New-Object System.IO.Compression.GZipStream($mstream, [System.IO.Compression.CompressionMode]::Compress);
      $get_bytes = [System.IO.File]::ReadAllBytes(#{literal_filename})[#{offset}..#{offset + chunk_size - 1}];
      $gzipstream.Write($get_bytes, 0, $get_bytes.Length);
      $gzipstream.Close();
      [System.Convert]::ToBase64String($mstream.ToArray());
    PSH
    b64_data = cmd_exec(pwsh_code)
    return nil if b64_data.empty?

    uncompressed_fragment = Zlib::GzipReader.new(StringIO.new(Base64.decode64(b64_data))).read
    return uncompressed_fragment
  end

protected

  # Checks to see if there are non-printable characters in a given string
  #
  # @param data [String] String to check for non-printable characters
  # @return bool
  def _can_echo?(data)
    # Ensure all bytes are between ascii 0x20 to 0x7e (ie. [[:print]]), excluding quotes etc
    data.bytes.all? do|b|
      (b >= 0x20 && b <= 0x7e) &&
        b != '"'.ord &&
        b != '%'.ord &&
        b != '$'.ord
    end
  end

  #
  # Meterpreter-specific file write. Returns true on success
  #
  def _write_file_meterpreter(file_name, data, mode = 'wb')
    fd = session.fs.file.new(file_name, mode)
    fd.write(data)
    fd.close
    return true
  rescue ::Rex::Post::Meterpreter::RequestError => e
    return false
  end

  # Meterpreter-specific file read.  Returns contents of remote file
  # +file_name+ as a String or nil if there was an error
  #
  # You should never call this method directly.  Instead, call {#read_file}
  # which will call this if it is appropriate for the given session.
  #
  # @return [String]
  def _read_file_meterpreter(file_name)
    fd = session.fs.file.new(file_name, 'rb')

    data = ''.b
    loop do
      chunk = fd.read
      break if chunk.nil? || chunk.empty?

      data << chunk
    end

    data
  rescue EOFError
    data
  rescue ::Rex::Post::Meterpreter::RequestError => e
    print_error("Failed to open file: #{file_name}: #{e}")
    return nil
  ensure
    fd.close if fd
  end

  # Windows ANSI file write for shell sessions. Writes given object content to a remote file.
  #
  # NOTE: *This is not binary-safe on Windows shell sessions!*
  #
  # @param file_name [String] Remote file name to write
  # @param data [String] Contents to put in the file
  # @param chunk_size [int] max size for the data chunk to write at a time
  # @return [void]
  def _win_ansi_write_file(file_name, data, chunk_size = 5000)
    start_index = 0
    write_length = [chunk_size, data.length].min
    success = _shell_command_with_success_code("echo | set /p x=\"#{data[0, write_length]}\"> #{_windows_shell_command_path(file_name)}")
    return false unless success
    if data.length > write_length
      # just use append to finish the rest
      return _win_ansi_append_file(file_name, data[write_length, data.length], chunk_size)
    end

    true
  end

  # Windows ansi file append for shell sessions. Writes given object content to a remote file.
  #
  # NOTE: *This is not binary-safe on Windows shell sessions!*
  #
  # @param file_name [String] Remote file name to write
  # @param data [String] Contents to put in the file
  # @param chunk_size [int] max size for the data chunk to write at a time
  # @return [void]
  def _win_ansi_append_file(file_name, data, chunk_size = 5000)
    start_index = 0
    write_length = [chunk_size, data.length].min
    while start_index < data.length
      begin
        success = _shell_command_with_success_code("echo | set /p x=\"#{data[start_index, write_length]}\">> #{_windows_shell_command_path(file_name)}")
        unless success
          print_warning("Write partially succeeded then failed. May need to manually clean up #{file_name}") unless start_index == 0
          return false
        end
        start_index += write_length
        write_length = [chunk_size, data.length - start_index].min
      rescue ::Exception => e
        print_error("Exception while running #{__method__}: #{e}")
        print_warning("May need to manually clean up #{file_name}") unless start_index == 0
        file_rm(file_name)
        return false
      end
    end

    true
  end

  # Windows binary file write for shell sessions. Writes given object content to a remote file.
  #
  # @param file_name [String] Remote file name to write
  # @param data [String] Contents to put in the file
  # @param chunk_size [int] max size for the data chunk to write at a time
  # @return [void]
  def _win_bin_write_file(file_name, data, chunk_size = 5000)
    b64_data = Base64.strict_encode64(data)
    b64_filename = "#{file_name}.b64"
    begin
      success = _win_ansi_write_file(b64_filename, b64_data, chunk_size)
      return false unless success
      vprint_status("Uploaded Base64-encoded file. Decoding using certutil")
      success = _shell_process_with_success_code('certutil', ['-f', '-decode', b64_filename, file_name])
      return false unless success
    rescue ::Exception => e
      print_error("Exception while running #{__method__}: #{e}")
      return false
    ensure
      file_rm(b64_filename)
    end

    true
  end

  # Windows binary file append for shell sessions. Appends given object content to a remote file.
  #
  # @param file_name [String] Remote file name to write
  # @param data [String] Contents to put in the file
  # @param chunk_size [int] max size for the data chunk to write at a time
  # @return [void]
  def _win_bin_append_file(file_name, data, chunk_size = 5000)
    b64_data = Base64.strict_encode64(data)
    b64_filename = "#{file_name}.b64"
    tmp_filename = "#{file_name}.tmp"
    begin
      success = _win_ansi_write_file(b64_filename, b64_data, chunk_size)
      return false unless success
      vprint_status("Uploaded Base64-encoded file. Decoding using certutil")
      success = _shell_process_with_success_code('certutil', ['-decode', b64_filename, tmp_filename])
      return false unless success
      vprint_status("Certutil succeeded. Appending using copy")
      success = _shell_process_with_success_code('copy', ['/b', "#{file_name}+#{tmp_filename}", file_name])
      return false unless success
    rescue ::Exception => e
      print_error("Exception while running #{__method__}: #{e}")
      return false
    ensure
      file_rm(b64_filename)
      file_rm(tmp_filename)
    end

    true
  end

  #
  # Append +data+ to the remote file +file_name+.
  #
  # You should never call this method directly. Instead, call {#append_file}
  # which will call this method if it is appropriate for the given session.
  #
  # @return [void]
  def _append_file_unix_shell(file_name, data)
    _write_file_unix_shell(file_name, data, true)
  end

  #
  # Write +data+ to the remote file +file_name+.
  #
  # Truncates if +append+ is false, appends otherwise.
  #
  # You should never call this method directly.  Instead, call {#write_file}
  # or {#append_file} which will call this if it is appropriate for the given
  # session.
  #
  # @return [void]
  def _write_file_unix_shell(file_name, data, append = false)
    redirect = (append ? '>>' : '>')

    # Short-circuit an empty string. The : builtin is part of posix
    # standard and should theoretically exist everywhere.
    if data.empty?
      return _shell_command_with_success_code(": #{redirect} #{Shellwords.escape(file_name)}")
    end

    d = data.dup
    d.force_encoding('binary') if d.respond_to? :force_encoding

    chunks = []
    command = nil
    encoding = :hex
    cmd_name = ''

    line_max = _unix_max_line_length
    # Leave plenty of room for the filename we're writing to and the
    # command to echo it out
    line_max -= file_name.length
    line_max -= 64

    # Ordered by descending likeliness to work
    [
      # POSIX standard requires %b which expands octal (but not hex)
      # escapes in the argument. However, some versions (notably
      # FreeBSD) truncate input on nulls, so "printf %b '\0\101'"
      # produces a 0-length string. Some also allow octal escapes
      # without a format string, and do not truncate, so start with
      # that and try %b if it doesn't work. The standalone version seems
      # to be more likely to work than the builtin version, so try it
      # first.
      #
      # Both of these work for sure on Linux and FreeBSD
      { cmd: %q{/usr/bin/printf 'CONTENTS'}, enc: :octal, name: 'printf' },
      { cmd: %q{printf 'CONTENTS'}, enc: :octal, name: 'printf' },
      # Works on Solaris
      { cmd: %q{/usr/bin/printf %b 'CONTENTS'}, enc: :octal, name: 'printf' },
      { cmd: %q{printf %b 'CONTENTS'}, enc: :octal, name: 'printf' },
      # Perl supports both octal and hex escapes, but octal is usually
      # shorter (e.g. 0 becomes \0 instead of \x00)
      { cmd: %q{perl -e 'print("CONTENTS")'}, enc: :octal, name: 'perl' },
      # POSIX awk doesn't have \xNN escapes, use gawk to ensure we're
      # getting the GNU version.
      { cmd: %q^gawk 'BEGIN {ORS="";print "CONTENTS"}' </dev/null^, enc: :hex, name: 'awk' },
      # xxd's -p flag specifies a postscript-style hexdump of unadorned hex
      # digits, e.g. ABCD would be 41424344
      { cmd: %q{echo 'CONTENTS'|xxd -p -r}, enc: :bare_hex, name: 'xxd' },
      # Use echo as a last resort since it frequently doesn't support -e
      # or -n.  bash and zsh's echo builtins are apparently the only ones
      # that support both.  Most others treat all options as just more
      # arguments to print. In particular, the standalone /bin/echo or
      # /usr/bin/echo appear never to have -e so don't bother trying
      # them.
      { cmd: %q{echo -ne 'CONTENTS'}, enc: :hex },
    ].each do |foo|
      # Some versions of printf mangle %.
      test_str = "\0\xff\xfe#{Rex::Text.rand_text_alpha_upper(4)}\x7f%%\r\n"
      # test_str = "\0\xff\xfe"
      case foo[:enc]
      when :hex
        cmd = foo[:cmd].sub('CONTENTS') { Rex::Text.to_hex(test_str) }
      when :octal
        cmd = foo[:cmd].sub('CONTENTS') { Rex::Text.to_octal(test_str) }
      when :bare_hex
        cmd = foo[:cmd].sub('CONTENTS') { Rex::Text.to_hex(test_str, '') }
      end
      a = session.shell_command_token(cmd.to_s)

      if test_str == a
        command = foo[:cmd]
        encoding = foo[:enc]
        cmd_name = foo[:name]
        break
      else
        vprint_status("#{cmd} Failed: #{a.inspect} != #{test_str.inspect}")
      end
    end

    if command.nil?
      raise RuntimeError, "Can't find command on the victim for writing binary data", caller
    end

    # each byte will balloon up to 4 when we encode
    # (A becomes \x41 or \101)
    max = line_max / 4

    i = 0
    while (i < d.length)
      slice = d.slice(i...(i + max))
      case encoding
      when :hex
        chunks << Rex::Text.to_hex(slice)
      when :octal
        chunks << Rex::Text.to_octal(slice)
      when :bare_hex
        chunks << Rex::Text.to_hex(slice, '')
      end
      i += max
    end

    vprint_status("Writing #{d.length} bytes in #{chunks.length} chunks of #{chunks.first.length} bytes (#{encoding}-encoded), using #{cmd_name}")

    # The first command needs to use the provided redirection for either
    # appending or truncating.
    cmd = command.sub('CONTENTS') { chunks.shift }
    succeeded = _shell_command_with_success_code("#{cmd} #{redirect} #{Shellwords.escape(file_name)}")
    return false unless succeeded

    # After creating/truncating or appending with the first command, we
    # need to append from here on out.
    chunks.each do |chunk|
      vprint_status("Next chunk is #{chunk.length} bytes")
      cmd = command.sub('CONTENTS') { chunk }

      succeeded = _shell_command_with_success_code("#{cmd} >> #{Shellwords.escape(file_name)}")
      unless succeeded
        print_warning("Write partially succeeded then failed. May need to manually clean up #{file_name}")
        return false
      end
    end

    true
  end

  def _shell_command_with_success_code(cmd)
    token = "_#{::Rex::Text.rand_text_alpha(32)}"
    result = session.shell_command_token("#{cmd} && echo #{token}")

    return result&.include?(token)
  end

  def _shell_process_with_success_code(executable, args)
    cmd = session.to_cmd([executable] + args)
    token = "_#{::Rex::Text.rand_text_alpha(32)}"
    result = session.shell_command_token("#{cmd} && echo #{token}")

    return result&.include?(token)
  end


  #
  # Calculate the maximum line length for a unix shell.
  #
  # @return [Integer]
  def _unix_max_line_length
    # Based on autoconf's arg_max calculator, see
    # http://www.in-ulm.de/~mascheck/various/argmax/autoconf_check.html
    calc_line_max = 'i=0 max= new= str=abcd; \
      while (test "X"`echo "X$str" 2>/dev/null` = "XX$str") >/dev/null 2>&1 && \
          new=`expr "X$str" : ".*" 2>&1` && \
          test "$i" != 17 && \
          max=$new; do \
        i=`expr $i + 1`; str=$str$str;\
      done; echo $max'
    line_max = session.shell_command_token(calc_line_max).to_i

    # Fall back to a conservative 4k which should work on even the most
    # restrictive of embedded shells.
    line_max = (line_max == 0 ? 4096 : line_max)
    vprint_status("Max line length is #{line_max}")

    line_max
  end

  def stat(filename)
    if session.type == 'meterpreter'
      return session.fs.file.stat(filename)
    else
      raise NotImplementedError if session.platform == 'windows'
      raise "`stat' command doesn't exist on target system" unless command_exists?('stat')

      return FileStat.new(filename, session)
    end
  end

  class FileStat < Rex::Post::FileStat

    attr_accessor :stathash

    def initialize(filename, session)
      command_filename = filename.to_s.start_with?('-') ? "./#{filename}" : filename
      data = session.shell_command_token(
        "stat --format='%d,%i,%h,%u,%g,%t,%s,%B,%o,%X,%Y,%Z,%f' #{Shellwords.escape(command_filename)}"
      ).to_s.chomp

      unless data =~ /(\d+,){12}\w+/
        data = session.shell_command_token(
          "stat -f '%d,%i,%l,%u,%g,%r,%z,%k,%b,%a,%m,%c,%p' #{Shellwords.escape(command_filename)}"
        ).to_s.chomp
      end

      raise "stat command returned an unexpected result: #{data}" unless data =~ /(\d+,){12}\w+/

      data = data.split(',')

      @stathash = {}
      @stathash['st_dev']     = data[0].to_i
      @stathash['st_ino']     = data[1].to_i
      @stathash['st_nlink']   = data[2].to_i
      @stathash['st_uid']     = data[3].to_i
      @stathash['st_gid']     = data[4].to_i
      @stathash['st_rdev']    = data[5].to_i
      @stathash['st_size']    = data[6].to_i
      @stathash['st_blksize'] = data[7].to_i
      @stathash['st_blocks']  = data[8].to_i
      @stathash['st_atime']   = data[9].to_i
      @stathash['st_mtime']   = data[10].to_i
      @stathash['st_ctime']   = data[11].to_i
      @stathash['st_mode']    = data[12].to_i(16)
    end
  end
end
