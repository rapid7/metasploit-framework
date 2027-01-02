# -*- coding: binary -*-


module Msf::Post::Unix

  #
  # @return [Boolean] true if session is running as uid=0
  #
  def is_root?
    (cmd_exec('id -u').to_s.gsub(/[^\d]/, '') == '0')
  end

  #
  # Gets the pid of the current session
  # @return [String]
  #
  def get_session_pid
    cmd_exec("echo $PPID").to_s
  end

  #
  # Returns an array of hashes each representing a user
  # Keys are name, uid, gid, info, dir and shell
  #
  def get_users
    users = []
    etc_passwd = nil
    [
      "/etc/passwd",
      "/etc/security/passwd",
      "/etc/master.passwd",
    ].each { |f|
      if file_exist?(f)
        etc_passwd = f
        break
      end
    }
    return users unless etc_passwd

    content = read_file(etc_passwd)
    return users unless content

    content.split("\n").each do |l|
      next if l.strip.empty? || l.start_with?('#')

      entry = {}
      user_field = l.split(':')
      entry[:name] = user_field[0]
      entry[:uid] = user_field[2]
      entry[:gid] = user_field[3]
      entry[:info] = user_field[4]
      entry[:dir] = user_field[5]
      entry[:shell] = user_field[6]
      users << entry
    end
    users
  end

  #
  # Returns an array of hashes each hash representing a user group
  # Keys are name, gid and users
  #
  def get_groups
    groups = []
    group = '/etc/group'
    if file_exist?(group)
      content = read_file(group)
      return groups unless content

      content.split("\n").each do |l|
        next if l.strip.empty? || l.start_with?('#')

        entry = {}
        user_field = l.split(':')
        entry[:name] = user_field[0]
        entry[:gid] = user_field[2]
        entry[:users] = user_field[3]
        groups << entry
      end
    end
    groups
  end

  #
  # Enumerates the user directories in /Users or /home
  #
  def enum_user_directories
    user_dirs = []

    # get all user directories from /etc/passwd
    passwd = '/etc/passwd'
    if file_exist?(passwd)
      read_file(passwd).to_s.each_line do |passwd_line|
        home_dir = passwd_line.split(':')[5]
        user_dirs << home_dir unless home_dir.nil? || home_dir.strip.empty?
      end
    end

    # also list other common places for home directories in the event that
    # the users aren't in /etc/passwd (LDAP, for example)
    base_dir = session.platform == 'osx' ? '/Users' : '/home'
    if directory?(base_dir)
      cmd_exec("ls #{base_dir}").to_s.each_line do |l|
        name = l.chomp
        user_dirs << "#{base_dir}/#{name}" unless name.empty?
      end
    end

    user_dirs.flatten!
    user_dirs.compact!
    user_dirs.sort!
    user_dirs.uniq!
    user_dirs
  end

  #
  # It returns the username of the current user
  # @return [String, nil] with username
  #
  def whoami
    shellpid = get_session_pid.to_s.strip
    status = shellpid.empty? ? nil : read_file("/proc/#{shellpid}/status")
    if status
      status.each_line do |line|
        split = line.split(':')
        next unless split[0] == 'Uid'

        uid_fields = split[1].to_s.split
        uid = uid_fields[1] || uid_fields[0]
        next unless uid&.match?(/\A\d+\z/)

        passwd = read_file('/etc/passwd')
        if passwd
          passwd.each_line do |passwd_line|
            parts = passwd_line.split(':')
            return parts[0].to_s if parts[2].to_s == uid
          end
        end
      end
    end

    %w[id\ -un whoami].each do |cmd|
      output, success = cmd_exec_with_result(cmd)
      user = output.to_s.strip
      return user if success && !user.empty?
    end

    nil
  end
end
