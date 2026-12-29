# -*- coding: binary -*-

module Msf::Post::Process

  include Msf::Post::File

  def initialize(info = {})
    super(update_info(
      info,
      'Compat' => { 'Meterpreter' => { 'Commands' => %w{
        stdapi_sys_process_get_processes
        stdapi_sys_process_kill
      } } }
    ))
  end

  #
  # Gets the `pid`(s) of a specified program
  #
  def pidof(program)
    pids = []
    get_processes.each do |p|
       pids << p["pid"] if p['name'] =~ /(^|[\\\/])#{::Regexp.escape(program)}$/
    end
    pids
  end

  #
  # Checks if the remote system has a process with ID +pid+
  #
  def has_pid?(pid)
    pid_list = get_processes.collect { |e| e['pid'] }
    pid_list.include?(pid)
  end

  #
  # Gets the `pid` and `name` of the processes on the remote system
  #
  def get_processes
    if session.type == 'meterpreter'
      meterpreter_get_processes
    elsif session.type == 'powershell'
      shell_get_processes
    else
      shell_get_processes
    end
  end

  #
  # Forcefully terminate process with ID `pid` on the remote system
  #
  # @return [Boolean] True upon success
  #
  def kill_process(pid)
    if session.type == 'meterpreter' && session.commands.include?(Rex::Post::Meterpreter::Extensions::Stdapi::COMMAND_ID_STDAPI_SYS_PROCESS_KILL)
      session.sys.process.kill(pid)
      return true
    end

    if session.platform == 'windows'
      return !cmd_exec("taskkill /F /PID #{pid}").to_s.starts_with?('ERROR')
    end

    cmd_exec("kill -9 #{pid} && echo true").to_s.include?('true')
  rescue Rex::Post::Meterpreter::RequestError
    false
  end

  def meterpreter_get_processes
    begin
      return session.sys.process.get_processes.map { |p| p.slice('name', 'pid') }
    rescue Rex::Post::Meterpreter::RequestError
      shell_get_processes
    end
  end

  def shell_get_processes
    processes = []
    if session.platform == 'windows'
      tasklist = cmd_exec('tasklist').to_s.split("\n")
      tasklist.each do |line|
        next unless line =~ /\A(.+?)\s+(\d+)\s+(?:\S+\s+)?\d+\s+[\d.,]+\s+\S+\s*\z/

        processes.push({ 'name' => Regexp.last_match(1).strip, 'pid' => Regexp.last_match(2).to_i })
      end
      # adding manually because this is common for all windows I think and splitting for this was causing problem for other processes.
      processes.prepend({ 'name' => '[System Process]', 'pid' => 0 })
    else
      if command_exists?('ps')
        ps_aux = cmd_exec('ps aux').to_s.split("\n")
        ps_aux.drop(1).each do |line|
          properties = line.split
          next if properties.length < 11 || properties[1] !~ /\A\d+\z/

          processes.push({
            'name' => properties[10].gsub(/\[|\]/, ''),
            'pid' => properties[1].to_i
          })
        end
      end

      if processes.empty? && directory?('/proc')
        dir('/proc/').each do |elem|
          entry = elem.to_s.strip
          next unless entry.match?(/\A\d+\z/)

          status = read_file("/proc/#{entry}/status") # will return nil if the process `entry` PID vanished
          next unless status

          name = status[/^Name:\s*(.+)$/i, 1]&.strip || status.split(/\n|\t/)[1]
          next unless name

          processes.push({ 'pid' => entry.to_i, 'name' => name })
        end
      elsif processes.empty? && !command_exists?('ps')
        raise "Can't enumerate processes because `ps' command and `/proc' directory doesn't exist."
      end
    end
    processes
  end

end
