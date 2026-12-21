require 'monitor'
require 'rex/post/meterpreter/ui/console/meterpreter_alias_configuration'
require 'rex/post/meterpreter/ui/console/meterpreter_alias_dispatcher'

module Msf
  # Loads declarative YAML aliases into Meterpreter consoles.
  class Plugin::MeterpreterAliases < Msf::Plugin
    include Msf::SessionEvent

    Configuration = Rex::Post::Meterpreter::Ui::Console::MeterpreterAliasConfiguration unless const_defined?(:Configuration, false)
    AliasDispatcher = Rex::Post::Meterpreter::Ui::Console::MeterpreterAliasDispatcher unless const_defined?(:AliasDispatcher, false)

    # Manages Meterpreter aliases from the framework console.
    class ConsoleCommandDispatcher
      include Msf::Ui::Console::CommandDispatcher

      attr_writer :plugin

      def name
        'Meterpreter Aliases'
      end

      def commands
        {
          'meterpreter_alias' => 'Create, view, replace, or remove a Meterpreter alias',
          'meterpreter_aliases' => 'List configured Meterpreter YAML aliases',
          'meterpreter_aliases_reload' => 'Reload Meterpreter YAML aliases'
        }
      end

      def cmd_meterpreter_alias(*args)
        return cmd_meterpreter_alias_help if %w[-h --help].include?(args.first)

        @plugin.configure_alias(*args)
      end

      def cmd_meterpreter_alias_help
        print_line('Usage: meterpreter_alias [name]')
        print_line('       meterpreter_alias [-f] [-r] <name> <command or resource path>')
        print_line('       meterpreter_alias -c <name|*>')
        print_line('       meterpreter_alias -e')
        print_line
        print_line('Use -f to replace an alias, -r for a Meterpreter resource file, and -c to remove aliases.')
        print_line('Changes are held in memory until reload. Use -e to edit and reload the active YAML file.')
        true
      end

      def cmd_meterpreter_aliases(*args)
        return cmd_meterpreter_aliases_help if args == ['-h']

        if args.any?
          print_error('Usage: meterpreter_aliases')
          return false
        end

        @plugin.print_configuration
        true
      end

      def cmd_meterpreter_aliases_help
        print_line('Usage: meterpreter_aliases')
        print_line
        print_line('Lists the active Meterpreter alias YAML file and configured aliases.')
        true
      end

      def cmd_meterpreter_aliases_reload(*args)
        return cmd_meterpreter_aliases_reload_help if args == ['-h']

        if args.any?
          print_error('Usage: meterpreter_aliases_reload')
          return false
        end

        @plugin.reload_configuration
      end

      def cmd_meterpreter_aliases_reload_help
        print_line('Usage: meterpreter_aliases_reload')
        print_line
        print_line('Reloads and validates the active Meterpreter alias YAML file.')
        true
      end
    end

    def initialize(framework, opts)
      super
      @configuration_path = ::File.expand_path(opts['Config'] || ::File.join(Msf::Config.data_directory, 'meterpreter_aliases.yml'))
      @state_lock = Monitor.new
      @dispatchers = {}.compare_by_identity
      configuration = load_configuration
      initialized = false
      begin
        @state_lock.synchronize do
          framework.events.add_session_subscriber(self)
          @subscribed = true
          # Take one snapshot after subscribing. From here the open/close
          # events own membership, since close precedes removal from sessions.
          sessions = framework.sessions.values
          sessions.each do |session|
            @dispatchers[session] = nil if meterpreter_session?(session)
          end
          install_configuration(configuration)
          @console_dispatcher = add_console_dispatcher(ConsoleCommandDispatcher)
          @console_dispatcher&.plugin = self
          @active = true
          print_status("Loaded #{@configuration['aliases'].length} Meterpreter aliases from #{@configuration['path']}")
          initialized = true
        end
      ensure
        cleanup unless initialized
      end
    end

    def cleanup
      @state_lock.synchronize do
        @active = false
        framework.events.remove_session_subscriber(self) if @subscribed
        @subscribed = false
        @dispatchers.dup.each_key { |session| detach_session(session) }
        remove_console_dispatcher(@console_dispatcher.name) if @console_dispatcher
        @console_dispatcher = nil
      end
      super
    end

    def name
      'meterpreter_aliases'
    end

    def desc
      'Loads Meterpreter commands from a YAML alias file'
    end

    def on_session_open(session)
      return unless meterpreter_session?(session)

      @state_lock.synchronize { attach_session(session) }
    rescue Configuration::Error => e
      print_error(e.message)
    end

    def on_session_close(session, _reason = '')
      @state_lock.synchronize { detach_session(session) }
    end

    def on_session_fail(_reason = ''); end
    def on_plugin_load; end
    def on_plugin_unload; end

    def reload_configuration
      @state_lock.synchronize do
        return false unless @active

        install_configuration(load_configuration)
        print_status("Reloaded #{@configuration['aliases'].length} Meterpreter aliases from #{@configuration['path']}")
        true
      end
    rescue Configuration::Error => e
      print_error("Meterpreter aliases were not reloaded: #{e.message}")
      false
    end

    def print_configuration
      @state_lock.synchronize do
        return unless @active

        print_status("Meterpreter alias configuration: #{@configuration['path']}")
        @configuration['aliases'].sort.each do |alias_name, definition|
          print_line("#{alias_name} - #{definition['description']}")
        end
      end
    end

    def configure_alias(*args)
      return edit_configuration if args == ['-e']

      @state_lock.synchronize do
        return false unless @active

        if args.empty?
          print_configuration
          return true
        end

        aliases = @configuration['aliases'].dup
        if args.length == 1 && aliases.key?(args.first)
          print_line(YAML.dump(args.first => aliases.fetch(args.first)))
          return true
        end

        if args.first == '-c' && args.length == 2
          alias_name = args.last
          if alias_name == '*'
            aliases.clear
          elsif !aliases.delete(alias_name)
            raise Configuration::Error, "Unknown Meterpreter alias: #{alias_name}"
          end
        else
          force = args.first == '-f' && args.shift
          resource = args.first == '-r' && args.shift
          alias_name = args.shift
          raise Configuration::Error, 'Expected an alias name and value' if alias_name.nil? || args.empty?
          raise Configuration::Error, "Alias '#{alias_name}' already exists; use -f to replace it" if aliases.key?(alias_name) && !force
          raise Configuration::Error, 'Expected one resource path' if resource && args.length != 1

          value = args.length == 1 ? args.first : Shellwords.shelljoin(args)
          aliases[alias_name] = {
            'description' => "Alias for #{value}",
            'platforms' => ['*'],
            resource ? 'resource' : 'command' => value
          }
        end

        replacement = Configuration.normalize(
          document: { 'version' => Configuration::SCHEMA_VERSION, 'aliases' => aliases },
          path: @configuration_path,
          module_validator: method(:supported_module?)
        )
        install_configuration(replacement)
        print_status('Updated Meterpreter aliases')
        true
      end
    rescue Configuration::Error => e
      print_error("Meterpreter aliases were not changed: #{e.message}")
      false
    end

    private

    def load_configuration
      Configuration.load(
        path: @configuration_path,
        module_validator: method(:supported_module?)
      )
    end

    def supported_module?(module_name)
      mod = framework.modules.create(module_name)
      mod && (mod.type == 'post' || (mod.type == 'exploit' && mod.exploit_type == 'local'))
    end

    def edit_configuration
      return false unless @state_lock.synchronize { @active }
      raise Configuration::Error, "Configuration file does not exist: #{@configuration_path}" unless ::File.file?(@configuration_path)

      editor = Shellwords.split(Rex::Compat.getenv('EDITOR') || 'vi')
      raise Configuration::Error, 'Unable to open the configured editor' if editor.empty? || !system(*editor, @configuration_path)

      reload_configuration
    rescue ::ArgumentError => e
      raise Configuration::Error, "Invalid editor command: #{e.message}"
    end

    def meterpreter_session?(session)
      session.type == 'meterpreter' && session.respond_to?(:console) && session.console
    end

    def validate_session_commands!(configuration, session)
      configured = AliasDispatcher.platform_aliases(registry: configuration, platform: session.platform).keys + AliasDispatcher::MANAGEMENT_COMMANDS.keys
      existing = AliasDispatcher.existing_commands(session.console)
      collision = (configured & existing).first
      return unless collision

      raise Configuration::Error,
            "Alias '#{collision}' conflicts with an existing command in session #{session.sid}"
    end

    def attach_session(session)
      return unless @active
      return if @dispatchers[session]

      # Keep rejected sessions eligible for a future corrected configuration.
      @dispatchers[session] = nil
      validate_session_commands!(@configuration, session)
      dispatcher = build_dispatcher(session, @configuration)
      attached = false
      begin
        session.console.dispatcher_stack.unshift(dispatcher)
        @dispatchers[session] = dispatcher
        attached = true
      ensure
        unless attached
          session.console.dispatcher_stack.delete(dispatcher)
          @dispatchers[session] = nil
        end
      end
    end

    def build_dispatcher(session, configuration)
      AliasDispatcher.new(
        session.console,
        registry: configuration,
        reload_callback: method(:reload_configuration),
        active_callback: ->(dispatcher) { @state_lock.synchronize { @active && @dispatchers[session].equal?(dispatcher) } }
      )
    end

    # The caller holds @state_lock. Prepare every dispatcher before changing a
    # console, publish the generation last, and restore the old one on failure.
    def install_configuration(replacement)
      AliasDispatcher.validate_alias_names!(replacement)
      staged = {}.compare_by_identity
      @dispatchers.each_key do |session|
        validate_session_commands!(replacement, session)
        staged[session] = build_dispatcher(session, replacement)
      end

      previous_configuration = @configuration
      previous_dispatchers = @dispatchers
      changes = []
      committed = false
      begin
        staged.each do |session, dispatcher|
          old_dispatcher = previous_dispatchers[session]
          index = old_dispatcher && session.console.dispatcher_stack.index(old_dispatcher)
          changes << [session, index]
          # Extensions can push another dispatcher after the lookup. Use the
          # index only for ordering and remove the old dispatcher by identity.
          stack = session.console.dispatcher_stack
          stack.insert([index || 0, stack.length].min, dispatcher)
          stack.delete(old_dispatcher) if old_dispatcher
        end
        @dispatchers = staged
        @configuration = replacement
        committed = true
      ensure
        unless committed
          changes.reverse_each do |session, index|
            stack = session.console.dispatcher_stack
            old_dispatcher = previous_dispatchers[session]
            stack.delete(staged[session])
            if index && !stack.include?(old_dispatcher)
              stack.insert([index, stack.length].min, old_dispatcher)
            end
          end
          @dispatchers = previous_dispatchers
          @configuration = previous_configuration
        end
      end
    end

    def detach_session(session)
      dispatcher = @dispatchers.delete(session)
      session.console.dispatcher_stack.delete(dispatcher) if dispatcher
    end
  end
end
