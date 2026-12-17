# frozen_string_literal: true

require 'rex/parser/arguments'
require 'rex/post/meterpreter/ui/console/meterpreter_alias_configuration'

module Rex
  module Post
    module Meterpreter
      module Ui
        # Adds declarative YAML aliases to a Meterpreter console.
        class Console::MeterpreterAliasDispatcher
          include Console::CommandDispatcher

          MANAGEMENT_COMMANDS = {
            'aliases' => 'List Meterpreter YAML aliases',
            'aliases_reload' => 'Reload Meterpreter YAML aliases'
          }.freeze

          # Returns definitions eligible for a session platform.
          #
          # @param registry [Hash] Normalized configuration.
          # @param platform [String] Meterpreter platform.
          # @return [Hash] Platform-eligible definitions.
          def self.platform_aliases(registry:, platform:)
            registry['aliases'].select do |_alias_name, definition|
              definition['platforms'].include?(platform) || definition['platforms'].include?('*')
            end
          end

          # Returns command names owned by the console's other dispatchers.
          # Querying the live stack also accounts for extensions loaded later.
          #
          # @param shell [Console] Meterpreter console.
          # @return [Array<String>] Names reserved by other dispatchers.
          def self.existing_commands(shell)
            shell.dispatcher_stack.reject { |dispatcher| dispatcher.is_a?(self) }.flat_map do |dispatcher|
              (dispatcher.commands&.keys || []) + dispatcher.deprecated_commands
            end.uniq
          end

          # Validates the entire generated method namespace before installation.
          #
          # @param registry [Hash] Normalized configuration.
          # @return [void]
          # @raise [Console::MeterpreterAliasConfiguration::Error] On a collision.
          def self.validate_alias_names!(registry)
            generated = registry['aliases'].keys.flat_map { |name| ["cmd_#{name}", "cmd_#{name}_help", "cmd_#{name}_tabs"] }
            reserved = instance_methods.map(&:to_s) + private_instance_methods.map(&:to_s)
            reserved.concat(MANAGEMENT_COMMANDS.keys.flat_map { |name| ["cmd_#{name}", "cmd_#{name}_help", "cmd_#{name}_tabs"] })
            collision = generated.tally.find { |method_name, count| count > 1 || reserved.include?(method_name) }&.first
            return unless collision

            raise Console::MeterpreterAliasConfiguration::Error, "Alias method '#{collision}' conflicts with another command, help, or completion method"
          end

          # Creates a dispatcher for an immutable alias registry.
          #
          # @param shell [Rex::Post::Meterpreter::Ui::Console] Meterpreter console.
          # @param registry [Hash] Normalized configuration registry.
          # @param reload_callback [#call, nil] Callback used by `aliases_reload`.
          # @param active_callback [#call, nil] Checks whether this generation is still active.
          def initialize(shell, registry:, reload_callback: nil, active_callback: nil)
            super(shell)
            @registry = registry
            @reload_callback = reload_callback
            @active_callback = active_callback
            define_alias_methods
          end

          # Returns commands available to this Meterpreter session.
          #
          # @return [Hash<String, String>] Command descriptions keyed by command name.
          def commands
            return {} unless active?

            aliases = self.class.platform_aliases(registry: @registry, platform: client.platform)
            descriptions = aliases.transform_values { |definition| definition['description'] }
            MANAGEMENT_COMMANDS.merge(descriptions).except(*self.class.existing_commands(shell))
          end

          # Returns the dispatcher name.
          #
          # @return [String] Dispatcher name.
          def name
            'Meterpreter Aliases'
          end

          # Lists aliases available in the current session.
          #
          # @param args [Array<String>] Optional help flag.
          # @return [Boolean] Whether the command was handled successfully.
          def cmd_aliases(*args)
            return false unless active?
            return cmd_aliases_help if args == ['-h']

            if args.any?
              print_error('Usage: aliases')
              return false
            end

            print_line("Configuration: #{@registry['path']}")
            print_line
            aliases = commands.except(*MANAGEMENT_COMMANDS.keys)
            if aliases.empty?
              print_status('No aliases are available for this platform')
              return true
            end

            width = aliases.keys.map(&:length).max
            aliases.sort.each do |alias_name, description|
              print_line("#{alias_name.ljust(width)}  #{description}")
            end
            true
          end

          # Displays help for the aliases command.
          #
          # @return [Boolean] Always true.
          def cmd_aliases_help
            print_line('Usage: aliases')
            print_line
            print_line('Lists YAML aliases available to this Meterpreter session.')
            true
          end

          # Reloads the active alias file.
          #
          # @param args [Array<String>] Optional help flag.
          # @return [Boolean] Whether reload succeeded.
          def cmd_aliases_reload(*args)
            return false unless active?
            return cmd_aliases_reload_help if args == ['-h']

            if args.any?
              print_error('Usage: aliases_reload')
              return false
            end

            unless @reload_callback
              print_error('Alias reload is unavailable')
              return false
            end

            @reload_callback.call
          end

          # Displays help for the aliases_reload command.
          #
          # @return [Boolean] Always true.
          def cmd_aliases_reload_help
            print_line('Usage: aliases_reload')
            print_line
            print_line('Reloads the active Meterpreter alias YAML file.')
            true
          end

          private

          def active?
            !@active_callback || @active_callback.call(self)
          end

          def define_alias_methods
            self.class.validate_alias_names!(@registry)
            @registry['aliases'].each_key do |alias_name|
              define_singleton_method("cmd_#{alias_name}") do |*args|
                execute_alias(alias_name, args)
              end
              define_singleton_method("cmd_#{alias_name}_help") do |*_args|
                alias_help(alias_name)
              end
              define_singleton_method("cmd_#{alias_name}_tabs") do |_str, words|
                alias_tabs(alias_name, words)
              end
            end
          end

          def execute_alias(alias_name, args)
            return false unless active?

            definition = @registry['aliases'].fetch(alias_name)
            unless self.class.platform_aliases(registry: @registry, platform: client.platform).key?(alias_name)
              print_error("Alias '#{alias_name}' does not support platform #{client.platform}")
              return false
            end
            if self.class.existing_commands(shell).include?(alias_name)
              print_error("Alias '#{alias_name}' conflicts with an existing command")
              return false
            end
            # A resource can reload the dispatcher and then call itself. Track
            # nested calls on this console independently of the dispatcher.
            stack = Thread.current[:meterpreter_alias_stack] ||= []
            invocation = [shell, alias_name]
            if stack.include?(invocation)
              print_error("Recursive alias: #{alias_name}")
              return false
            end

            stack << invocation
            begin
              if definition['command']
                command = Rex::Parser::Arguments.from_s(definition['command'])
                return shell.run_single(Shellwords.shelljoin(command + args))
              elsif definition['resource']
                return alias_help(alias_name) if args == ['-h']

                if args.any?
                  print_error("Alias '#{alias_name}' does not accept arguments")
                  return false
                end
                unless ::File.file?(definition['resource']) && ::File.readable?(definition['resource'])
                  print_error("Resource file is unavailable: #{definition['resource']}")
                  return false
                end

                return shell.run_single(Shellwords.shelljoin(['resource', definition['resource']]))
              end

              execute_module_alias(alias_name, definition, args)
            ensure
              stack.pop
            end
          end

          def execute_module_alias(alias_name, definition, args)
            parser = alias_parser(definition)
            valid_switches = parser.option_keys
            boundary = args.index('--')
            option_args = boundary ? args.take(boundary) : args
            trailing_args = boundary ? args.drop(boundary + 1) : []
            unknown_switch = option_args.find { |argument| argument.start_with?('-') && !valid_switches.include?(argument) }
            if unknown_switch
              print_error("Unknown argument: #{unknown_switch}")
              return false
            end

            positional_values = []
            selected_switches = []
            parser.parse(option_args) do |option, _index, value|
              if option.nil?
                positional_values << value
              elsif option == '-h'
                alias_help(alias_name)
                return true
              else
                selected_switches << option
              end
            end
            positional_values.concat(trailing_args)

            positionals = definition['positional']
            if positional_values.length > positionals.length
              print_error("Alias '#{alias_name}' accepts at most #{positionals.length} positional arguments")
              return false
            end

            missing = positionals.each_with_index.find do |positional, index|
              positional['required'] && positional_values[index].nil?
            end
            if missing
              print_error("Missing required argument: #{missing.first['option']}")
              return false
            end

            options = definition['defaults'].dup
            architecture_options = definition['architecture_options']
            if architecture_options
              architecture = normalized_architecture(client.sys&.config&.sysinfo&.[]('Architecture'))
              if architecture.blank?
                print_error("Alias '#{alias_name}' requires architecture information from stdapi sysinfo")
                return false
              end

              selected_options = architecture_options['values'][architecture]
              unless selected_options
                print_error("Alias '#{alias_name}' does not support architecture #{architecture}")
                return false
              end
              options.merge!(selected_options)
            end

            selected_switches.each do |switch_name|
              options.merge!(definition['switches'].fetch(switch_name)['options'])
            end
            positional_values.each_with_index do |value, index|
              options[positionals[index]['option']] = value
            end
            options['SESSION'] = client.sid

            module_options = options.map { |option, value| "#{option}=#{value}" }
            client.execute_script(definition['module'], *module_options)
            true
          end

          def alias_parser(definition)
            switches = definition['switches'].transform_values do |switch|
              [false, switch['description']]
            end
            switches['-h'] = [false, 'Help menu']
            Rex::Parser::Arguments.new(switches)
          end

          def alias_help(alias_name)
            definition = @registry['aliases'].fetch(alias_name)
            if definition['command'] || definition['resource']
              print_line("#{alias_name}: #{definition['command'] || definition['resource']}")
              return true
            end
            arguments = definition['positional'].map do |positional|
              name = "<#{positional['option']}>"
              positional['required'] ? name : "[#{name}]"
            end
            print_line("Usage: #{([alias_name] + arguments + ['[options]']).join(' ')}")
            print_line
            print_line(definition['description'])
            print(alias_parser(definition).usage)
            true
          end

          def alias_tabs(alias_name, words)
            return [] unless commands.key?(alias_name)

            definition = @registry['aliases'].fetch(alias_name)
            return [] unless definition['module']
            return [] if words.include?('--')

            selected = words.select { |word| word.start_with?('-') }
            alias_parser(definition).option_keys - selected
          end

          def normalized_architecture(architecture)
            architecture = architecture&.strip
            return ARCH_ARMLE if %w[armv5l armv6l armv7l].include?(architecture)

            architecture
          end
        end
      end
    end
  end
end
