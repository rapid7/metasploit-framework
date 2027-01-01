# -*- coding: binary -*-

module Msf
  module OptCondition
    # Check a condition's result
    # @param [String] left_value The left hand side of the condition
    # @param [String] operator The conditions comparison operator
    # @param [String] right_value The right hand side of the condition
    # @return [Boolean]
    def self.eval_condition(left_value, operator, right_value)
      case operator.to_sym
      when :==
        right_value == left_value
      when :!=
        right_value != left_value
      when :in
        right_value.include?(left_value)
      when :nin
        !right_value.include?(left_value)
      else
        raise ArgumentError("Operator: #{operator} is invalid")
      end
    end

    # Format an option's conditions as a human readable string
    # @param _mod [Msf::Module] The module module
    # @param opt [Msf::OptBase] the option which has conditions present
    # @return [String]
    def self.format_conditions(_mod, opt)
      left_source = opt.conditions[0]
      operator = opt.conditions[1]
      right_value = opt.conditions[2]
      expects_blank_values = Array(right_value).all?(&:blank?)

      case operator.to_sym
      when :==
        "#{left_source} is #{right_value}"
      when :!=
        "#{left_source} is not #{right_value}"
      when :in
        if expects_blank_values
          return "#{left_source} is blank"
        end

        "#{left_source} is one of #{right_value.join(',')}"
      when :nin
        if expects_blank_values
          return "#{left_source} is not blank"
        end

        "#{left_source} not in #{right_value.join(',')}"
      else
        "#{left_source} #{operator} #{right_value}"
      end
    end

    # Check whether an option's conditions are active for a module.
    #
    # @param mod [Msf::Module] The module providing datastore and selection context
    # @param opt [Msf::OptBase] The option whose conditions are checked
    # @return [Boolean]
    def self.show_option(mod, opt)
      return true if opt.conditions.empty?

      option_active?(opt, datastore: mod.datastore, context: mod)
    end

    # Check whether an option's conditions are met.
    #
    # @param opt [Msf::OptBase] The option whose conditions are checked
    # @param datastore [Msf::DataStore, Hash, nil] The datastore holding the values the conditions refer to
    # @param context [Msf::Module, nil] The module used to resolve ACTION and TARGET
    # @return [Boolean] false only when the conditions can be evaluated and are not met
    def self.option_active?(opt, datastore:, context: nil)
      return true if opt.conditions.empty? || datastore.nil?

      left_source, operator, right_value = opt.conditions
      if left_source == 'ACTION'
        return true unless context

        left_value = context.action&.name&.to_s
      elsif left_source == 'TARGET'
        return true unless context

        left_value = context.target.name.to_s
      else
        resolved = datastore_condition_value(datastore, left_source)
        return true unless resolved[:found]

        left_value = resolved[:value]
      end

      condition_met?(left_value, operator, right_value)
    end

    # Resolve a condition source while retaining the distinction between a
    # source that is absent and one whose effective value is nil.
    #
    # @param datastore [Msf::DataStore, Hash] The datastore holding the source
    # @param source [String] The condition source option
    # @return [Hash] Whether the source was found and its effective value
    def self.datastore_condition_value(datastore, source)
      if datastore.respond_to?(:search_for)
        result = datastore.search_for(source)
        { found: result.found?, value: result.value }
      else
        { found: datastore.key?(source), value: datastore[source] }
      end
    end
    private_class_method :datastore_condition_value

    # @param left_value [Object] The resolved left hand side of the condition
    # @param operator [String] The conditions comparison operator
    # @param right_value [Object] The right hand side of the condition
    # @return [Boolean]
    def self.condition_met?(left_value, operator, right_value)
      met = eval_condition(left_value, operator, right_value)
      met ||= eval_condition(left_value.to_s, operator, right_value) if left_value.is_a?(Symbol)
      met
    end
    private_class_method :condition_met?
  end
end
