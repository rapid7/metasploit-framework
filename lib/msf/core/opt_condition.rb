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

    # Check an OPTION conditions. This function supports
    # dump_options()
    def self.show_option(mod, opt)
      return true if opt.conditions.empty?

      left_source = opt.conditions[0]
      operator = opt.conditions[1]
      right_value = opt.conditions[2]
      if left_source == 'ACTION'
        left_value = mod.action ? mod.action.name.to_s : nil
      elsif left_source == 'TARGET'
        left_value = mod.target.name.to_s
      else
        left_value = mod.datastore[left_source] || opt.default
      end

      condition_met?(left_value, operator, right_value)
    end

    # Check whether an option's conditions are met using only a datastore, for
    # callers such as launch-time validation that have no module instance.
    # Conditions on ACTION or TARGET need a module to resolve, and a condition
    # whose source option has no value cannot be evaluated, so in both cases
    # the option is treated as active and keeps its normal validation.
    #
    # @param opt [Msf::OptBase] The option whose conditions are checked
    # @param datastore [Msf::DataStore, Hash, nil] The datastore holding the values the conditions refer to
    # @return [Boolean] false only when the conditions can be evaluated and are not met
    def self.active_in_datastore?(opt, datastore)
      return true if opt.conditions.empty? || datastore.nil?

      left_source, operator, right_value = opt.conditions
      return true if %w[ACTION TARGET].include?(left_source)

      # Use the source value as-is: falling back with `||` would replace a false
      # value, and the dependent option's default says nothing about the source.
      left_value = datastore[left_source]
      return true if left_value.nil?

      condition_met?(left_value, operator, right_value)
    end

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
