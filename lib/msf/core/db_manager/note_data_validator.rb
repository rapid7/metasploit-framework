# frozen_string_literal: true

module Msf
  class DBManager
    # Validates that note data can be serialized by Marshal and accepted by the
    # import validator. Notes are exported with Marshal.dump, so arbitrary Ruby
    # objects such as Regexp and Range cannot be round-tripped.
    module NoteDataValidator
      ALLOWED_VALUE_CLASSES = [NilClass, TrueClass, FalseClass, Integer, Float, String, Symbol, Time].freeze
      MAX_NESTING_DEPTH = 512

      class << self
        # @param data [Object] note data
        # @raise [ArgumentError] if data contains a value that cannot be exported
        # @return [Object] data
        def validate!(data)
          validate_value(data, 'data', {}.compare_by_identity, {}.compare_by_identity, 0)
          data
        end

        private

        def validate_value(value, path, seen, seen_ivars, depth)
          check_depth!(depth, path)
          validate_singleton_state!(value, path) if singleton_state_checked?(value)

          if value.instance_of?(Hash)
            validate_hash_value(value, path, seen, seen_ivars, depth)
          elsif value.instance_of?(Array)
            validate_array_value(value, path, seen, seen_ivars, depth)
          else
            validate_scalar(value, path)
            validate_scalar_serialization(value, path, seen, seen_ivars, depth)
          end
        end

        def validate_hash_value(hash, path, seen, seen_ivars, depth)
          return if seen[hash]

          seen[hash] = true
          wrapped = !hash.instance_variables.empty?
          content_depth = wrapped ? depth + 2 : depth + 1
          check_depth!(depth + 1, path) if wrapped
          validate_hash(hash, path, seen, seen_ivars, content_depth)
          validate_instance_variables(hash, path, seen, seen_ivars, depth) if wrapped
        end

        def validate_array_value(array, path, seen, seen_ivars, depth)
          return if seen[array]

          seen[array] = true
          wrapped = !array.instance_variables.empty?
          content_depth = wrapped ? depth + 2 : depth + 1
          check_depth!(depth + 1, path) if wrapped
          validate_array(array, path, seen, seen_ivars, content_depth)
          validate_instance_variables(array, path, seen, seen_ivars, depth) if wrapped
        end

        def validate_scalar_serialization(value, path, seen, seen_ivars, depth)
          check_depth!(depth + 1, path) if wrapped_scalar?(value)

          if value.instance_of?(Time)
            validate_time_serialization(value, path, seen, seen_ivars, depth)
          elsif !value.instance_variables.empty?
            validate_instance_variables(value, path, seen, seen_ivars, depth)
          end
        end

        def validate_time_serialization(time, path, seen, seen_ivars, wrapper_depth)
          state = seen_ivars[time]
          raise ArgumentError, "Note data contains a recursive Time at #{path}" if state == :active
          return if state == :done

          seen_ivars[time] = :active
          time.instance_variables.each do |variable|
            validate_value(time.instance_variable_get(variable), "#{path}.#{variable}", seen, seen_ivars, wrapper_depth + 1)
          end
          seen_ivars[time] = :done
        end

        def singleton_state_checked?(value)
          value.instance_of?(Hash) || value.instance_of?(Array) || value.instance_of?(String)
        end

        def validate_singleton_state!(value, path)
          singleton_class = value.singleton_class
          return if singleton_class.ancestors.drop(1) == value.class.ancestors &&
                    singleton_class.instance_methods(false).empty? &&
                    singleton_class.instance_variables.empty?

          raise ArgumentError, "Note data contains #{value.class} with singleton-class state at #{path}"
        rescue TypeError
          # Frozen string literals and immediate values cannot have a singleton class.
          nil
        end

        def wrapped_scalar?(value)
          return true if value.instance_of?(Time)
          return false unless value.instance_of?(String)

          value.encoding != ::Encoding::BINARY || !value.instance_variables.empty?
        end

        def validate_scalar(value, path)
          return if ALLOWED_VALUE_CLASSES.include?(value.class)

          raise ArgumentError,
                "Note data contains unsupported #{value.class} at #{path}; " \
                'only nil, booleans, numbers, strings, symbols, Time, Arrays, and Hashes are allowed'
        end

        def validate_hash(hash, path, seen, seen_ivars, content_depth)
          if hash.default_proc
            raise ArgumentError, "Note data contains a Hash with a default proc at #{path}"
          end

          hash.each do |key, value|
            validate_value(key, "#{path} key", seen, seen_ivars, content_depth)
            label = key.instance_of?(Array) || key.instance_of?(Hash) ? "#{key.class} key" : key.inspect
            validate_value(value, "#{path}[#{label}]", seen, seen_ivars, content_depth)
          end
          validate_value(hash.default, "#{path}.default", seen, seen_ivars, content_depth) unless hash.default.nil?
        end

        def validate_array(array, path, seen, seen_ivars, content_depth)
          array.each_with_index do |value, index|
            validate_value(value, "#{path}[#{index}]", seen, seen_ivars, content_depth)
          end
        end

        def validate_instance_variables(value, path, seen, seen_ivars, wrapper_depth)
          variables = value.instance_variables
          return if variables.empty? || seen_ivars[value]

          seen_ivars[value] = true
          variables.each do |variable|
            validate_value(value.instance_variable_get(variable), "#{path}.#{variable}", seen, seen_ivars, wrapper_depth + 1)
          end
        end

        def check_depth!(depth, path)
          return if depth <= MAX_NESTING_DEPTH

          raise ArgumentError, "Note data exceeds the maximum nesting depth of #{MAX_NESTING_DEPTH} at #{path}"
        end
      end
    end
  end
end
