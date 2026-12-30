# -*- coding:binary -*-

require 'spec_helper'

RSpec.describe Msf::OptBool do
  valid_values = [
    { :value => "true",  :normalized => true  },
    { :value => "yes",   :normalized => true  },
    { :value => "1",     :normalized => true  },
    { :value => "false", :normalized => false },
    { :value => "no",    :normalized => false },
    { :value => "0",     :normalized => false },
  ]
  invalid_values = [
    { :value => "yer mom"    },
    { :value => "012"        },
    { :value => "123"        },
    { :value => "true\n"     },
    { :value => "\ntrue"     },
    { :value => "true\nbad"  },
    { :value => "bad\nfalse" },
    { :value => "bad\n1"     },
    { :value => "false\nbad" },
  ]
  it_behaves_like "an option", valid_values, invalid_values, 'bool'

  describe '#normalize' do
    subject(:opt_bool) { described_class.new('TEST') }

    it 'returns false for multiline truthy values' do
      expect(opt_bool.normalize("true\n")).to be(false)
      expect(opt_bool.normalize("\ntrue")).to be(false)
      expect(opt_bool.normalize("true\nbad")).to be(false)
      expect(opt_bool.normalize("bad\n1")).to be(false)
    end
  end

end

