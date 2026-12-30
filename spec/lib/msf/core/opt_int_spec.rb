# -*- coding:binary -*-

require 'spec_helper'

RSpec.describe Msf::OptInt do
  valid_values = [
    { :value => "1",    :normalized => 1  },
    { :value => "10",   :normalized => 10 },
    { :value => "0",    :normalized => 0  },
    { :value => "0x10", :normalized => 16 },
    { :value => "0x0a", :normalized => 10 },
    { :value => "0x0A", :normalized => 10 },
    { :value => "0xFf", :normalized => 255},
    { :value => "-1",   :normalized => -1 },
  ]
  invalid_values = [
    { :value => "yer mom",     },
    { :value => "0.1",         },
    { :value => "0xG",         },
    { :value => "FF",          },
    { :value => "10\n",        },
    { :value => "\n10",        },
    { :value => "10\nbad",     },
    { :value => "bad\n10",     },
    { :value => "-1\nbad",     },
    { :value => "0x10\nbad",   },
    { :value => "bad\n0x10",   },
  ]

  it_behaves_like "an option", valid_values, invalid_values, 'integer'

  describe '#normalize' do
    subject(:opt_int) { described_class.new('TEST') }

    it 'does not parse multiline hex values as hexadecimal' do
      expect(opt_int.normalize("0x10\nbad")).to eq(0)
      expect(opt_int.normalize("bad\n0x10")).to eq(0)
    end
  end
end


