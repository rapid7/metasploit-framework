require 'spec_helper'

RSpec.describe Msf::OptionContainer do
  describe '#validate with conditions' do
    it 'accepts a missing value when a present nil source makes the option inapplicable' do
      options = described_class.new([Msf::OptString.new('REMOTE_SYSTEM'), Msf::OptString.new('USERNAME', required: true, conditions: ['REMOTE_SYSTEM', 'nin', [nil, '']])])
      datastore = Msf::ModuleDataStore.new(nil).tap { |ds| ds.import_options(options) }

      expect(options.validate(datastore)).to be true
    end

    it 'rejects a missing value when the condition source is absent' do
      options = described_class.new([Msf::OptString.new('WRITE_DIR', required: true, conditions: %w[UNKNOWN == disk])])
      datastore = Msf::ModuleDataStore.new(nil).tap { |ds| ds.import_options(options) }

      expect { options.validate(datastore) }.to raise_error(Msf::OptionValidateError)
    end
  end
end
