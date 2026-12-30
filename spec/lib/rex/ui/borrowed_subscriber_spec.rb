require 'spec_helper'
require 'rex/ui/interactive'
require 'rex/ui/borrowed_subscriber'

RSpec.describe Rex::Ui::BorrowedSubscriber do
  let(:borrowed_class) do
    Class.new do
      include Rex::Ui::Interactive
      include Rex::Ui::BorrowedSubscriber
    end
  end

  subject(:subscriber) { borrowed_class.new }

  let(:input) { double('shared_input', close: nil) }
  let(:other_input) { double('other_shared_input', close: nil) }
  let(:output) { double('shared_output') }

  describe '#init_ui' do
    it 'sets user_input and user_output' do
      subscriber.init_ui(input, output)

      expect(subscriber.user_input).to eq(input)
      expect(subscriber.user_output).to eq(output)
    end

    it 'does not close a previously attached borrowed input handle when replacing it' do
      subscriber.init_ui(input, output)
      subscriber.init_ui(other_input, output)

      expect(input).not_to have_received(:close)
    end
  end

  describe '#reset_ui' do
    before do
      subscriber.init_ui(input, output)
    end

    it 'clears user_input' do
      subscriber.reset_ui

      expect(subscriber.user_input).to be_nil
    end

    it 'clears user_output' do
      subscriber.reset_ui

      expect(subscriber.user_output).to be_nil
    end

    it 'does not close the borrowed user_input handle' do
      subscriber.reset_ui

      expect(input).not_to have_received(:close)
    end
  end
end
