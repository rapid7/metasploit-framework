require 'spec_helper'

RSpec.describe Msf::Session, '#cleanup' do
  let(:framework) { instance_double(Msf::Framework) }
  let(:db) { double('DB') }
  let(:session_class) do
    Class.new do
      include Msf::Session
    end
  end
  let(:session) do
    session_class.new.tap { |instance| instance.framework = framework }
  end

  before do
    allow(framework).to receive(:db).and_return(db)
    allow(db).to receive(:active).and_return(true)
  end

  it 'preserves an existing closed_at timestamp' do
    closed_at = Time.utc(2026, 1, 2, 3, 4, 5)
    db_record = instance_double(Mdm::Session, id: 7, closed_at: closed_at, close_reason: 'Closed')
    session.db_record = db_record
    expect(db).to receive(:update_session).with(id: 7, closed_at: closed_at, close_reason: 'Closed')

    session.cleanup
  end

  it 'sets closed_at when the session record has none' do
    db_record = instance_double(Mdm::Session, id: 8, closed_at: nil, close_reason: 'Closed')
    session.db_record = db_record
    expect(db).to receive(:update_session) do |opts|
      expect(opts[:id]).to eq(8)
      expect(opts[:closed_at]).to be_within(1).of(Time.now.utc)
      expect(opts[:close_reason]).to eq('Closed')
    end

    session.cleanup
  end
end
