require 'spec_helper'
require 'base64'
require 'tmpdir'

RSpec.describe Msf::WebServices::LootServlet do
  let(:context) { double('servlet context') }
  let(:request) { double('request') }
  let(:warden) { double('warden', authenticate!: nil) }
  let(:db) { double('database manager') }
  let(:loot_directory) { File.absolute_path('loot', Dir.tmpdir) }
  let(:client_path) { File.absolute_path('client/report.txt', Dir.tmpdir) }
  let(:server_path) { File.join(loot_directory, "#{'a' * 20}-report.txt") }
  let(:record) { double('loot record') }

  before do
    allow(Msf::Config).to receive(:loot_directory).and_return(loot_directory)
    allow(SecureRandom).to receive(:hex).with(10).and_return('a' * 20)
    allow(context).to receive_messages(warden: warden, request: request, get_db: db)
    allow(context).to receive(:encode_loot_data).with(record).and_return(record)
  end

  describe '.report_loot' do
    let(:options) { { type: 'example', path: client_path } }

    before do
      allow(context).to receive(:exec_report_job).with(request) { |&job| job.call(options) }
    end

    it 'stores a server-generated path for metadata-only loot without writing a file' do
      expect(context).not_to receive(:process_file)
      expect(db).to receive(:report_loot).with({ type: 'example', path: server_path }).and_return(record)

      context.instance_exec(&described_class.report_loot)
    end

    it 'writes uploaded data to a server-generated path and reports the decoded bytes' do
      options[:data] = Base64.urlsafe_encode64('loot bytes')
      expect(context).to receive(:process_file).with(options[:data], server_path)
      expect(db).to receive(:report_loot).with({ type: 'example', path: server_path, data: 'loot bytes' }).and_return(record)

      context.instance_exec(&described_class.report_loot)
    end
  end

  describe '.update_loot' do
    before do
      allow(context).to receive_messages(params: {}, sanitize_params: { id: '42' })
      allow(context).to receive(:set_json_data_response).with(response: record)
    end

    it 'passes only a server-generated destination to the database manager' do
      allow(context).to receive(:parse_json_request).with(request, false).and_return({ path: client_path })
      expect(db).to receive(:update_loot).with({ id: '42', path: server_path }).and_return(record)

      context.instance_exec(&described_class.update_loot)
    end

    it 'does not change the path when updating other metadata' do
      allow(context).to receive(:parse_json_request).with(request, false).and_return({ info: 'new description' })
      expect(db).to receive(:update_loot).with({ id: '42', info: 'new description' }).and_return(record)

      context.instance_exec(&described_class.update_loot)
    end
  end
end
