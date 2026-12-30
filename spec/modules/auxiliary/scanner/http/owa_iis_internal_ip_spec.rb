require 'spec_helper'

RSpec.describe 'auxiliary/scanner/http/owa_iis_internal_ip' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:mod) do
    load_and_create_module(
      module_type: 'auxiliary',
      reference_name: 'scanner/http/owa_iis_internal_ip'
    )
  end

  def http_response(code, headers = {})
    response = Rex::Proto::Http::Response.new(code)
    headers.each { |name, value| response[name] = value }
    response
  end

  before do
    allow(mod).to receive(:msg).and_return('192.0.2.1:443 -')
    allow(mod).to receive(:print_status)
    allow(mod).to receive(:print_good)
    allow(mod).to receive(:print_warning)
  end

  describe '#get_ip_extract' do
    it 'returns the internal address from the WWW-Authenticate realm' do
      allow(mod).to receive(:send_request_cgi).and_return(http_response(401, 'WWW-Authenticate' => 'Basic realm="10.0.0.5"'))

      expect(mod.get_ip_extract).to eq('10.0.0.5')
    end

    ['172.16.0.5', '172.31.255.5', '192.168.1.5'].each do |address|
      it "returns the internal address #{address} from the Location header" do
        allow(mod).to receive(:send_request_cgi).and_return(http_response(302, 'Location' => "https://#{address}/owa/"))

        expect(mod.get_ip_extract).to eq(address)
      end
    end

    ['172.15.0.5', '172.32.0.5', '172.217.0.5'].each do |address|
      it "ignores the public address #{address}" do
        allow(mod).to receive(:send_request_cgi).and_return(http_response(302, 'Location' => "https://#{address}/owa/"))

        expect(mod.get_ip_extract).to be_nil
      end
    end

    it 'keeps checking the remaining paths when a response has no WWW-Authenticate or Location header' do
      allow(mod).to receive(:send_request_cgi).and_return(
        http_response(401),
        http_response(304),
        http_response(302, 'Location' => 'https://10.0.0.5/owa/')
      )

      expect(mod.get_ip_extract).to eq('10.0.0.5')
    end
  end
end
