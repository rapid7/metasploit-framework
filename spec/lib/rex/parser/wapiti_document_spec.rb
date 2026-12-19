require 'spec_helper'
require 'rex/parser/wapiti_document'

RSpec.describe Rex::Parser::WapitiDocument do
  if ENV['REMOTE_DB']
    before { skip('Not supported for remote DB') }
  end

  include_context 'Msf::UIDriver'
  include_context 'Msf::DBManager'

  let(:wapiti_args) { { workspace: framework.db.workspace.name } }

  subject do
    doc = described_class.new(wapiti_args, framework.db)
    ::Nokogiri::XML::SAX::Parser.new(doc)
  end

  describe '#parse' do
    context 'with Wapiti 3.x XML reports' do
      let(:http_request_post) do
        "POST /secured/newuser.php HTTP/1.1\nhost: app.example.test\ncontent-type: application/x-www-form-urlencoded\n\nuphone=payload"
      end
      let(:http_request_get) do
        "GET /crash?id=42 HTTP/1.1\nhost: app.example.test"
      end
      let(:wapiti3_report) do
        <<~XML
          <?xml version="1.0"?>
          <report type="security">
            <report_infos>
              <info name="generatorName">wapiti</info>
              <info name="generatorVersion">Wapiti 3.1.7</info>
              <info name="target">https://app.example.test:8443/</info>
            </report_infos>
            <vulnerabilities>
              <vulnerability named="Cross Site Scripting">
                <description>XSS issue description</description>
                <entries>
                  <entry>
                    <method>POST</method>
                    <path>/secured/newuser.php</path>
                    <level>2</level>
                    <parameter>uphone</parameter>
                    <info>XSS vulnerability found via injection in the parameter uphone</info>
                    <module>xss</module>
                    <http_request><![CDATA[#{http_request_post}]]></http_request>
                    <curl_command><![CDATA[curl "https://app.example.test:8443/secured/newuser.php" -d "uphone=payload"]]></curl_command>
                  </entry>
                </entries>
              </vulnerability>
            </vulnerabilities>
            <anomalies>
              <anomaly named="HTTP 500">
                <entries>
                  <entry>
                    <method>GET</method>
                    <path>/crash</path>
                    <level>3</level>
                    <parameter/>
                    <info>Internal Server Error</info>
                    <http_request><![CDATA[#{http_request_get}]]></http_request>
                  </entry>
                </entries>
              </anomaly>
            </anomalies>
          </report>
        XML
      end

      before do
        allow(Rex::Socket).to receive(:resolv_to_dotted).with('app.example.test').and_return('192.0.2.10')
      end

      it 'imports Wapiti 3.x vulnerabilities and anomalies with target port, SSL, query, and proof' do
        expect { subject.parse(wapiti3_report) }.not_to raise_error

        expect(framework.db.workspace.web_sites.length).to eq(1)
        site = framework.db.workspace.web_sites.first
        expect(site.vhost).to eq('app.example.test')
        expect(site.service.port).to eq(8443)
        expect(site.ssl).to be(true)

        vulns = framework.db.workspace.web_vulns
        expect(vulns.length).to eq(2)
        expect(vulns[0]).to have_attributes(
          name: 'Cross Site Scripting',
          method: 'POST',
          path: '/secured/newuser.php',
          pname: 'uphone',
          params: [['uphone', '']],
          risk: 2
        )
        expect(vulns[0].proof).to include('XSS vulnerability found', 'POST /secured/newuser.php', 'curl "https://app.example.test:8443')
        expect(vulns[1]).to have_attributes(
          name: 'HTTP 500',
          method: 'GET',
          path: '/crash',
          query: 'id=42',
          pname: '',
          params: [],
          risk: 3
        )
      end

      it 'excludes targets covered by a same-family blacklist range without cross-family false positives' do
        blocked_doc = described_class.new(wapiti_args.merge(blacklist: ['192.0.2.0/24']), framework.db)
        ::Nokogiri::XML::SAX::Parser.new(blocked_doc).parse(wapiti3_report)
        expect(framework.db.workspace.web_vulns).to be_empty

        ipv6_doc = described_class.new(wapiti_args.merge(blacklist: ['::/0']), framework.db)
        ::Nokogiri::XML::SAX::Parser.new(ipv6_doc).parse(wapiti3_report)
        expect(framework.db.workspace.web_vulns.length).to eq(2)
      end

      it 'skips entries cleanly when the target host cannot be resolved' do
        allow(Rex::Socket).to receive(:resolv_to_dotted).with('app.example.test').and_return(nil)

        expect { subject.parse(wapiti3_report) }.not_to raise_error
        expect(framework.db.workspace.web_vulns).to be_empty
      end

      it 'falls back to curl_command URL when target info and http_request are omitted' do
        curl_only_report = <<~XML
          <?xml version="1.0"?>
          <report type="security">
            <vulnerabilities>
              <vulnerability named="SQL Injection">
                <entries>
                  <entry>
                    <method>GET</method>
                    <level>4</level>
                    <parameter>id</parameter>
                    <info>SQLi via id</info>
                    <curl_command><![CDATA[curl "https://app.example.test:8443/items.php?id=1"]]></curl_command>
                  </entry>
                </entries>
              </vulnerability>
            </vulnerabilities>
          </report>
        XML

        expect { subject.parse(curl_only_report) }.not_to raise_error
        expect(framework.db.workspace.web_vulns.first).to have_attributes(
          name: 'SQL Injection',
          port: 8443,
          ssl: true,
          path: '/items.php',
          query: 'id=1',
          pname: 'id'
        )
      end
    end

    context 'with legacy Wapiti 2.x XML reports' do
      let(:wapiti2_report) do
        <<~XML
          <?xml version="1.0"?>
          <report type="security">
            <bug>
              <timestamp>2012-01-01</timestamp>
              <url>http://192.0.2.20/search.php?q=alert(1)</url>
              <addr>192.0.2.20</addr>
              <port>80</port>
              <parameter>q=alert(1)</parameter>
              <info>Cross Site Scripting</info>
            </bug>
          </report>
        XML
      end

      it 'continues importing legacy <bug> elements' do
        expect { subject.parse(wapiti2_report) }.not_to raise_error
        expect(framework.db.workspace.web_vulns.length).to eq(1)
        expect(framework.db.workspace.web_vulns.first).to have_attributes(
          name: 'Cross Site Scripting',
          method: 'GET',
          path: '/search.php?q=alert(1)',
          pname: 'q'
        )
      end
    end
  end
end
