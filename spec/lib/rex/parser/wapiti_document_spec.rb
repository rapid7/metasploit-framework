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
              <vulnerability name="Cross Site Scripting">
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
              <anomaly name="HTTP 500">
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

      it 'excludes targets covered by array or string blacklist entries without cross-family false positives' do
        blocked_doc = described_class.new(wapiti_args.merge(blacklist: ['192.0.2.0/24']), framework.db)
        ::Nokogiri::XML::SAX::Parser.new(blocked_doc).parse(wapiti3_report)
        expect(framework.db.workspace.web_vulns).to be_empty

        string_blocked_doc = described_class.new(wapiti_args.merge(blacklist: '192.0.2.99/32 192.0.2.0/24'), framework.db)
        ::Nokogiri::XML::SAX::Parser.new(string_blocked_doc).parse(wapiti3_report)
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

      it 'recovers endpoint and query from curl_command when http_request is omitted, even if path is present' do
        curl_only_report = <<~XML
          <?xml version="1.0"?><report type="security">
            <vulnerabilities><vulnerability name="SQL Injection"><entries><entry>
              <method>GET</method><path>/items.php</path><level>4</level><parameter>id</parameter><info>SQLi via id</info>
              <curl_command><![CDATA[curl "https://app.example.test:8443/items.php?id=1"]]></curl_command>
            </entry></entries></vulnerability></vulnerabilities>
          </report>
        XML

        expect { subject.parse(curl_only_report) }.not_to raise_error
        expect(framework.db.workspace.web_vulns.first).to have_attributes(name: 'SQL Injection', port: 8443, ssl: true, path: '/items.php', query: 'id=1', pname: 'id')
      end

      it 'unescapes shell-escaped curl URLs and preserves apostrophes in double quotes' do
        escaped_report = <<~XML
          <?xml version="1.0"?><report type="security">
            <report_infos><info name="target">http://app.example.test/</info></report_infos>
            <vulnerabilities><vulnerability name="XSS"><entries><entry>
              <method>GET</method><path>/it's</path><level>2</level><info>Escaped curl</info>
              <curl_command><![CDATA[curl "https://app.example.test:8443/it's?q=a\\!1\\$2"]]></curl_command>
            </entry></entries></vulnerability></vulnerabilities>
          </report>
        XML

        expect { subject.parse(escaped_report) }.not_to raise_error
        expect(framework.db.workspace.web_vulns.first).to have_attributes(port: 8443, ssl: true, path: "/it's", query: 'q=a!1$2')
      end

      it 'prefers the entry curl URL scheme and port over the report target URL' do
        mixed_report = <<~XML
          <?xml version="1.0"?><report type="security">
            <report_infos><info name="target">http://app.example.test/</info></report_infos>
            <vulnerabilities><vulnerability name="Command execution"><entries><entry>
              <method>GET</method><path>/items</path><level>5</level><parameter>cmd</parameter><info>RCE in cmd</info>
              <http_request><![CDATA[GET /items?cmd=id HTTP/1.1\nhost: app.example.test]]></http_request>
              <curl_command><![CDATA[curl "https://app.example.test:8443/items?cmd=id"]]></curl_command>
            </entry></entries></vulnerability></vulnerabilities>
          </report>
        XML

        expect { subject.parse(mixed_report) }.not_to raise_error
        expect(framework.db.workspace.web_vulns.first).to have_attributes(name: 'Command execution', port: 8443, ssl: true, path: '/items', query: 'cmd=id')
      end

      it 'unwraps IPv6 literal hostnames from target_url before resolving' do
        allow(Rex::Socket).to receive(:resolv_to_dotted).with('2001:db8::1').and_return('2001:db8::1')
        ipv6_report = <<~XML
          <?xml version="1.0"?><report type="security">
            <report_infos><info name="target">https://[2001:db8::1]:8443/</info></report_infos>
            <vulnerabilities><vulnerability name="Server Side Request Forgery"><entries><entry>
              <method>GET</method><path>/fetch</path><level>3</level><info>SSRF</info>
            </entry></entries></vulnerability></vulnerabilities>
          </report>
        XML

        expect { subject.parse(ipv6_report) }.not_to raise_error
        expect(framework.db.workspace.web_vulns.length).to eq(1)
        expect(framework.db.workspace.web_vulns.first).to have_attributes(host: '2001:db8::1', port: 8443, ssl: true, path: '/fetch')
      end

      it 'does not inherit the report target query when the entry request has no query' do
        target_query_report = <<~XML
          <?xml version="1.0"?><report type="security">
            <report_infos><info name="target">https://app.example.test/?seed=1</info></report_infos>
            <anomalies><anomaly name="HTTP 500"><entries><entry>
              <method>GET</method><path>/crash</path><level>3</level><info>Internal Server Error</info>
              <http_request><![CDATA[GET /crash HTTP/1.1\nhost: app.example.test]]></http_request>
            </entry></entries></anomaly></anomalies>
          </report>
        XML

        expect { subject.parse(target_query_report) }.not_to raise_error
        expect(framework.db.workspace.web_vulns.first).to have_attributes(path: '/crash', query: '')
      end

      it 'parses indented HTTP Host headers emitted by Wapiti 3.x when target and curl omit a host' do
        allow(Rex::Socket).to receive(:resolv_to_dotted).with('api.example.test').and_return('192.0.2.25')
        indented_report = <<~XML
          <?xml version="1.0"?><report type="security">
            <vulnerabilities><vulnerability named="Cross Site Scripting"><entries><entry>
              <method>GET</method><path>/indented</path><level>2</level><info>Reflected XSS</info>
              <http_request><![CDATA[    GET /indented?q=1 HTTP/1.1\n    host: api.example.test:9443\n    user-agent: Wapiti]]></http_request>
            </entry></entries></vulnerability></vulnerabilities>
          </report>
        XML

        expect { subject.parse(indented_report) }.not_to raise_error
        expect(framework.db.workspace.web_vulns.length).to eq(1)
        expect(framework.db.workspace.web_vulns.first).to have_attributes(name: 'Cross Site Scripting', host: '192.0.2.25', port: 9443, path: '/indented', query: 'q=1')
      end

      it 'retains authority, port, SSL, path, and query from absolute-URI HTTP request targets' do
        allow(Rex::Socket).to receive(:resolv_to_dotted).with('proxy.example.test').and_return('192.0.2.30')
        proxy_report = <<~XML
          <?xml version="1.0"?><report type="security">
            <report_infos><info name="target">http://app.example.test/</info></report_infos>
            <vulnerabilities><vulnerability name="Path Traversal"><entries><entry>
              <method>GET</method><level>3</level><info>Traversal</info>
              <http_request><![CDATA[GET https://proxy.example.test:8443/files/read?name=etc HTTP/1.1]]></http_request>
            </entry></entries></vulnerability></vulnerabilities>
          </report>
        XML

        expect { subject.parse(proxy_report) }.not_to raise_error
        expect(framework.db.workspace.web_vulns.first).to have_attributes(host: '192.0.2.30', port: 8443, ssl: true, path: '/files/read', query: 'name=etc')
      end

      it 'falls back to report target when an entry URL lacks a hostname' do
        malformed_req_report = <<~XML
          <?xml version="1.0"?><report type="security">
            <report_infos><info name="target">http://app.example.test/</info></report_infos>
            <vulnerabilities><vulnerability name="XSS"><entries><entry>
              <method>GET</method><level>2</level><info>Missing host in req</info>
              <http_request><![CDATA[GET https:///items?id=1 HTTP/1.1]]></http_request>
            </entry></entries></vulnerability></vulnerabilities>
          </report>
        XML

        expect { subject.parse(malformed_req_report) }.not_to raise_error
        expect(framework.db.workspace.web_vulns.first).to have_attributes(host: '192.0.2.10', port: 80, ssl: false, path: '/items', query: 'id=1')
      end
    end

    context 'with legacy Wapiti 2.x XML reports' do
      let(:wapiti2_report) do
        <<~XML
          <?xml version="1.0"?><report type="security"><bug>
            <timestamp>2012-01-01</timestamp><url>http://192.0.2.20/search.php?q=alert(1)</url>
            <addr>192.0.2.20</addr><port>80</port><parameter>q=alert(1)</parameter><info>Cross Site Scripting</info>
          </bug></report>
        XML
      end

      it 'continues importing legacy <bug> elements' do
        expect { subject.parse(wapiti2_report) }.not_to raise_error
        expect(framework.db.workspace.web_vulns.length).to eq(1)
        expect(framework.db.workspace.web_vulns.first).to have_attributes(name: 'Cross Site Scripting', method: 'GET', path: '/search.php?q=alert(1)', pname: 'q')
      end

      it 'preserves GET method compatibility when legacy <parameter> is whitespace-only' do
        whitespace_param_report = <<~XML
          <?xml version="1.0"?><report type="security"><bug>
            <timestamp>2012-01-01</timestamp><url>http://192.0.2.20/index.php</url>
            <addr>192.0.2.20</addr><port>80</port><parameter>   </parameter><info>Server Banner</info>
          </bug></report>
        XML

        expect { subject.parse(whitespace_param_report) }.not_to raise_error
        expect(framework.db.workspace.web_vulns.first).to have_attributes(name: 'Server Banner', method: 'GET', path: '/index.php')
      end
    end
  end
end
