require 'spec_helper'


RSpec.describe Msf::Ui::Console::CommandDispatcher::Db do
  include_context 'Msf::DBManager'
  include_context 'Msf::UIDriver'

  subject(:db) do
    described_class.new(driver)
  end

  it { is_expected.to respond_to :active? }
  it { is_expected.to respond_to :arg_host_range }
  it { is_expected.to respond_to :arg_port_range }
  it { is_expected.to respond_to :cmd_db_autopwn }
  it { is_expected.to respond_to :cmd_db_autopwn_help }
  it { is_expected.to respond_to :cmd_db_connect }
  it { is_expected.to respond_to :cmd_db_connect_help }
  it { is_expected.to respond_to :cmd_db_disconnect }
  it { is_expected.to respond_to :cmd_db_disconnect_help }
  it { is_expected.to respond_to :cmd_db_driver }
  it { is_expected.to respond_to :cmd_db_driver_help }
  it { is_expected.to respond_to :cmd_db_export_help }
  it { is_expected.to respond_to :cmd_db_hosts_help }
  it { is_expected.to respond_to :cmd_db_import_help }
  it { is_expected.to respond_to :cmd_db_import_tabs }
  it { is_expected.to respond_to :cmd_db_nmap }
  it { is_expected.to respond_to :cmd_db_notes }
  it { is_expected.to respond_to :cmd_db_notes_help }
  it { is_expected.to respond_to :cmd_db_services }
  it { is_expected.to respond_to :cmd_db_services_help }
  it { is_expected.to respond_to :cmd_db_status }
  it { is_expected.to respond_to :cmd_db_vulns }
  it { is_expected.to respond_to :cmd_db_vulns_help }
  it { is_expected.to respond_to :cmd_hosts }
  it { is_expected.to respond_to :cmd_hosts_help }
  it { is_expected.to respond_to :cmd_loot_help }
  it { is_expected.to respond_to :cmd_notes_help }
  it { is_expected.to respond_to :cmd_services_help }
  it { is_expected.to respond_to :cmd_vulns_help }
  it { is_expected.to respond_to :cmd_workspace_help }
  it { is_expected.to respond_to :cmd_workspace_tabs }
  it { is_expected.to respond_to :commands }
  it { is_expected.to respond_to :db_check_driver }
  it { is_expected.to respond_to :db_find_tools }
  it { is_expected.to respond_to :deprecated_commands }
  it { is_expected.to respond_to :each_host_range_chunk }
  it { is_expected.to respond_to :name }
  it { is_expected.to respond_to :set_rhosts_from_addrs }

  describe "#cmd_db_export" do
    describe "-h" do
      it "should show a help message" do
        db.cmd_db_export "-h"
        expect(@output).to match_array [
          "Usage:",
          "    db_export -f <format> [filename]",
          "    Format can be one of: xml, pwdump"
        ]
      end
    end
  end

  describe "#cmd_db_import" do
    describe "-h" do
      it "should show a help message" do
        db.cmd_db_import "-h"
        expect(@output).to match_array [
          "Usage: db_import <filename> [file2...]",
          "Filenames can be globs like *.xml, or **/*.xml which will search recursively",
          "Currently supported file types include:",
          "    Acunetix",
          "    Amap Log",
          "    Amap Log -m",
          "    Appscan",
          "    Burp Issue XML",
          "    Burp Session XML",
          "    CI",
          "    Foundstone",
          "    FusionVM XML",
          "    Group Policy Preferences Credentials",
          "    IP Address List",
          "    IP360 ASPL",
          "    IP360 XML v3",
          "    Libpcap Packet Capture",
          "    Masscan XML",
          "    Metasploit PWDump Export",
          "    Metasploit XML",
          "    Metasploit Zip Export",
          "    Microsoft Baseline Security Analyzer",
          "    NeXpose Simple XML",
          "    NeXpose XML Report",
          "    Nessus NBE Report",
          "    Nessus XML (v1)",
          "    Nessus XML (v2)",
          "    NetSparker XML",
          "    Nikto XML",
          "    Nmap XML",
          "    OpenVAS Report",
          "    OpenVAS XML (optional arguments -cert -dfn)",
          "    Outpost24 XML",
          "    Qualys Asset XML",
          "    Qualys Scan XML",
          "    Retina XML",
          "    Spiceworks CSV Export",
          "    Wapiti XML"
        ]
      end
    end
  end

  describe "#cmd_hosts" do
    describe "-h" do
      it "should show a help message" do
        db.cmd_hosts "-h"
        expect(@output).to match_array [
          "Usage: hosts [ options ] [addr1 addr2 ...]",
          "",
          "OPTIONS:",
          "",
          "    -a, --add <host>                       Add the hosts instead of searching",
          "    -c, --columns <columns>                Only show the given columns (see list below)",
          "    -C, --columns-until-restart <columns>  Only show the given columns until the next restart (see list below)",
          "    -d, --delete <hosts>                   Delete the hosts instead of searching",
          "    -h, --help                             Show this help information",
          "    -i, --info <info>                      Change the info of a host",
          "    -m, --comment <comment>                Change the comment of a host",
          "    -n, --name <name>                      Change the name of a host",
          "    -O, --order <column id>                Order rows by specified column number",
          "    -o, --output <filename>                Send output to a file in csv format",
          "    -R, --rhosts                           Set RHOSTS from the results of the search",
          "    -S, --search <filter>                  Search string to filter by",
          "    -T, --delete-tag <tag>                 Remove a tag from a range of hosts",
          "    -t, --tag <tag>                        Add or specify a tag to a range of hosts",
          "    -u, --up                               Only show hosts which are up",
          "Available columns: address, arch, comm, comments, created_at, cred_count, detected_arch, exploit_attempt_count, host_detail_count, info, mac, name, note_count, os_family, os_flavor, os_lang, os_name, os_sp, purpose, scope, service_count, state, updated_at, virtual_host, vuln_count, tags"
        ]
      end
    end
  end

  describe "#cmd_loot" do
    describe "-h" do
      it "should show a help message" do
        db.cmd_loot "-h"
        expect(@output).to match_array [
          "Usage: loot [options]",
          " Info: loot [-h] [addr1 addr2 ...] [-t <type1,type2>]",
          "  Add: loot -f [fname] -i [info] -a [addr1 addr2 ...] -t [type]",
          "  Del: loot -d [addr1 addr2 ...]",
          "",
          "OPTIONS:",
          "",
          "    -a, --add                 Add loot to the list of addresses, instead of listing.",
          "    -d, --delete              Delete *all* loot matching host and type.",
          "    -f, --file <filename>     File with contents of the loot to add.",
          "    -h, --help                Show this help information.",
          "    -i, --info <info>         Info of the loot to add.",
          "    -S, --search <filter>     Search string to filter by.",
          "    -t, --type <type1,type2>  Search for a list of types.",
          "    -u, --update              Update loot. Not officially supported.",
        ]
      end
    end

  end

  describe "#cmd_notes" do
    describe "-h" do
      it "should show a help message" do
        db.cmd_notes "-h"
        expect(@output).to match_array [
          "Usage: notes [-h] [-t <type1,type2>] [-n <data string>] [-a] [addr range]",
          "OPTIONS:",
          "",
          "    -a, --add                 Add a note to the list of addresses, instead of listing.",
          "    -d, --delete              Delete the notes instead of searching.",
          "    -h, --help                Show this help information.",
          "    -n, --note <note>         Set the data for a new note (only with -a).",
          "    -O, --order <column id>   Order rows by specified column number.",
          "    -o, --output <filename>   Save the notes to a csv file.",
          "    -R, --rhosts              Set RHOSTS from the results of the search.",
          "    -S, --search <filter>     Search string to filter by.",
          "    -t, --type <type1,type2>  Search for a list of types, or set single type for add.",
          "    -u, --update              Update a note. Not officially supported.",
          "",
          "Examples:",
          "  notes --add -t apps -n 'winzip' 10.1.1.34 10.1.20.41",
          "  notes -t smb.fingerprint 10.1.1.34 10.1.20.41",
          "  notes -S 'nmap.nse.(http|rtsp)'"
        ]

      end
    end

  end

  describe "#cmd_services", if: !ENV['REMOTE_DB'] do
    context "with resource and parent" do
      before(:example) do
        framework.db.delete_host(ids: Mdm::Host.pluck(:id))

        @services = []
        service3 = {
          host: '192.168.0.1',
          port: 1024,
          name: 'service3',
          proto: 'udp',
          resource: {base_url: '/service3'},
          parents: nil
        }
        service2 = {
          host: '192.168.0.1',
          port: 1024,
          name: 'service2',
          proto: 'udp',
          resource: {base_url: '/service2'},
          parents: service3
        }
        service1 = {
          host: '192.168.0.1',
          port: 1024,
          name: 'service1',
          proto: 'udp',
          resource: {base_url: '/service1'},
          parents: service2
        }

        framework.db.report_service(service1)
        framework.db.report_service(service2)
        framework.db.report_service(service3)
      end

      after(:example) do
        framework.db.delete_host(ids: Mdm::Host.pluck(:id))
      end

      it "should list services with their resource and parent" do
        orig = RSpec::Support::ObjectFormatter.default_instance.max_formatted_output_length
        RSpec::Expectations.configuration.max_formatted_output_length = nil

        db.cmd_services
        expect(@output.join("\n")).to match_table <<~TABLE
          Services
          ========

          host         port  proto  name      state  info  resource                  parents
          ----         ----  -----  ----      -----  ----  --------                  -------
          192.168.0.1  1024  udp    service3  open         {"base_url":"/service3"}
          192.168.0.1  1024  udp    service1  open         {"base_url":"/service1"}  service2 (1024/udp)
          192.168.0.1  1024  udp    service2  open         {"base_url":"/service2"}  service3 (1024/udp)
        TABLE
      ensure
        RSpec::Expectations.configuration.max_formatted_output_length = orig
      end
    end

    describe "-h" do
      it "should show a help message" do
        db.cmd_services "-h"
        expect(@output).to match_array [
          "Usage: services [-h] [-u] [-a] [-r <proto>] [-p <port1,port2>] [-s <name1,name2>] [-o <filename>] [addr1 addr2 ...]",
          "",
          "OPTIONS:",
          "",
          "    -a, --add                  Add the services instead of searching.",
          "    -c, --column <col1,col2>   Only show the given columns.",
          "    -d, --delete               Delete the services instead of searching.",
          "    -h, --help                 Show this help information.",
          "    -O, --order <column id>    Order rows by specified column number.",
          "    -o, --output <filename>    Send output to a file in csv format.",
          "    -p, --port <ports>         Search for a list of ports.",
          "    -r, --protocol <protocol>  Protocol type of the service being added [tcp|udp].",
          "    -R, --rhosts               Set RHOSTS from the results of the search.",
          "    -s, --name <name>          Name of the service to add.",
          "    -S, --search <filter>      Search string to filter by.",
          "    -u, --up                   Only show services which are up.",
          "    -U, --update               Update data for existing service.",
          "Available columns: created_at, info, name, port, proto, state, updated_at"
        ]
      end
    end
    describe "-p" do
      before(:example) do
        @services = []
        @services << framework.db.report_service({host: '192.168.0.1', port: 1024, name: 'service1', proto: 'udp'})
        @services << framework.db.report_service({host: '192.168.0.1', port: 1025, name: 'service2', proto: 'tcp'})
        @services << framework.db.report_service({host: '192.168.0.1', port: 1026, name: 'service3', proto: 'udp'})
      end

      after(:example) do
        ids = []
        @services.each{|service|
          ids << service.id
        }

        framework.db.delete_service({ids: ids})
      end

      it "should list services that are on a given port" do
        db.cmd_services "-p", "1024, 1025"
        expect(@output).to match_array [
          "Services",
          "========",
          "",
          "host         port  proto  name      state  info  resource  parents",
          "----         ----  -----  ----      -----  ----  --------  -------",
          "192.168.0.1  1024  udp    service1  open         {}",
          "192.168.0.1  1025  tcp    service2  open         {}"
        ]
      end
    end

    describe "-np" do
      before(:example) do
        @services = []
        @services << framework.db.report_service({host: '192.168.0.2', port: 1024})
        @services << framework.db.report_service({host: '192.168.0.2', port: 1025})
        @services << framework.db.report_service({host: '192.168.0.2', port: 1026})
      end

      after(:example) do
        ids = []
        @services.each{|service|
          ids << service.id
        }

        framework.db.delete_service({ids: ids})
      end

      it "should list services that are not on a given port" do
        skip {
          db.cmd_services "-np", "1024"

          expect(@output).to =~ [
            "Services",
            "========",
            "",
            "host         port  proto  name  state  info",
            "----         ----  -----  ----  -----  ----",
            "192.168.0.2  1025  snmp         open",
            "192.168.0.2  1026  snmp         open"
          ]
        }
      end
    end
  end

  describe "#cmd_vulns" do
    before(:example) do
      framework.db.delete_host(ids: Mdm::Host.pluck(:id))
    end

    after(:example) do
      framework.db.delete_host(ids: Mdm::Host.pluck(:id))
    end

    describe "-h" do
      it "should show a help message" do
        db.cmd_vulns "-h"
        expect(@output).to match_array [
          "Print all vulnerabilities in the database",
          "Usage: vulns [addr range]",
          "",
          "OPTIONS:",
          "",
          "    -d, --delete             Delete vulnerabilities. Not officially supported.",
          "    -h, --help               Show this help information.",
          "    -i, --info               Display vuln information.",
          "    -o, --output <filename>  Send output to a file in csv format.",
          "    -p, --port <port>        List vulns matching this port spec.",
          "    -R, --rhosts             Set RHOSTS from the results of the search.",
          "    -S, --search <filter>    Search string to filter by.",
          "    -s, --service <name>     List vulns matching these service names.",
          "    -v, --verbose            Display additional information.",
          "Examples:",
          "  vulns -p 1-65536          # only vulns with associated services",
          "  vulns -p 1-65536 -s http  # identified as http on any port"
        ]
      end
    end

    describe "-v" do
      context 'without service' do
        before(:example) do
          vuln_opts = {
            updated_at: Time.utc(2025, 6, 17, 9, 17, 37),
            host: '192.168.0.1',
            name: 'ThinkPHP Multiple PHP Injection RCEs',
            info: 'Exploited by exploit/unix/webapp/thinkphp_rce to create Session 1',
            refs: ["CVE-2018-20062"]
          }

          vuln_attempt_opts = {
            id: 3,
            vuln_id: 1,
            attempted_at: Time.utc(2025, 6, 17, 9, 17, 37),
            exploited: true,
            fail_reason: nil,
            username: "foo",
            module: "exploit/unix/webapp/thinkphp_rce",
            session_id: 1,
            loot_id: nil,
            fail_detail: nil
          }

          @vuln = framework.db.report_vuln(vuln_opts)
          @vuln_attempt = framework.db.report_vuln_attempt(@vuln, vuln_attempt_opts)
        end

        after(:example) do
          framework.db.delete_vuln({ids: [@vuln.id]})
        end

        it "should list vulns and vuln attempts" do
          db.cmd_vulns "-v"
          expect(@output).to match_array [
            "Vulnerabilities",
            "===============",
            "  0. Vuln ID: #{@vuln.id}",
            "     Timestamp: #{@vuln.created_at}",
            "     Host: 192.168.0.1",
            "     Name: ThinkPHP Multiple PHP Injection RCEs",
            "     References: CVE-2018-20062",
            "     Information: Exploited by exploit/unix/webapp/thinkphp_rce to create Session 1",
            "     Resource: {}",
            "     Service:",
            "     Vuln attempts:",
            "     0. ID: #{@vuln_attempt.id}",
            "        Vuln ID: #{@vuln.id}",
            "        Timestamp: #{@vuln_attempt.attempted_at}",
            "        Exploit: true",
            "        Fail reason: nil",
            "        Username: foo",
            "        Module: exploit/unix/webapp/thinkphp_rce",
            "        Session ID: 1",
            "        Loot ID: nil",
            "        Fail Detail: nil",
            "        Check Code: nil",
            "        Check Detail: nil",
          ]
        end
      end

      context 'with service' do
        let(:myservice) do
          {
            name: 'SRV',
            port: 80,
            proto: 'tcp',
            resource: {base_url: '/srv'}
          }
        end

        before(:example) do
          vuln_opts = {
            updated_at: Time.utc(2025, 6, 17, 9, 17, 37),
            host: '192.168.0.1',
            name: 'ThinkPHP Multiple PHP Injection RCEs',
            info: 'Exploited by exploit/unix/webapp/thinkphp_rce to create Session 1',
            refs: ["CVE-2018-20062"],
            resource: {uri: '/thinkphp_rce'},
            service: myservice
          }

          @vuln = framework.db.report_vuln(vuln_opts)
        end

        after(:example) do
          framework.db.delete_vuln({ids: [@vuln.id]})
        end

        it 'print the service with resource' do
          db.cmd_vulns "-v"
          expect(@output).to match_array [
            "Vulnerabilities",
            "===============",
            "  0. Vuln ID: #{@vuln.id}",
            "     Timestamp: #{@vuln.created_at}",
            "     Host: 192.168.0.1",
            "     Name: ThinkPHP Multiple PHP Injection RCEs",
            "     References: CVE-2018-20062",
            "     Information: Exploited by exploit/unix/webapp/thinkphp_rce to create Session 1",
            "     Resource: {\"uri\":\"/thinkphp_rce\"}",
            "     Service: srv (port: 80, resource: {\"base_url\":\"/srv\"})",
            "     Vuln attempts:",
          ]
        end

        context 'with parent services' do
          let(:srv_0_0) do
            {
              name: 'SRV_0_0',
              port: 80,
              proto: 'tcp',
              resource: {base_url: '/srv_0_0'},
              parents: nil
            }
          end

          let(:srv_0_1) do
            {
              name: 'SRV_0_1',
              port: 80,
              proto: 'tcp',
              resource: {base_url: '/srv_0_1'},
              parents: nil
            }
          end

          let(:srv_0) do
            {
              name: 'SRV_0',
              port: 80,
              proto: 'tcp',
              resource: {base_url: '/srv_0'},
              parents: [srv_0_0, srv_0_1]
            }
          end

          let(:srv_1_0_0) do
            {
              name: 'SRV_1_0_0',
              port: 80,
              proto: 'tcp',
              resource: {base_url: '/srv_1_0_0'},
              parents: nil
            }
          end

          let(:srv_1_0) do
            {
              name: 'SRV_1_0',
              port: 80,
              proto: 'tcp',
              resource: {base_url: '/srv_1_0'},
              parents: srv_1_0_0
            }
          end

          let(:srv_1) do
            {
              name: 'SRV_1',
              port: 80,
              proto: 'tcp',
              resource: {base_url: '/srv_1'},
              parents: srv_1_0
            }
          end

          let(:myservice) do
            {
              name: 'SRV',
              port: 80,
              proto: 'tcp',
              resource: {base_url: '/srv'},
              parents: [srv_0, srv_1]
            }
          end

          it 'print the service and the parent services' do
            db.cmd_vulns "-v"
            expect(@output).to match_array [
              "Vulnerabilities",
              "===============",
              "  0. Vuln ID: #{@vuln.id}",
              "     Timestamp: #{@vuln.created_at}",
              "     Host: 192.168.0.1",
              "     Name: ThinkPHP Multiple PHP Injection RCEs",
              "     References: CVE-2018-20062",
              "     Information: Exploited by exploit/unix/webapp/thinkphp_rce to create Session 1",
              "     Resource: {\"uri\":\"/thinkphp_rce\"}",
              "     Service: srv (port: 80, resource: {\"base_url\":\"/srv\"})",
              "       Parent Services:",
              "         srv_0 (port: 80, resource: {\"base_url\":\"/srv_0\"})",
              "           srv_0_0 (port: 80, resource: {\"base_url\":\"/srv_0_0\"})",
              "           srv_0_1 (port: 80, resource: {\"base_url\":\"/srv_0_1\"})",
              "         srv_1 (port: 80, resource: {\"base_url\":\"/srv_1\"})",
              "           srv_1_0 (port: 80, resource: {\"base_url\":\"/srv_1_0\"})",
              "             srv_1_0_0 (port: 80, resource: {\"base_url\":\"/srv_1_0_0\"})",
              "     Vuln attempts:",
            ]
          end
        end

      end
    end
  end

  describe "#cmd_workspace" do
    before(:example) do
      allow(framework).to receive(:sessions).and_return({})
      db.cmd_workspace "-D"
      @output = []
    end

    describe "<no arguments>" do
      it "should list default workspace" do
        db.cmd_workspace
        expect(@output).to match_array [
          "%red* default%clr"
        ]
      end

      it "should list all workspaces" do
        db.cmd_workspace("-a", "foo")
        @output = []
        db.cmd_workspace
        expect(@output).to match_array [
          "  default",
          "%red* foo%clr"
        ]
      end
    end

    describe "-v" do
      it "should list default workspace verbosely" do
        db.cmd_workspace("-v")
        expect(@output).to match_array [
          "",
          "Workspaces",
          "==========",
          "current  name     hosts  services  vulns  creds  loots  notes",
          "-------  ----     -----  --------  -----  -----  -----  -----",
          "*        default  0      0         0      0      0      0"
        ]
      end

      it "should list all workspaces verbosely" do
        db.cmd_workspace("-a", "foo")
        @output = []
        db.cmd_workspace("-v")
        expect(@output).to match_array [
          "",
          "Workspaces",
          "==========",
          "current  name     hosts  services  vulns  creds  loots  notes",
          "-------  ----     -----  --------  -----  -----  -----  -----",
          "         default  0      0         0      0      0      0",
          "*        foo      0      0         0      0      0      0"
        ]
      end
    end

    describe "-a" do
      it "should add workspaces" do
        db.cmd_workspace("-a", "foo", "bar", "baf")
        expect(@output).to match_array [
          "Added workspace: foo",
          "Added workspace: bar",
          "Added workspace: baf",
          "Workspace: baf"
        ]
      end
    end

    describe "-d" do
      it "should delete a workspace" do
        db.cmd_workspace("-a", "foo")
        expect(framework.db.find_workspace("foo")).not_to be_nil
        db.cmd_workspace("-d", "foo")
        expect(framework.db.find_workspace("foo")).to be_nil
      end
    end

    describe "-D" do
      it "should delete all workspaces" do
        db.cmd_workspace("-a", "foo")
        expect(framework.db.workspaces.size).to be > 1
        db.cmd_workspace("-D")
        expect(framework.db.workspaces.size).to eq 1
      end

      it "re-registers live sessions removed with the default workspace" do
        session = instance_double(Msf::Session, sid: 1, db_record: nil, alive?: true)
        expect(session).to receive(:db_record=).with(nil)
        expect(session).to receive(:workspace=).with("default")
        allow(framework).to receive(:sessions).and_return({ 1 => session })

        reported_workspaces = []
        allow(framework.db).to receive(:report_session) do |opts|
          expect(opts[:session]).to eq(session)
          reported_workspaces << opts[:workspace]
        end

        db.cmd_workspace("-D")

        expect(reported_workspaces).to eq([framework.db.default_workspace])
      end

      it "re-registers live sessions from other deleted workspaces" do
        db.cmd_workspace("-a", "foo")
        workspace = framework.db.find_workspace("foo")
        db_record = instance_double(Mdm::Session, host: instance_double(Mdm::Host, workspace_id: workspace.id), closed_at: nil, close_reason: nil)
        session = instance_double(Msf::Session, sid: 2, db_record: db_record, alive?: true)
        expect(session).to receive(:db_record=).with(nil)
        expect(session).to receive(:workspace=).with("default")
        allow(framework).to receive(:sessions).and_return({ 2 => session })

        reported_sessions = []
        allow(framework.db).to receive(:report_session) do |opts|
          reported_sessions << opts
        end

        db.cmd_workspace("-D")

        expect(reported_sessions.size).to eq(1)
        expect(reported_sessions.first[:session]).to eq(session)
        expect(reported_sessions.first[:workspace]).to eq(framework.db.workspace)
      end

      it "leaves live sessions with an unresolved host unchanged" do
        db_record = instance_double(Mdm::Session, host: nil)
        session = instance_double(Msf::Session, sid: 3, db_record: db_record, alive?: true)
        allow(framework).to receive(:sessions).and_return({ 3 => session })
        expect(framework.db).not_to receive(:report_session)

        db.cmd_workspace("-D")
      end

      it "keeps a session record that still exists when a fresh lookup matches a deleted workspace name" do
        db.cmd_workspace("-a", "foo")
        db_record = instance_double(Mdm::Session, id: 42, host: nil, destroyed?: false)
        session = instance_double(Msf::Session, sid: 4, db_record: db_record, alive?: true, workspace: "foo")
        allow(db).to receive(:live_session_workspaces).and_return({})
        allow(framework).to receive(:sessions).and_return({ 4 => session })
        allow(framework.db).to receive(:is_local?).and_return(true)
        allow(Mdm::Session).to receive(:exists?).with(42).and_return(true)
        expect(session).not_to receive(:db_record=)
        expect(framework.db).not_to receive(:report_session)

        db.cmd_workspace("-D")
      end

      it "keeps a session record when deletion cannot be confirmed" do
        db.cmd_workspace("-a", "foo")
        db_record = instance_double(Mdm::Session, id: 43, host: nil, destroyed?: false)
        session = instance_double(Msf::Session, sid: 5, db_record: db_record, alive?: true, workspace: "foo")
        allow(db).to receive(:live_session_workspaces).and_return({})
        allow(framework).to receive(:sessions).and_return({ 5 => session })
        allow(framework.db).to receive(:is_local?).and_return(true)
        allow(Mdm::Session).to receive(:exists?).with(43).and_raise(ActiveRecord::StatementInvalid, "database unavailable")
        expect(session).not_to receive(:db_record=)
        expect(framework.db).not_to receive(:report_session)

        db.cmd_workspace("-D")
      end

      it "re-registers a session whose record was removed when a fresh lookup matches a deleted workspace name" do
        db.cmd_workspace("-a", "foo")
        db_record = instance_double(Mdm::Session, id: 44, host: nil, destroyed?: false, closed_at: nil, close_reason: nil)
        session = instance_double(Msf::Session, sid: 6, db_record: db_record, alive?: true, workspace: "foo")
        allow(db).to receive(:live_session_workspaces).and_return({})
        allow(framework).to receive(:sessions).and_return({ 6 => session })
        allow(framework.db).to receive(:is_local?).and_return(true)
        allow(Mdm::Session).to receive(:exists?).with(44).and_return(false)
        expect(session).to receive(:db_record=).with(nil)
        expect(session).to receive(:workspace=).with("default")
        reported_workspaces = []
        allow(framework.db).to receive(:report_session) do |opts|
          reported_workspaces << opts[:workspace]
        end

        db.cmd_workspace("-D")

        expect(reported_workspaces).to eq([framework.db.workspace])
      end

      it "copies preserved closure metadata to the replacement session record" do
        db.cmd_workspace("-a", "foo")
        workspace = framework.db.find_workspace("foo")
        closed_at = Time.utc(2026, 1, 2, 3, 4, 5)
        original_db_record = instance_double(
          Mdm::Session,
          host: instance_double(Mdm::Host, workspace_id: workspace.id),
          closed_at: closed_at,
          close_reason: "Closed"
        )
        replacement_db_record = instance_double(Mdm::Session, id: 99, closed_at: nil, close_reason: nil)
        current_db_record = original_db_record
        session = instance_double(Msf::Session, sid: 7)
        allow(session).to receive(:db_record) { current_db_record }
        allow(session).to receive(:alive?).and_return(true, false)
        allow(session).to receive(:workspace=).with("default")
        allow(framework).to receive(:sessions).and_return({ 7 => session })
        db_record_assignments = []
        allow(session).to receive(:db_record=) do |value|
          db_record_assignments << value
          current_db_record = value
        end
        allow(framework.db).to receive(:report_session) do
          session.db_record = replacement_db_record
        end
        expect(replacement_db_record).to receive(:closed_at=).with(closed_at)
        expect(replacement_db_record).to receive(:close_reason=).with("Closed")
        updated_sessions = []
        allow(framework.db).to receive(:update_session) { |opts| updated_sessions << opts }

        db.cmd_workspace("-D")

        expect(db_record_assignments).to eq([nil, replacement_db_record])
        expect(updated_sessions).to eq([{ id: 99, closed_at: closed_at, close_reason: "Closed" }])
      end
    end

    describe "-h" do
      it "should show a help message" do
        db.cmd_workspace "-h"
        expect(@output).to match_array [
          "Usage:",
          "    workspace          List workspaces",
          "    workspace [name]   Switch workspace",
          "",
          "OPTIONS:",
          "",
          "    -a, --add <name>          Add a workspace.",
          "    -d, --delete <name>       Delete a workspace.",
          "    -D, --delete-all          Delete all workspaces.",
          "    -h, --help                Help banner.",
          "    -l, --list                List workspaces.",
          "    -r, --rename <old> <new>  Rename a workspace.",
          "    -S, --search <name>       Search for a workspace.",
          "    -v, --list-verbose        List workspaces verbosely."
        ]
      end
    end
  end
end
