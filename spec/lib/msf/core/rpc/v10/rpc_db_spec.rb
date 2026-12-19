# -*- coding:binary -*-
require 'spec_helper'

# rpc_hosts resolves the workspace through framework.db but runs the actual CIDR
# query against the local ApplicationRecord connection.  Under REMOTE_DB the active
# data service is a separate process on its own database connection that cannot see
# the rows this spec creates inside the example's transactional fixture, so the
# lookup comes back empty.  Guard the spec like the other DB specs (host.rb,
# service.rb, cred.rb, vuln.rb, note.rb, ...).  The non-REMOTE_DB rspec jobs still
# run it and exercise the CIDR filtering.
unless ENV['REMOTE_DB']
  RSpec.describe Msf::RPC::RPC_Db do
    include_context 'Msf::DBManager'
    include_context 'Metasploit::Framework::Spec::Constants cleaner'
    include_context 'Msf::Framework#threads cleaner', verify_cleanup_required: false

    let(:service) { Msf::RPC::Service.new(framework) }
    let(:rpc_db) { Msf::RPC::RPC_Db.new(service) }

    let(:workspace_name) { 'cidr_filtering_spec' }
    # A fixed, non-overlapping subnet so the assertions are independent of any other
    # host data in the database.
    let(:subnet_hosts) { %w[10.20.30.1 10.20.30.100 10.20.30.200] }
    let(:outside_host) { '10.20.31.1' }

    before(:each) do
      framework.db.add_workspace(workspace_name)
      (subnet_hosts + [outside_host]).each do |ip|
        rpc_db.rpc_report_host('workspace' => workspace_name, 'host' => ip, 'state' => Msf::HostState::Alive)
      end
    end

    describe '#rpc_hosts' do
      def returned_addresses(addresses)
        result = rpc_db.rpc_hosts('workspace' => workspace_name, 'addresses' => addresses)
        result[:hosts].map { |host| host[:address] }
      end

      it 'returns all subnet hosts for a network-address CIDR' do
        returned = returned_addresses('10.20.30.0/24')
        expect(returned).to match_array(subnet_hosts)
        expect(returned).not_to include(outside_host)
      end

      it 'returns all subnet hosts when the CIDR uses a host address rather than the network address' do
        # Regression test for the IPAddr#to_string bug: passing "10.20.30.100/24"
        # must match the whole /24 subnet, not just the /32 for 10.20.30.0.
        # IPAddr#to_string strips the prefix ("10.20.30.0"), which PostgreSQL then
        # casts as a /32, returning 0 results.  IPAddr#cidr preserves it ("10.20.30.0/24").
        returned = returned_addresses('10.20.30.100/24')
        expect(returned).to match_array(subnet_hosts)
        expect(returned).not_to include(outside_host)
      end

      it 'returns only the matching host for a /32 CIDR' do
        expect(returned_addresses('10.20.30.100/32')).to eq(['10.20.30.100'])
      end

      it 'returns only the matching host for a bare IP address' do
        expect(returned_addresses('10.20.30.100')).to eq(['10.20.30.100'])
      end
    end
  end
end

RSpec.describe Msf::RPC::RPC_Db do
  include_context 'Msf::Simple::Framework'

  let(:relation_class) do
    Class.new do
      include Enumerable

      def initialize(records)
        @records = records
      end

      def each(&block)
        @records.each(&block)
      end

      def to_ary
        @records
      end
    end
  end

  let(:service) { Msf::RPC::Service.new(framework, users: [['user', 'password']]) }
  let(:workspace) { double('Mdm::Workspace', name: 'default') }
  let(:db_manager) do
    double('Msf::DBManager', active: true, workspace: workspace, find_workspace: workspace)
  end

  subject(:rpc_db) { described_class.new(service) }

  def service_double(host, port: 80, name: 'http', info: 'nginx')
    stub_record_attributes(
      double('Mdm::Service', host: host),
      created_at: Time.at(1_700_000_000),
      updated_at: Time.at(1_700_000_000),
      port: port,
      proto: 'tcp',
      state: 'open',
      name: name,
      info: info
    )
  end

  def note_double(host:, service:, ntype:, data: { server: 'test' })
    stub_record_attributes(
      double('Mdm::Note', host: host, service: service),
      created_at: Time.at(1_700_000_000),
      updated_at: Time.at(1_700_000_000),
      ntype: ntype,
      data: data,
      critical: false,
      seen: false
    )
  end

  def stub_record_attributes(record, attrs)
    attrs.each { |key, value| allow(record).to receive(:[]).with(key).and_return(value) }
    record
  end

  before do
    allow(framework).to receive(:db).and_return(db_manager)
    allow(::ApplicationRecord.connection_pool).to receive(:with_connection).and_yield
    allow(::ApplicationRecord).to receive(:transaction).and_yield
  end

  describe '#rpc_vulns' do
    it 'eager-loads and references both :service and :host when filtering by address' do
      host = double('Mdm::Host', address: '192.0.2.10')
      svc = double('Mdm::Service', port: 443, proto: 'tcp')
      vuln = double('Mdm::Vuln', host: host, service: svc, refs: [], created_at: Time.at(1_700_000_000), name: 'Example Vuln', resource: nil)
      query = double('ActiveRecord::Relation')
      relation = double('VulnsRelation')

      allow(workspace).to receive(:vulns).and_return(relation)
      expect(relation).to receive(:includes).with(:service, :host).and_return(query)
      expect(query).to receive(:references).with(:service, :host).and_return(query)
      expect(query).to receive(:where).with({ 'hosts.address' => '192.0.2.10' }).and_return(query)
      allow(query).to receive(:offset).with(0).and_return(query)
      allow(query).to receive(:limit).with(100).and_return([vuln])

      result = rpc_db.rpc_vulns({ address: '192.0.2.10' })

      expect(result[:vulns].first).to include(host: '192.0.2.10', port: 443, name: 'Example Vuln')
    end
  end

  describe '#rpc_get_service' do
    it 'joins :host when ordering workspace services by hosts.address' do
      host = double('Mdm::Host', address: '192.0.2.10')
      svc = service_double(host, port: 22, name: 'ssh', info: 'OpenSSH')
      services_scope = double('ServicesScope')
      query = double('ActiveRecord::Relation')
      allow(db_manager).to receive(:get_host).and_return(nil)
      allow(workspace).to receive(:services).and_return(services_scope)
      expect(services_scope).to receive(:includes).with(:host).and_return(query)
      expect(query).to receive(:references).with(:host).and_return(query)
      expect(query).to receive(:where).with({ proto: 'tcp', port: 22 }).and_return(query)
      expect(query).to receive(:order).with('hosts.address, port').and_return([svc])

      result = rpc_db.rpc_get_service({ proto: 'tcp', port: 22 })

      expect(result[:service].first).to include(host: '192.0.2.10', port: 22, name: 'ssh')
    end

    it 'returns matching service details for a host lookup' do
      host = double('Mdm::Host', address: '192.0.2.11')
      svc = service_double(host, port: 80, name: 'http', info: 'nginx')
      allow(host).to receive(:services).and_return(double('ServicesCollection', find_by_proto_and_port: svc))
      allow(db_manager).to receive(:get_host).and_return(host)

      result = rpc_db.rpc_get_service({ host: '192.0.2.11', proto: 'tcp', port: 80 })

      expect(result[:service].first[:name]).to eq('http')
    end
  end

  describe '#rpc_get_note' do
    it 'returns an empty note list instead of raising NameError when service is not found' do
      host_services = double('ServicesCollection', find_by_proto_and_port: nil)
      host = double('Mdm::Host', address: '192.0.2.10', services: host_services)
      allow(db_manager).to receive(:get_host).and_return(host)

      result = rpc_db.rpc_get_note({ host: '192.0.2.10', proto: 'tcp', port: 8080 })

      expect(result).to eq({ note: [] })
    end

    it 'collects notes from Enumerable service associations when ntype is omitted' do
      host = double('Mdm::Host', address: '192.0.2.10')
      svc = double('Mdm::Service', port: 443, proto: 'tcp')
      note = note_double(host: host, service: svc, ntype: 'http.headers')
      allow(svc).to receive(:notes).and_return(relation_class.new([note]))
      allow(host).to receive(:services).and_return(double('ServicesCollection', find_by_proto_and_port: svc))
      allow(db_manager).to receive(:get_host).and_return(host)

      result = rpc_db.rpc_get_note({ host: '192.0.2.10', proto: 'tcp', port: 443 })

      expect(result[:note].length).to eq(1)
      expect(result[:note].first[:ntype]).to eq('http.headers')
    end

    it 'resolves the host from the associated service for service-only notes when ntype is omitted' do
      host = double('Mdm::Host', address: '192.0.2.12')
      svc = double('Mdm::Service', port: 8443, proto: 'tcp', host: host)
      note = note_double(host: nil, service: svc, ntype: 'http.headers', data: { server: 'nginx' })
      allow(svc).to receive(:notes).and_return(relation_class.new([note]))
      allow(host).to receive(:services).and_return(double('ServicesCollection', find_by_proto_and_port: svc))
      allow(db_manager).to receive(:get_host).and_return(host)

      result = rpc_db.rpc_get_note({ host: '192.0.2.12', proto: 'tcp', port: 8443 })

      expect(result[:note].first).to include(host: '192.0.2.12', port: 8443, ntype: 'http.headers')
    end

    it 'filters host notes by ntype when proto and port are not both provided' do
      host = double('Mdm::Host', address: '192.0.2.13')
      note = note_double(host: host, service: nil, ntype: 'host.os.fingerprint', data: { os: 'Linux' })
      notes_scope = double('HostNotesScope')
      expect(notes_scope).to receive(:where).with(ntype: 'host.os.fingerprint').and_return(relation_class.new([note]))
      allow(host).to receive(:notes).and_return(notes_scope)
      allow(db_manager).to receive(:get_host).and_return(host)

      result = rpc_db.rpc_get_note({ host: '192.0.2.13', ntype: 'host.os.fingerprint' })

      expect(result[:note].first).to include(host: '192.0.2.13', ntype: 'host.os.fingerprint')
    end

    it 'returns all matching service notes when filtering by ntype' do
      host = double('Mdm::Host', address: '192.0.2.14')
      svc = double('Mdm::Service', port: 80, proto: 'tcp')
      note_one = note_double(host: host, service: svc, ntype: 'http.headers', data: { server: 'a' })
      note_two = note_double(host: host, service: svc, ntype: 'http.headers', data: { server: 'b' })
      notes_scope = double('ServiceNotesScope')
      expect(notes_scope).to receive(:where).with(ntype: 'http.headers').and_return(relation_class.new([note_one, note_two]))
      allow(svc).to receive(:notes).and_return(notes_scope)
      allow(host).to receive(:services).and_return(double('ServicesCollection', find_by_proto_and_port: svc))
      allow(db_manager).to receive(:get_host).and_return(host)

      result = rpc_db.rpc_get_note({ host: '192.0.2.14', proto: 'tcp', port: 80, ntype: 'http.headers' })

      expect(result[:note].map { |n| n[:data] }).to eq([{ server: 'a' }, { server: 'b' }])
    end
  end

  describe '#rpc_create_credential' do
    it 'sets host to a string instead of a two-element array when login fields are provided' do
      core = double('Core', public: double('Public', username: 'alice'), private: double('Private', data: 'secret', type: 'Metasploit::Credential::Password'), realm: nil)
      login = double('Login', service: double('Service', host: double('Host', address: '192.0.2.15'), name: 'ssh'), status: 'Successful')
      allow(rpc_db).to receive(:create_credential).and_return(core)
      allow(rpc_db).to receive(:create_credential_login).and_return(login)

      result = rpc_db.rpc_create_credential('username' => 'alice', 'private_data' => 'secret', 'last_attempted_at' => '2026-01-01T00:00:00Z', 'status' => 'Successful')

      expect(result).to include(host: '192.0.2.15', sname: 'ssh', status: 'Successful')
    end
  end

  describe '#rpc_creds' do
    it 'handles credentials with nil public or private components without raising NoMethodError' do
      public_only = double(
        'PublicOnlyCore',
        logins: [],
        private: nil,
        public: double('Public', username: 'bob', updated_at: Time.at(1_700_000_010)),
        realm: nil
      )
      private_only = double(
        'PrivateOnlyCore',
        logins: [],
        public: nil,
        private: double('Private', data: 'hash', type: 'Metasploit::Credential::NTLMHash', updated_at: Time.at(1_700_000_020)),
        realm: nil
      )

      query = double('CredQuery')
      allow(Metasploit::Credential::Core).to receive(:where).with(workspace_id: workspace).and_return(query)
      allow(query).to receive(:offset).with(0).and_return(query)
      allow(query).to receive(:limit).with(100).and_return([public_only, private_only])

      result = rpc_db.rpc_creds({})

      expect(result[:creds]).to eq(
        [
          { user: 'bob', pass: nil, updated_at: 1_700_000_010, type: nil, host: '', port: 0, proto: '', sname: '', realm_key: nil, realm_value: nil },
          { user: '', pass: 'hash', updated_at: 1_700_000_020, type: 'Metasploit::Credential::NTLMHash', host: '', port: 0, proto: '', sname: '', realm_key: nil, realm_value: nil }
        ]
      )
    end
  end

  describe '#rpc_del_creds' do
    it 'returns flat deleted credential hashes and handles nil public or private entries' do
      cred = double(
        'Core',
        logins: [],
        public: double('Public', username: 'charlie', updated_at: Time.at(1_700_000_030)),
        private: nil
      )
      expect(cred).to receive(:destroy)

      query = double('CredQuery')
      allow(Metasploit::Credential::Core).to receive(:where).with(workspace_id: workspace).and_return(query)
      allow(query).to receive(:offset).with(0).and_return(query)
      allow(query).to receive(:limit).with(100).and_return([cred])

      result = rpc_db.rpc_del_creds({})
      expected = [{ user: 'charlie', pass: '', updated_at: 1_700_000_030, type: '', host: '', port: 0, proto: '', sname: '' }]
      expect(result).to eq({ result: 'success', deleted: expected })
    end
  end

  describe '#rpc_del_host' do
    it 'deletes hosts returned in an Enumerable relation inside a transaction for :addresses' do
      host = double('Mdm::Host', address: '192.0.2.20')
      expect(::ApplicationRecord).to receive(:transaction).and_yield
      expect(host).to receive(:destroy)
      hosts_scope = double('HostsScope')
      allow(workspace).to receive(:hosts).and_return(hosts_scope)
      allow(hosts_scope).to receive(:where).with({ address: ['192.0.2.20'] }).and_return(relation_class.new([host]))

      expect(rpc_db.rpc_del_host({ addresses: ['192.0.2.20'] })).to eq({ result: 'success', deleted: ['192.0.2.20'] })
    end

    it 'returns failed when :addresses is not an Array' do
      expect(rpc_db.rpc_del_host({ addresses: '192.0.2.20' })).to eq({ result: 'failed' })
    end
  end

  describe '#rpc_del_service' do
    it 'deletes services returned in an Enumerable relation when filtering by addresses and port' do
      host = double('Mdm::Host', address: '192.0.2.30')
      svc = double('Mdm::Service', host: host, port: 80, proto: 'tcp')
      expect(svc).to receive(:destroy)

      services_scope = double('ServicesScope')
      allow(services_scope).to receive(:where).with({ port: 80 }).and_return(relation_class.new([svc]))
      allow(host).to receive(:services).and_return(services_scope)

      hosts_scope = double('HostsScope')
      allow(hosts_scope).to receive(:where).with({ address: ['192.0.2.30'] }).and_return(relation_class.new([host]))
      allow(workspace).to receive(:hosts).and_return(hosts_scope)

      result = rpc_db.rpc_del_service({ addresses: ['192.0.2.30'], port: 80 })

      expect(result).to eq({ result: 'success', deleted: [{ address: '192.0.2.30', port: 80, proto: 'tcp' }] })
    end
  end

  describe '#rpc_del_vuln' do
    it 'deletes vulnerabilities matched through Enumerable host and service relations' do
      host = double('Mdm::Host', address: '192.0.2.40')
      svc = double('Mdm::Service', port: 445, proto: 'tcp')
      vuln = double('Mdm::Vuln', host: host, service: svc, name: 'SMB Issue')
      expect(vuln).to receive(:destroy)

      allow(svc).to receive(:vulns).and_return(double('VulnsScope', find_by_name: vuln))
      host_services = double('HostServices')
      allow(host_services).to receive(:where).with({ port: 445, proto: 'tcp' }).and_return(relation_class.new([svc]))
      allow(host).to receive(:services).and_return(host_services)

      hosts_scope = double('HostsScope')
      allow(hosts_scope).to receive(:where).with({ address: ['192.0.2.40'] }).and_return(relation_class.new([host]))
      allow(workspace).to receive(:hosts).and_return(hosts_scope)

      result = rpc_db.rpc_del_vuln({ addresses: ['192.0.2.40'], port: 445, proto: 'tcp', name: 'SMB Issue' })

      expect(result).to eq({ result: 'success', deleted: [{ address: '192.0.2.40', port: 445, proto: 'tcp', name: 'SMB Issue' }] })
    end
  end

  describe '#rpc_get_vuln' do
    it 'returns vulnerabilities when filtering by service proto and port' do
      host = double('Mdm::Host', address: '192.0.2.50')
      svc = double('Mdm::Service', port: 8080, proto: 'tcp')
      vuln = stub_record_attributes(
        double('Mdm::Vuln', host: host, service: svc, refs: []),
        created_at: Time.at(1_700_000_000),
        updated_at: Time.at(1_700_000_000),
        name: 'HTTP Issue',
        info: 'Info'
      )
      allow(svc).to receive(:vulns).and_return(relation_class.new([vuln]))
      allow(host).to receive(:services).and_return(double('HostServices', find_by_proto_and_port: svc))
      allow(db_manager).to receive(:get_host).and_return(host)

      result = rpc_db.rpc_get_vuln({ host: '192.0.2.50', proto: 'tcp', port: 8080 })

      expect(result[:vuln].first).to include(name: 'HTTP Issue', port: 8080)
    end
  end

  describe '#rpc_del_client' do
    it 'normalizes string-keyed options for opts_to_hosts and destroys Enumerable clients' do
      host = double('Mdm::Host', address: '192.0.2.60')
      client = double('Mdm::Client', host: host, ua_string: 'Mozilla/5.0')
      expect(client).to receive(:destroy)

      clients_scope = double('ClientsScope')
      allow(clients_scope).to receive(:where).with({ ua_name: 'Firefox' }).and_return(relation_class.new([client]))
      allow(host).to receive(:clients).and_return(clients_scope)

      allow(workspace).to receive(:hosts).and_return(double('HostsScope', find_by_address: host))

      result = rpc_db.rpc_del_client({ 'host' => '192.0.2.60', 'ua_name' => 'Firefox' })

      expect(result).to eq({ result: 'success', deleted: [{ address: '192.0.2.60', ua_string: 'Mozilla/5.0' }] })
    end

    it 'preserves the initially resolved workspace for host lookups when no workspace is passed' do
      other_workspace = double('Mdm::Workspace', name: 'other')
      host = double('Mdm::Host', address: '192.0.2.61')
      client = double('Mdm::Client', host: host, ua_string: 'Curl/8.0')
      expect(client).to receive(:destroy)

      allow(host).to receive(:clients).and_return(relation_class.new([client]))
      allow(workspace).to receive(:hosts).and_return(double('HostsScope', find_by_address: host))
      expect(other_workspace).not_to receive(:hosts)
      allow(db_manager).to receive(:workspace).and_return(workspace, other_workspace)

      result = rpc_db.rpc_del_client({ 'host' => '192.0.2.61' })

      expect(result).to eq({ result: 'success', deleted: [{ address: '192.0.2.61', ua_string: 'Curl/8.0' }] })
    end
  end
end
