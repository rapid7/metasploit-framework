require 'rspec'
require 'stringio'

RSpec.describe 'IPMI Dump Hashes Scanner' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject do
    load_and_create_module(
      module_type: 'auxiliary',
      reference_name: 'scanner/ipmi/ipmi_dumphashes'
    )
  end

  let(:udp_sock) do
    instance_double(Rex::Socket::Udp)
  end

  before do
    subject.datastore['USER_FILE'] = 'users.txt'
    subject.datastore['PASS_FILE'] = 'passwords.txt'
    subject.datastore['CRACK_COMMON'] = false
    subject.datastore['SESSION_MAX_ATTEMPTS'] = 1
    subject.datastore['SESSION_RETRY_DELAY'] = 0
    subject.datastore['RHOST'] = '192.0.2.1'
    subject.datastore['RPORT'] = 623

    allow(File).to receive(:open).with('users.txt', 'rb').and_yield(StringIO.new("admin\nroot\n"))
    allow(File).to receive(:open).with('passwords.txt', 'rb').and_yield(StringIO.new("password\n"))
    allow(Rex::Socket::Udp).to receive(:create).and_return(udp_sock)
    allow(subject).to receive(:add_socket)
    allow(subject).to receive(:ipmi_status)
    allow(subject).to receive(:ipmi_error)
    allow(subject).to receive(:ipmi_good)
    allow(subject).to receive(:report_hash).and_return(1)
    allow(subject).to receive(:report_vuln)
    allow(subject).to receive(:report_cracked_cred)
    allow(subject).to receive(:write_output_files)
    allow(subject).to receive(:sleep)
    allow(Rex).to receive(:sleep)
  end

  describe '#run_host' do
    it 'stops username enumeration when the host never answers the first open-session probe' do
      allow(udp_sock).to receive(:sendto)
      allow(udp_sock).to receive(:timed_recvfrom).and_return(nil)

      expect(udp_sock).to receive(:sendto).exactly(3).times

      subject.run_host('192.0.2.1')
    end

    it 'binds the UDP socket to 0.0.0.0 for an IPv4 target' do
      allow(udp_sock).to receive(:sendto)
      allow(udp_sock).to receive(:timed_recvfrom).and_return(nil)

      expect(Rex::Socket::Udp).to receive(:create).with(hash_including('LocalHost' => '0.0.0.0')).and_return(udp_sock)

      subject.run_host('192.0.2.1')
    end

    it 'binds the UDP socket to :: for an IPv6 target' do
      subject.datastore['RHOST'] = '2001:db8::1'
      allow(udp_sock).to receive(:sendto)
      allow(udp_sock).to receive(:timed_recvfrom).and_return(nil)

      expect(Rex::Socket::Udp).to receive(:create).with(hash_including('LocalHost' => '::')).and_return(udp_sock)

      subject.run_host('2001:db8::1')
    end

    it 'asks for the interface instead of probing a link-local target without one' do
      expect(Rex::Socket::Udp).not_to receive(:create)
      expect(subject).to receive(:print_error).with(/fe80::1%eth0/)

      subject.run_host('fe80::1')
    end

    it 'probes a link-local target with an interface' do
      subject.datastore['RHOST'] = 'fe80::1%eth0'
      allow(udp_sock).to receive(:sendto)
      allow(udp_sock).to receive(:timed_recvfrom).and_return(nil)

      expect(Rex::Socket::Udp).to receive(:create).with(hash_including('LocalHost' => '::')).and_return(udp_sock)

      subject.run_host('fe80::1%eth0')
    end
  end

  describe '#write_output_files' do
    it 'keeps colons out of the host prefix for an IPv6 target' do
      hashcat = StringIO.new
      john = StringIO.new
      subject.datastore['OUTPUT_HASHCAT_FILE'] = 'hashcat.txt'
      subject.datastore['OUTPUT_JOHN_FILE'] = 'john.txt'
      allow(subject).to receive(:write_output_files).and_call_original
      allow(File).to receive(:open).with('hashcat.txt', 'ab').and_yield(hashcat)
      allow(File).to receive(:open).with('john.txt', 'ab').and_yield(john)

      subject.write_output_files('2001:db8::1', 'admin', 'aa', 'bb')

      expect(hashcat.string).to eq("2001-db8--1 admin:aa:bb\n")
      expect(john.string).to eq("2001-db8--1 admin:$rakp$aa$bb\n")
    end
  end
end
