# -*- coding: binary -*-

require 'spec_helper'

# A behavioral contract for the OPC-UA endpoint scanner, written against the
# implementation that parsed the protocol inline and kept unchanged across the
# port onto Rex::Proto::OpcUa.
#
# The point of it is that the port is invisible from outside the module: the
# same captured server produces the same console narration, in the same order,
# and the same rows in the database. Everything asserted here is either a string
# a user reads, a value the documentation describes, or a ceiling that is the
# only thing standing between a hostile response and unbounded allocation.
#
# The whole conversation is replayed from spec/file_fixtures/opc_ua, so this
# exercises the real HEL, OPN and GetEndpoints handling end to end rather than
# any one method of it. See spec/file_fixtures/opc_ua/README.md for provenance.
RSpec.shared_context 'an opcua_endpoint_enum replay' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:scanner) do
    load_and_create_module(
      module_type: 'auxiliary',
      reference_name: 'scanner/scada/opcua_endpoint_enum'
    )
  end

  def fixture(name)
    File.binread(File.join(FILE_FIXTURES_PATH, 'opc_ua', name))
  end

  let(:ack) { fixture('ack_node_opcua.bin') }
  let(:open_response) { fixture('open_secure_channel_response_node_opcua.bin') }
  let(:get_endpoints_response) { fixture('get_endpoints_response_node_opcua.bin') }

  # Everything the server says, in the order it says it. The module reads
  # exactly what it needs before sending the next request, so one buffer serves
  # the whole exchange.
  let(:conversation) { ack + open_response + get_endpoints_response }

  # Stands in for the module's socket. Only put and get_once are used, and
  # get_once returns nil once the bytes run out, which is what a Rex socket does
  # when nothing arrives before its timeout.
  let(:sent) { [] }

  # Each element is the length a read asked for, so a ceiling can be shown to
  # bite before the module allocates anything on the strength of the number the
  # server sent.
  let(:reads) { [] }

  def socket_over(bytes)
    written = sent
    asked = reads
    Class.new do
      define_method(:initialize) { @buffer = bytes.dup.b }
      define_method(:put) { |data| written << data.dup.b }
      define_method(:get_once) do |length, _timeout = nil|
        asked << length
        @buffer.empty? ? nil : @buffer.slice!(0, length)
      end
    end.new
  end

  # Console narration, captured as [level, message] before
  # Msf::Auxiliary::Scanner prepends the ip:port that the documentation shows.
  let(:output) { [] }

  # Database writes, captured as [method, arguments].
  let(:reports) { [] }

  before do
    scanner.datastore['RHOST'] = '192.0.2.1'
    scanner.datastore['RPORT'] = 4840
    scanner.datastore['VERBOSE'] = true

    allow(scanner).to receive(:connect)
    allow(scanner).to receive(:disconnect)

    %i[print_status print_good print_error print_warning vprint_status vprint_good vprint_error].each do |level|
      allow(scanner).to receive(level) { |message| output << [level, message] }
    end

    %i[report_service report_note report_vuln].each do |report|
      allow(scanner).to receive(report) { |args| reports << [report, args] }
    end
  end

  def run_against(bytes)
    allow(scanner).to receive(:sock).and_return(socket_over(bytes))
    scanner.run_host('192.0.2.1')
  end

  def report_for(kind)
    reports.find { |name, _| name == kind }&.last
  end
end

RSpec.describe 'scanner/scada/opcua_endpoint_enum' do
  include_context 'an opcua_endpoint_enum replay'

  describe 'a successful enumeration of the captured server' do
    before { run_against(conversation) }

    # Constraint 1. Every one of these appears in the Scenarios section of
    # documentation/modules/auxiliary/scanner/scada/opcua_endpoint_enum.md. A
    # change here means the documentation is wrong, silently.
    it 'narrates the scan with the exact strings the documentation shows' do
      expect(output).to eq [
        [:vprint_good, 'OPC-UA Hello acknowledged, opening secure channel'],
        [:print_good, 'OPC-UA server enumerated - 7 endpoint(s), 1 unauthenticated and unencrypted'],
        [:print_status, '  [0] opc.tcp://ua-node:4840/UA/BackdraftTest'],
        [:print_status, '      security: None/None  identity: UserName, Certificate, Anonymous'],
        [:print_warning, '      endpoint accepts anonymous clients over an unencrypted channel'],
        [:print_status, '  [1] opc.tcp://ua-node:4840/UA/BackdraftTest'],
        [:print_status, '      security: Basic256Sha256/Sign  identity: UserName, Certificate, Anonymous'],
        [:print_status, '  [2] opc.tcp://ua-node:4840/UA/BackdraftTest'],
        [:print_status, '      security: Aes128_Sha256_RsaOaep/Sign  identity: UserName, Certificate, Anonymous'],
        [:print_status, '  [3] opc.tcp://ua-node:4840/UA/BackdraftTest'],
        [:print_status, '      security: Aes256_Sha256_RsaPss/Sign  identity: UserName, Certificate, Anonymous'],
        [:print_status, '  [4] opc.tcp://ua-node:4840/UA/BackdraftTest'],
        [:print_status, '      security: Basic256Sha256/SignAndEncrypt  identity: UserName, Certificate, Anonymous'],
        [:print_status, '  [5] opc.tcp://ua-node:4840/UA/BackdraftTest'],
        [
          :print_status,
          '      security: Aes128_Sha256_RsaOaep/SignAndEncrypt  identity: UserName, Certificate, Anonymous'
        ],
        [:print_status, '  [6] opc.tcp://ua-node:4840/UA/BackdraftTest'],
        [
          :print_status,
          '      security: Aes256_Sha256_RsaPss/SignAndEncrypt  identity: UserName, Certificate, Anonymous'
        ],
        [:print_status, '  ApplicationUri: urn:ua-node:NodeOPCUA-Server'],
        [:print_status, '  ProductUri: NodeOPCUA-Server']
      ]
    end

    # Part 6 section 7.1.2.3 reads a zero MaxMessageSize or MaxChunkCount as
    # "the Client has no limit", which would decline the server side protection
    # while the module applied the same limits locally anyway. Sending the real
    # figures lets a cooperative server stop first.
    it 'advertises the ceilings it enforces rather than declining the protection' do
      hello = Rex::Proto::OpcUa::Tcp::HelloMessage.read(sent.first.byteslice(8..))

      expect(hello.max_message_size.snapshot).to eq Rex::Proto::OpcUa::Tcp::MAX_MESSAGE_SIZE
      expect(hello.max_chunk_count.snapshot).to eq Rex::Proto::OpcUa::Tcp::MAX_CHUNKS
      expect(hello.receive_buffer_size.snapshot).to be_positive
    end

    it 'sends a HEL, an OPN, a GetEndpoints MSG and a CLO, in that order' do
      expect(sent.map { |frame| frame.byteslice(0, 4) }).to eq %w[HELF OPNF MSGF CLOF]
    end

    # The declared size of every request has to match what was actually written,
    # or the server reads the next request as the tail of this one.
    it 'declares a MessageSize matching the bytes it wrote' do
      expect(sent.map { |frame| frame.byteslice(4, 4).unpack1('V') }).to eq sent.map(&:bytesize)
    end

    # The channel the server issued has to be quoted back on every message sent
    # on it. Both are 6 and 1 in the capture.
    it 'quotes the SecureChannelId and TokenId the server issued' do
      expect(sent.drop(2).map { |frame| frame.byteslice(8, 8).unpack('V2') }).to eq [[6, 1], [6, 1]]
    end

    it 'reports the service' do
      expect(report_for(:report_service)).to eq(
        host: '192.0.2.1',
        port: 4840,
        proto: 'tcp',
        name: 'opc-ua',
        info: 'OPC-UA server, 7 endpoint(s), ApplicationUri urn:ua-node:NodeOPCUA-Server'
      )
    end

    it 'reports the vulnerability for the unauthenticated endpoint' do
      vuln = report_for(:report_vuln)

      expect(vuln[:host]).to eq '192.0.2.1'
      expect(vuln[:port]).to eq 4840
      expect(vuln[:proto]).to eq 'tcp'
      expect(vuln[:name]).to eq 'OPC-UA endpoint accepting anonymous identity without encryption'
      expect(vuln[:info]).to eq '1 of 7 advertised endpoint(s) offer the Anonymous user identity token ' \
                                'with no message security (policy/mode None/None); ' \
                                'read from the GetEndpoints advertisement, not verified by connecting'
    end

    # Constraint 3. report_note serializes this into the database and the
    # documentation describes its shape, so the keys, their order and the types
    # of their values are all part of the contract.
    describe 'the opcua.endpoints note' do
      let(:note) { report_for(:report_note) }
      let(:endpoints) { note[:data][:endpoints] }

      it 'is filed under the documented type with the documented update policy' do
        expect(note[:host]).to eq '192.0.2.1'
        expect(note[:port]).to eq 4840
        expect(note[:proto]).to eq 'tcp'
        expect(note[:type]).to eq 'opcua.endpoints'
        expect(note[:update]).to eq :unique_data
      end

      it 'carries one entry per endpoint' do
        expect(endpoints.length).to eq 7
      end

      it 'keys every endpoint identically, in the documented order' do
        expect(endpoints.map(&:keys).uniq).to eq [
          %i[
            endpoint_url
            application_uri
            product_uri
            application_name
            server_certificate_len
            security_mode
            security_mode_name
            security_policy_uri
            security_policy_name
            user_tokens
            security_level
          ]
        ]
      end

      it 'keys every user token identically, in the documented order' do
        expect(endpoints.flat_map { |ep| ep[:user_tokens].map(&:keys) }.uniq)
          .to eq [%i[policy_id token_type token_type_name]]
      end

      it 'gives every value the documented type' do
        endpoints.each do |ep|
          expect(ep[:endpoint_url]).to be_a String
          expect(ep[:application_uri]).to be_a String
          expect(ep[:product_uri]).to be_a String
          expect(ep[:application_name]).to be_a String
          expect(ep[:server_certificate_len]).to be_an Integer
          expect(ep[:security_mode]).to be_an Integer
          expect(ep[:security_mode_name]).to be_a String
          expect(ep[:security_policy_uri]).to be_a String
          expect(ep[:security_policy_name]).to be_a String
          expect(ep[:user_tokens]).to be_an Array
          expect(ep[:security_level]).to be_an Integer

          ep[:user_tokens].each do |token|
            expect(token[:policy_id]).to be_a String
            expect(token[:token_type]).to be_an Integer
            expect(token[:token_type_name]).to be_a String
          end
        end
      end

      it 'carries the values the captured server sent' do
        expect(endpoints.map { |ep| ep[:security_mode_name] })
          .to eq %w[None Sign Sign Sign SignAndEncrypt SignAndEncrypt SignAndEncrypt]
        expect(endpoints.map { |ep| ep[:security_policy_name] })
          .to eq %w[
            None Basic256Sha256 Aes128_Sha256_RsaOaep Aes256_Sha256_RsaPss
            Basic256Sha256 Aes128_Sha256_RsaOaep Aes256_Sha256_RsaPss
          ]
        expect(endpoints.map { |ep| ep[:security_level] }).to eq [1, 106, 105, 107, 206, 205, 207]
        expect(endpoints.map { |ep| ep[:user_tokens].length }).to eq [5, 3, 3, 3, 3, 3, 3]
      end

      # server_certificate_len is a length rather than the certificate itself,
      # so the note stays small and carries no key material into the database.
      it 'records the certificate length rather than the certificate' do
        expect(endpoints.map(&:keys).flatten).not_to include :server_certificate
        expect(endpoints.map { |ep| ep[:server_certificate_len] }).to all(eq(1078))
      end

      it 'names the token types the first endpoint accepts' do
        expect(endpoints.first[:user_tokens].map { |token| token[:token_type_name] })
          .to eq %w[UserName UserName Certificate Certificate Anonymous]
      end

      it 'records the policy ids verbatim' do
        expect(endpoints.first[:user_tokens].map { |token| token[:policy_id] }).to eq %w[
          username_basic256Sha256
          username_aes128Sha256RsaOaep
          certificate_basic256Sha256
          certificate_aes128Sha256RsaOaep
          anonymous
        ]
      end
    end
  end

  # Constraint 1 again, for the paths that produce no endpoints. These strings
  # are what a user sees against a host that is not an OPC-UA server, or is one
  # that will not talk, and they are the ones the documentation quotes.
  describe 'the paths that give up' do
    it 'says so when the host never answers the Hello' do
      run_against(''.b)

      expect(output).to eq [[:vprint_status, 'No OPC-UA response to HEL']]
    end

    it 'reports an ERR in answer to the Hello with its StatusCode name' do
      err = 'ERRF'.b + [16].pack('V') + [0x807D0000].pack('V') + [-1].pack('l<')
      run_against(err)

      expect(output).to eq [[:print_status, 'OPC-UA server present but refused the Hello - Bad_TcpServerTooBusy']]
    end

    it 'reports an ERR reason when the server supplies one' do
      reason = 'too many clients'
      err = 'ERRF'.b + [16 + reason.bytesize].pack('V') +
            [0x807D0000].pack('V') + [reason.bytesize].pack('l<') + reason
      run_against(err)

      expect(output).to eq [
        [:print_status, "OPC-UA server present but refused the Hello - Bad_TcpServerTooBusy - #{reason}"]
      ]
    end

    it 'says so when something that is not OPC-UA answers' do
      run_against('HTTP'.b + [47].pack('V') + ('x' * 39))

      expect(output).to eq [[:vprint_status, 'Non-OPC-UA response (type="HTT")']]
    end

    # 'no response' is the detail wording for a channel that never opens.
    it "uses 'no response' as the detail when the channel never opens" do
      run_against(ack)

      expect(output).to eq [
        [:vprint_good, 'OPC-UA Hello acknowledged, opening secure channel'],
        [
          :print_status,
          'OpenSecureChannel with SecurityPolicy=None failed (no response); endpoints cannot be enumerated'
        ]
      ]
    end

    it "uses 'no response' as the detail when GetEndpoints goes unanswered" do
      run_against(ack + open_response)

      expect(output.last).to eq [:print_error, 'GetEndpoints failed: no response']
    end

    it 'writes nothing to the database when it gives up' do
      run_against(ack)

      expect(reports).to be_empty
    end
  end

  # Constraint 2. Msf::Auxiliary::Scanner rescues ::RuntimeError in its per host
  # loop and re-raises it, which ends the sweep rather than moving to the next
  # host. Every error the library raises is one, so run_host has to contain them
  # or a single malformed server takes the whole scan down with it.
end

# The bounds that stop a hostile server, split into a group of their own so
# neither exceeds the block length the project's RuboCop configuration allows.
RSpec.describe 'scanner/scada/opcua_endpoint_enum bounds' do
  include_context 'an opcua_endpoint_enum replay'

  describe 'containing library errors' do
    it 'raises errors that Msf::Auxiliary::Scanner would re-raise out of its host loop' do
      expect(Rex::Proto::OpcUa::Error::OpcUaError.ancestors).to include ::RuntimeError
    end

    it 'does not let a library error escape run_host' do
      allow(scanner).to receive(:report_endpoints)
        .and_raise(Rex::Proto::OpcUa::Error::FramingError, 'escaped')

      expect { run_against(conversation) }.not_to raise_error
    end

    it 'does not let a malformed record escape run_host' do
      allow(scanner).to receive(:report_endpoints).and_raise(BinData::ValidityError, 'escaped')

      expect { run_against(conversation) }.not_to raise_error
    end

    it 'disconnects even when an error escapes' do
      allow(scanner).to receive(:report_endpoints)
        .and_raise(Rex::Proto::OpcUa::Error::FramingError, 'escaped')

      expect(scanner).to receive(:disconnect)
      run_against(conversation)
    end
  end

  # Constraint 4. These are the only thing between the module and a response
  # that claims to be larger than memory.
  describe 'the ceilings on a hostile response' do
    it 'keeps a chunk ceiling of 4 MiB' do
      expect(Rex::Proto::OpcUa::Tcp::MAX_CHUNK_SIZE).to eq 4 * 1024 * 1024
    end

    # The one bwatters found missing: bounding a chunk and bounding the number
    # of chunks leaves the size of what they add up to unbounded.
    it 'keeps a cumulative ceiling of 4 MiB on a reassembled message' do
      expect(Rex::Proto::OpcUa::Tcp::MAX_MESSAGE_SIZE).to eq 4 * 1024 * 1024
    end

    it 'keeps a chunk ceiling of 64' do
      expect(Rex::Proto::OpcUa::Tcp::MAX_CHUNKS).to eq 64
    end

    it 'keeps an endpoint ceiling of 64' do
      expect(Rex::Proto::OpcUa::Services::MAX_ENDPOINTS).to eq 64
    end

    it 'keeps a ceiling of 512 on every other array' do
      expect(Rex::Proto::OpcUa::Types::OpcUaArray::DEFAULT_MAX_LENGTH).to eq 512
    end

    # The arrays nested inside the endpoint array carry their own, tighter
    # ceilings, because the endpoint ceiling does not bound them: without these
    # the worst case is 64 endpoints times 512 elements.
    it 'caps the arrays nested inside an endpoint below the general ceiling' do
      expect(Rex::Proto::OpcUa::Services::MAX_USER_TOKENS)
        .to be <= Rex::Proto::OpcUa::Types::OpcUaArray::DEFAULT_MAX_LENGTH
      expect(Rex::Proto::OpcUa::Services::MAX_DISCOVERY_URLS)
        .to be <= Rex::Proto::OpcUa::Types::OpcUaArray::DEFAULT_MAX_LENGTH
    end

    # The read that matters is the one that never happens: the size is believed
    # only far enough to reject it, so the header is read and nothing else.
    it 'never reads the body of a message that declares more than the ceiling' do
      run_against('ACKF'.b + [Rex::Proto::OpcUa::Tcp::MAX_CHUNK_SIZE + 1].pack('V'))

      expect(reads).to eq [Rex::Proto::OpcUa::Tcp::HEADER_LEN]
      expect(output).to eq [[:vprint_status, 'No OPC-UA response to HEL']]
    end

    it 'gives up on a response that never sends a final chunk' do
      chunk = 'MSGC'.b + [8 + 16 + 1].pack('V') + [6, 1, 1, 1].pack('V4') + 'x'
      run_against(ack + open_response + (chunk * Rex::Proto::OpcUa::Tcp::MAX_CHUNKS))

      expect(output.last).to eq [:print_error, 'GetEndpoints failed: response exceeded the 64 chunk ceiling']
    end

    # The endpoint count sits 52 bytes into the captured message, after the
    # framing, the TypeId and the ResponseHeader. Claiming one more than the
    # ceiling has to fail before a single EndpointDescription is built.
    it 'refuses an endpoint count above the ceiling' do
      oversize = get_endpoints_response.dup
      oversize[52, 4] = [Rex::Proto::OpcUa::Services::MAX_ENDPOINTS + 1].pack('l<')
      run_against(ack + open_response + oversize)

      expect(output.last.first).to eq :print_error
      expect(output.last.last).to start_with 'Malformed OPC-UA response: array length 65 exceeds'
    end

    it 'writes nothing to the database when a response is refused' do
      oversize = get_endpoints_response.dup
      oversize[52, 4] = [Rex::Proto::OpcUa::Services::MAX_ENDPOINTS + 1].pack('l<')
      run_against(ack + open_response + oversize)

      expect(reports).to be_empty
    end
  end

  # The handshake decides how large a chunk this module will accept for the rest
  # of the connection, so what the server says in its Acknowledge has to be
  # checked rather than taken.
  describe 'the negotiated chunk size' do
    def ack_frame(send_buffer_size)
      'ACKF'.b + [28].pack('V') + [0, 65_535, send_buffer_size, 0, 0].pack('V5')
    end

    it 'refuses a server that answers the Hello with an absurd buffer size' do
      run_against(ack_frame(0xFFFFFFFF))

      expect(output).to eq [
        [
          :print_status, 'OPC-UA handshake rejected - server advertised a SendBufferSize of 4294967295, ' \
                        'outside 1..4194304'
        ]
      ]
    end

    it 'refuses a server that answers with a buffer size of zero' do
      run_against(ack_frame(0))

      expect(output.first.first).to eq :print_status
      expect(output.first.last).to include 'SendBufferSize of 0'
    end

    it 'stops before opening a channel when the handshake is refused' do
      run_against(ack_frame(0xFFFFFFFF))

      expect(sent.map { |frame| frame.byteslice(0, 4) }).to eq %w[HELF]
      expect(reports).to be_empty
    end

    # The captured server agrees to 65535, so from that point a chunk larger
    # than the module said it could take is refused even though the standing
    # 4 MiB ceiling would have allowed it.
    it 'bounds later chunks by what the server agreed to' do
      oversize = 'MSGF'.b + [70_000].pack('V')
      run_against(ack + open_response + oversize)

      expect(output.last).to eq [:print_error, 'GetEndpoints failed: message size 70000 outside 8..65535']
    end

    it 'takes the size from the captured Acknowledge' do
      run_against(conversation)
      acknowledge = Rex::Proto::OpcUa::Tcp::AcknowledgeMessage.read(ack[8..])

      expect(acknowledge.send_buffer_size.snapshot).to eq 65_535
    end
  end
end

# The channel is the server's resource from the moment it issues a token. A
# scan that stops after that point - for any reason - still has to give it
# back, or the server holds it for the full lifetime the OPN asked for.
RSpec.describe 'scanner/scada/opcua_endpoint_enum channel release' do
  include_context 'an opcua_endpoint_enum replay'

  def frames
    sent.map { |frame| frame.byteslice(0, 4) }
  end

  def msg_with(payload)
    body = [6, 1, 2, 2].pack('V4') + payload
    'MSGF'.b + [8 + body.bytesize].pack('V') + body
  end

  def service_fault(status)
    Rex::Proto::OpcUa::Types::OpcUaNodeId.four_byte_binary(Rex::Proto::OpcUa::Enums::NodeIds::SERVICE_FAULT) +
      Rex::Proto::OpcUa::Services::ServiceFault.new(
        response_header: { timestamp: 0, request_handle: 2, service_result: status }
      ).to_binary_s
  end

  it 'releases the channel when GetEndpoints goes unanswered' do
    run_against(ack + open_response)

    expect(frames).to eq %w[HELF OPNF MSGF CLOF]
  end

  it 'releases the channel when GetEndpoints is refused with a ServiceFault' do
    run_against(ack + open_response + msg_with(service_fault(0x800B0000)))

    expect(output.last).to eq [:print_error, 'GetEndpoints ServiceResult=0x800B0000']
    expect(frames).to eq %w[HELF OPNF MSGF CLOF]
  end

  it 'releases the channel when the server returns no endpoints' do
    empty = get_endpoints_response.byteslice(0, 52) + [0].pack('l<')
    empty[4, 4] = [empty.bytesize].pack('V')
    run_against(ack + open_response + empty)

    expect(output.last).to eq [:print_status, 'OPC-UA server returned no endpoints']
    expect(frames).to eq %w[HELF OPNF MSGF CLOF]
  end

  it 'releases the channel when a response will not decode' do
    oversize = get_endpoints_response.dup
    oversize[52, 4] = [Rex::Proto::OpcUa::Services::MAX_ENDPOINTS + 1].pack('l<')
    run_against(ack + open_response + oversize)

    expect(frames).to eq %w[HELF OPNF MSGF CLOF]
  end

  it 'releases the channel when an error escapes the scan' do
    allow(scanner).to receive(:report_endpoints)
      .and_raise(Rex::Proto::OpcUa::Error::FramingError, 'escaped')
    run_against(conversation)

    expect(frames).to eq %w[HELF OPNF MSGF CLOF]
  end

  it 'releases the channel once, not twice, after a successful scan' do
    run_against(conversation)

    expect(frames.count('CLOF')).to eq 1
  end

  # No token, no channel: there is nothing to close and nothing to quote a
  # CLO with.
  it 'sends no CLO when the channel never opened' do
    run_against(ack)

    expect(frames).to eq %w[HELF OPNF]
  end

  # The peer that stopped answering GetEndpoints may also have stopped
  # accepting writes. The CLO is attempted, fails, and the socket is still
  # released.
  it 'still disconnects when the CLO cannot be written' do
    socket = socket_over(ack + open_response)
    allow(socket).to receive(:put).and_wrap_original do |original, data|
      raise ::Errno::EPIPE if data.start_with?('CLO')

      original.call(data)
    end
    allow(scanner).to receive(:sock).and_return(socket)

    expect(scanner).to receive(:disconnect)
    expect { scanner.run_host('192.0.2.1') }.not_to raise_error
  end
end

# Which endpoints count as weak. The values tested are the ones the server
# sent, never the names derived from them for display.
RSpec.describe 'scanner/scada/opcua_endpoint_enum security judgment' do
  include_context 'an opcua_endpoint_enum replay'

  let(:none_uri) { Rex::Proto::OpcUa::Enums::NONE_POLICY_URI }
  let(:basic256) { 'http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256' }

  def endpoint(mode, policy_uri)
    { security_mode: mode, security_policy_uri: policy_uri }
  end

  it 'counts MessageSecurityMode None as unsecured' do
    expect(scanner.unsecured?(endpoint(1, none_uri))).to be true
  end

  # Part 7's None policy names no signing or encryption algorithm, so a Sign
  # endpoint under it is no more protected than mode None. Part 2, section 4.8
  # does not forbid a server from advertising one.
  it 'counts the None policy as unsecured whatever mode is advertised with it' do
    expect(scanner.unsecured?(endpoint(2, none_uri))).to be true
    expect(scanner.unsecured?(endpoint(3, none_uri))).to be true
  end

  it 'does not count Sign or SignAndEncrypt under a real policy' do
    expect(scanner.unsecured?(endpoint(2, basic256))).to be false
    expect(scanner.unsecured?(endpoint(3, basic256))).to be false
  end

  # The display name of an unrecognized mode is "Unknown(n)", and the display
  # name of a policy is whatever follows its last "#". Neither can be None by
  # accident when the raw values are what is compared.
  it 'is not fooled by a policy URI that only ends in #None' do
    expect(scanner.unsecured?(endpoint(3, 'http://example.invalid/policy#None'))).to be false
  end

  it 'does not count an Invalid or unrecognized mode' do
    expect(scanner.unsecured?(endpoint(0, basic256))).to be false
    expect(scanner.unsecured?(endpoint(9, basic256))).to be false
  end
end

# What a server chooses to put in its endpoint descriptions reaches the
# console. These drive report_endpoints directly with a hostile description,
# since the captured server's are well behaved.
RSpec.describe 'scanner/scada/opcua_endpoint_enum console output' do
  include_context 'an opcua_endpoint_enum replay'

  let(:hostile) { "x\r\n[+] 192.0.2.9:4840 - Forged\e[2K" }
  let(:endpoint) do
    {
      endpoint_url: "opc.tcp://#{hostile}",
      application_uri: "urn:#{hostile}",
      product_uri: "product#{hostile}",
      security_mode: 3,
      security_mode_name: 'SignAndEncrypt',
      security_policy_uri: "http://example.invalid/policy##{hostile}",
      security_policy_name: hostile,
      user_tokens: [{ policy_id: 'p', token_type: 1, token_type_name: 'UserName' }]
    }
  end

  before { scanner.report_endpoints('192.0.2.1', [endpoint]) }

  it 'escapes every server-supplied field on the console' do
    lines = output.map(&:last)

    expect(lines.join).not_to match(/[\r\n\e]/)
    expect(lines).to include '  [0] opc.tcp://x\x0D\x0A[+] 192.0.2.9:4840 - Forged\x1B[2K'
  end

  it 'escapes the ApplicationUri and ProductUri lines' do
    expect(output).to include [:print_status, '  ApplicationUri: urn:x\x0D\x0A[+] 192.0.2.9:4840 - Forged\x1B[2K']
    expect(output).to include [:print_status, '  ProductUri: productx\x0D\x0A[+] 192.0.2.9:4840 - Forged\x1B[2K']
  end

  # The service info is a one-line summary the services view prints as it is.
  it 'escapes the ApplicationUri in the service info' do
    expect(report_for(:report_service)[:info])
      .to eq 'OPC-UA server, 1 endpoint(s), ApplicationUri urn:x\x0D\x0A[+] 192.0.2.9:4840 - Forged\x1B[2K'
  end

  # The note is the discovery record; it keeps what the server sent.
  it 'stores the raw values' do
    stored = report_for(:report_note)[:data][:endpoints].first

    expect(stored[:endpoint_url]).to eq "opc.tcp://#{hostile}"
    expect(stored[:application_uri]).to eq "urn:#{hostile}"
  end
end

# The vulnerability record names the condition that matched. Endpoint
# descriptions are built directly, since the captured server advertises only
# the ordinary None/None case.
RSpec.describe 'scanner/scada/opcua_endpoint_enum vulnerability record' do
  include_context 'an opcua_endpoint_enum replay'

  def endpoint(policy_name, mode, mode_name, token_type)
    {
      endpoint_url: 'opc.tcp://192.0.2.1:4840',
      security_mode: mode,
      security_mode_name: mode_name,
      security_policy_uri: "http://opcfoundation.org/UA/SecurityPolicy##{policy_name}",
      security_policy_name: policy_name,
      user_tokens: [{ policy_id: 'p', token_type: token_type, token_type_name: 'x' }]
    }
  end

  let(:none_sign) { endpoint('None', 2, 'Sign', 0) }
  let(:none_none) { endpoint('None', 1, 'None', 0) }
  let(:secured) { endpoint('Basic256Sha256', 3, 'SignAndEncrypt', 0) }

  def info_for(endpoints)
    scanner.report_endpoints('192.0.2.1', endpoints)
    report_for(:report_vuln)&.fetch(:info)
  end

  # Before, this case was recorded as "MessageSecurityMode None", which the
  # endpoint's mode is not.
  it 'names the policy when only the policy matched' do
    expect(info_for([none_sign, secured])).to include '(policy/mode None/Sign)'
    expect(info_for([none_sign, secured])).not_to include 'MessageSecurityMode None'
  end

  it 'names each distinct pair once when several matched' do
    expect(info_for([none_none, none_sign, none_none])).to include '(policy/mode None/None, None/Sign)'
  end

  # The policy name is the tail of a URI the server chose, and the vulns view
  # prints the info as it is.
  it 'escapes a server-supplied policy name' do
    hostile = endpoint("None\r\n[+] Forged", 1, 'None', 0)

    expect(info_for([hostile])).to include '(policy/mode None\x0D\x0A[+] Forged/None)'
  end

  it 'says the finding is advertised and not verified' do
    expect(info_for([none_none])).to end_with 'read from the GetEndpoints advertisement, not verified by connecting'
  end

  # Unsecured is not enough on its own: the Anonymous token is the other half.
  it 'records nothing for a None-policy endpoint that does not offer Anonymous' do
    expect(info_for([endpoint('None', 2, 'Sign', 1)])).to be_nil
  end
end

# The module's own metadata, read off a freshly loaded instance rather than one
# the replay context has configured.
RSpec.describe 'scanner/scada/opcua_endpoint_enum metadata' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject(:fresh) do
    load_and_create_module(module_type: 'auxiliary', reference_name: 'scanner/scada/opcua_endpoint_enum')
  end

  # The include order guard: OpcUaClient has to follow Tcp for its
  # Opt::RPORT(4840) to replace the one Tcp registers. Reordering the other
  # mixins around it must not move it ahead of Tcp.
  it 'defaults RPORT to the IANA OPC-UA port' do
    expect(fresh.datastore['RPORT']).to eq 4840
  end
end
