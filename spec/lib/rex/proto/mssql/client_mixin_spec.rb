# -*- coding: binary -*-

require 'spec_helper'
require 'timeout'
require 'rex/proto/mssql/client'

RSpec.describe Rex::Proto::MSSQL::ClientMixin do
  let(:client) { Rex::Proto::MSSQL::Client.allocate }

  describe '#mssql_parse_order' do
    let(:info) { { errors: [] } }

    it 'consumes the ORDER token data and returns info unchanged' do
      data = [4, 1, 2].pack('vvv')
      result = client.mssql_parse_order(data, info)
      expect(result[:errors]).to be_empty
      expect(data).to be_empty
    end

    it 'handles a single column ordinal' do
      data = [2, 3].pack('vv')
      result = client.mssql_parse_order(data, info)
      expect(result[:errors]).to be_empty
      expect(data).to be_empty
    end

    it 'preserves remaining data after the ORDER token' do
      trailing = "\xAB\xCD".b
      data = [2, 1].pack('vv') + trailing
      client.mssql_parse_order(data, info)
      expect(data).to eq(trailing)
    end

    it 'handles zero-length ORDER token' do
      data = [0].pack('v')
      result = client.mssql_parse_order(data, info)
      expect(result[:errors]).to be_empty
      expect(data).to be_empty
    end
  end

  describe '#mssql_parse_reply' do
    context 'when response contains an ORDER token (0xA9)' do
      it 'parses the ORDER token without error' do
        colmeta = [0x81].pack('C') + [1].pack('v')
        colmeta += [0, 0].pack('vv')
        colmeta += [56].pack('C')
        colmeta += [0].pack('C')

        order = [0xA9].pack('C') + [2, 1].pack('vv')
        done = [0xFD].pack('C') + [0, 0, 0].pack('vvV')

        data = colmeta + order + done
        result = client.mssql_parse_reply(data)
        expect(result[:errors]).to be_empty
      end

      it 'does not confuse ORDER token (0xA9) with NBCROW token (0xD2)' do
        colmeta = [0x81].pack('C') + [1].pack('v')
        colmeta += [0, 0].pack('vv')
        colmeta += [56].pack('C')
        colmeta += [0].pack('C')

        order = [0xA9].pack('C') + [4, 1, 2].pack('vvv')
        row = [0xD1].pack('C') + [42].pack('V')
        done = [0xFD].pack('C') + [0, 0, 1].pack('vvV')

        data = colmeta + order + row + done
        result = client.mssql_parse_reply(data)
        expect(result[:errors]).to be_empty
        expect(result[:rows]).to eq([[42]])
      end
    end
  end

  describe '#mssql_parse_nbcrow' do
    let(:info) { { colinfos: [], colnames: [], errors: [] } }

    context 'when column info is missing' do
      it 'returns early without errors' do
        data = "\x00\x01\x02"
        info[:colinfos] = nil
        result = client.mssql_parse_nbcrow(data, info)
        expect(result).to eq(info)
      end
    end

    context 'when data is empty' do
      it 'returns info unchanged' do
        info[:colinfos] = [{ id: :string, name: 'col1' }]
        data = ''
        result = client.mssql_parse_nbcrow(data, info)
        expect(result[:errors]).to be_empty
      end
    end
  end

  describe '#mssql_parse_tds_row' do
    let(:info) { { colinfos: [], rows: [], errors: [] } }

    context 'when :int column has NULL sentinel' do
      it 'returns nil for len == 0' do
        info[:colinfos] = [{ id: :int, name: 'col1' }]
        data = [0].pack('C')
        client.mssql_parse_tds_row(data, info)
        expect(info[:rows].last).to eq([nil])
        expect(info[:errors]).to be_empty
      end

      it 'returns nil for len == 255' do
        info[:colinfos] = [{ id: :int, name: 'col1' }]
        data = [255].pack('C')
        client.mssql_parse_tds_row(data, info)
        expect(info[:rows].last).to eq([nil])
        expect(info[:errors]).to be_empty
      end

      it 'parses a 4-byte integer' do
        info[:colinfos] = [{ id: :int, name: 'col1' }]
        data = [4].pack('C') + [42].pack('V')
        client.mssql_parse_tds_row(data, info)
        expect(info[:rows].last).to eq([42])
        expect(info[:errors]).to be_empty
      end
    end

    context 'when :hex column has NULL sentinel (0xFFFF)' do
      it 'returns nil for len == 65535' do
        info[:colinfos] = [{ id: :hex, name: 'col1' }]
        data = [65535].pack('v')
        client.mssql_parse_tds_row(data, info)
        expect(info[:rows].last).to eq([nil])
        expect(info[:errors]).to be_empty
      end

      it 'parses hex data' do
        info[:colinfos] = [{ id: :hex, name: 'col1' }]
        data = [2].pack('v') + "\x41\x42"
        client.mssql_parse_tds_row(data, info)
        expect(info[:rows].last).to eq(['4142'])
        expect(info[:errors]).to be_empty
      end
    end

    context 'when :string column has NULL sentinel (0xFFFF)' do
      it 'returns nil for len == 65535' do
        info[:colinfos] = [{ id: :string, name: 'col1' }]
        data = [65535].pack('v')
        client.mssql_parse_tds_row(data, info)
        expect(info[:rows].last).to eq([nil])
        expect(info[:errors]).to be_empty
      end

      it 'parses a string value' do
        info[:colinfos] = [{ id: :string, name: 'col1' }]
        data = [3].pack('v') + "foo"
        client.mssql_parse_tds_row(data, info)
        expect(info[:rows].last).to eq(['foo'])
        expect(info[:errors]).to be_empty
      end
    end

    context 'when :guid column is NULL' do
      it 'returns nil for read_length == 0' do
        info[:colinfos] = [{ id: :guid, name: 'col1' }]
        data = [0].pack('C')
        client.mssql_parse_tds_row(data, info)
        expect(info[:rows].last).to eq([nil])
        expect(info[:errors]).to be_empty
      end
    end

    context 'when :int has invalid size' do
      it 'logs error and consumes len bytes' do
        info[:colinfos] = [{ id: :int, name: 'col1' }]
        trailing = "AFTER".b
        data = [3].pack('C') + "XXX" + trailing
        client.mssql_parse_tds_row(data, info)
        expect(info[:errors].length).to eq(1)
        expect(info[:errors].first).to match(/invalid integer size: 3/)
        expect(data).to eq(trailing)
      end
    end
  end

  # Build a well-formed MS-TDS LOGINACK token (0xAD) body (without the leading
  # 0xAD type byte): USHORT length, Interface (BYTE), TDSVersion (DWORD),
  # ProgName (B_VARCHAR, UCS-2), ProgVersion (4 bytes).
  def loginack_token(interface: 1, prog_name: 'MSSQL')
    name = Rex::Text.to_unicode(prog_name)
    body = [interface].pack('C')
    body << [0x74000004].pack('N')     # TDS 7.4
    body << [prog_name.length].pack('C')
    body << name
    body << "\x10\x00\x0f\xa0".b       # ProgVersion
    [0xAD].pack('C') + [body.length].pack('v') + body
  end

  describe '#mssql_parse_login_ack' do
    it 'accepts a well-formed LOGINACK token' do
      data = loginack_token
      data.slice!(0, 1) # drop the 0xAD type byte, as the dispatcher does
      info = { errors: [] }
      client.mssql_parse_login_ack(data, info)
      expect(info[:login_ack]).to be true
      expect(info[:errors]).to be_empty
    end

    it 'rejects a 0xAD byte that is not a real LOGINACK (false positive guard)' do
      # length=2 followed by two arbitrary bytes - too short to be a LOGINACK
      data = [2].pack('v') + "\xFF\xFF".b
      info = { errors: [] }
      client.mssql_parse_login_ack(data, info)
      expect(info[:login_ack]).to be_nil
      expect(info[:errors]).not_to be_empty
    end

    it 'rejects a LOGINACK with an out-of-range interface byte' do
      data = loginack_token(interface: 0x99)
      data.slice!(0, 1)
      info = { errors: [] }
      client.mssql_parse_login_ack(data, info)
      expect(info[:login_ack]).to be_nil
      expect(info[:errors]).not_to be_empty
    end

    it 'does not over-read when the token length exceeds the buffer' do
      data = [50].pack('v') + "\x01".b # claims 50 bytes, only 1 present
      info = { errors: [] }
      client.mssql_parse_login_ack(data, info)
      expect(info[:login_ack]).to be_nil
      expect(info[:errors]).not_to be_empty
    end
  end

  describe '#mssql_parse_reply (login decision surface)' do
    it 'does not report a bare 0xAD + garbage reply as a login ack' do
      reply = [0xAD].pack('C') + [2].pack('v') + "\xFF\xFF".b
      info = client.mssql_parse_reply(reply, { errors: [] })
      expect(info[:login_ack]).to be_falsey
    end

    it 'does not raise on a ROW token (0xD1) that arrives before column metadata' do
      reply = [0xD1].pack('C') + "\x04\x00\x00\x00".b # garbage row, no colinfo
      expect { client.mssql_parse_reply(reply, { errors: [] }) }.not_to raise_error
    end

    it 'stops parsing at a ROW token with no column metadata so trailing bytes cannot forge a LOGINACK' do
      # 0xD1 (ROW) with no preceding 0x81 (COLMETADATA), followed by a valid
      # LOGINACK. The row body must not be consumed as tokens, or the LOGINACK
      # that follows would be honoured as a successful login.
      reply = [0xD1].pack('C') + loginack_token
      info = client.mssql_parse_reply(reply, { errors: [] })
      expect(info[:login_ack]).to be_falsey
      expect(info[:errors]).not_to be_empty
    end

    it 'returns an error-bearing hash (never nil) when the reply was rejected' do
      # mssql_send_recv returns false for a rejected/non-MSSQL reply; the parser
      # must hand consumers an explicit failure rather than nil to dereference.
      info = client.mssql_parse_reply(false, { errors: [] })
      expect(info).to be_a(Hash)
      expect(info[:errors]).not_to be_empty
      expect(info[:login_ack]).to be_falsey
    end

    it 'records an ERROR token (0xAA) so a LOGINACK cannot mask a failure' do
      err_body = [18456].pack('V') + [1].pack('C') + [14].pack('C') + [0].pack('v')
      error = [0xAA].pack('C') + [err_body.length].pack('v') + err_body
      reply = loginack_token + error
      info = client.mssql_parse_reply(reply, { errors: [] })
      expect(info[:errors]).not_to be_empty
      # The login layer treats success as (login_ack && errors.empty?)
      expect(info[:login_ack] && info[:errors].empty?).to be_falsey
    end
  end

  describe '#mssql_send_recv' do
    # Minimal fake socket: returns a canned 8-byte header once, then body reads.
    # declared_len is the total packet length written into the header; when it is
    # larger than the bytes the body reads supply, a buggy reader can loop forever.
    let(:fake_sock_class) do
      Class.new do
        def initialize(type:, body_reads:, declared_len: nil, endless_empty: false)
          @type = type
          @body_reads = body_reads
          @declared_len = declared_len || (8 + body_reads.map { |r| r.to_s.bytesize }.sum)
          @endless_empty = endless_empty
          @sent_header = false
        end

        def put(_data); end

        def get_once(_len, _timeout)
          unless @sent_header
            @sent_header = true
            return [@type, 1, @declared_len, 0, 1, 0].pack('CCnnCC')
          end
          # Models a half-closed/garbage socket that keeps returning "" (not nil):
          # the classic 100% CPU spin, since the byte count never advances.
          return ''.b if @endless_empty && @body_reads.empty?

          @body_reads.shift
        end
      end
    end

    def stub_sock(client, sock)
      client.define_singleton_method(:sock) { sock }
    end

    it 'returns the body for a valid 0x04 (table response) packet' do
      sock = fake_sock_class.new(type: 4, body_reads: ["\xAB\xCD".b])
      stub_sock(client, sock)
      expect(client.mssql_send_recv('req')).to eq("\xAB\xCD".b)
    end

    it 'rejects a non-0x04 response packet type (not an MSSQL server)' do
      sock = fake_sock_class.new(type: 0x47, body_reads: ['HTTP'.b]) # e.g. an HTTP service
      stub_sock(client, sock)
      expect(client.mssql_send_recv('req')).to be_falsey
    end

    it 'treats a header without a body as no reply' do
      stub_sock(client, fake_sock_class.new(type: 4, body_reads: []))
      expect(client.mssql_send_recv('req')).to be(false)
    end

    it 'does not hang on a socket that returns empty strings (100% CPU guard)' do
      # Header advertises a 4-byte body, but the socket only ever returns "".
      sock = fake_sock_class.new(type: 4, declared_len: 12, body_reads: [], endless_empty: true)
      stub_sock(client, sock)
      result = nil
      expect do
        Timeout.timeout(5) { result = client.mssql_send_recv('req') }
      end.not_to raise_error
      expect(result).to be_falsey
    end
  end

  describe '#parse_prelogin_response' do
    it 'does not raise on a 6- or 7-byte body whose encryption offset is missing' do
      # Length guard (> 5) passes, but resp.slice(6, 2) yields no usable offset.
      [6, 7].each do |len|
        resp = ("\x00" * len).b
        expect { client.parse_prelogin_response(resp) }.not_to raise_error
        expect(client.parse_prelogin_response(resp)[:encryption]).to be_nil
      end
    end

    it 'returns an empty hash for a non-string or truncated response' do
      expect(client.parse_prelogin_response(false)).to eq({})
      expect(client.parse_prelogin_response('abc')).to eq({})
    end
  end

  describe '#login_sql' do
    it 'returns a failed login (no exception) when the reply is rejected' do
      allow(client).to receive(:mssql_prelogin).and_return({})
      allow(client).to receive(:rhost).and_return('192.0.2.1')
      allow(client).to receive(:tdsencryption).and_return(false)
      # A rejected/non-MSSQL reply surfaces as false from mssql_send_recv.
      allow(client).to receive(:mssql_send_recv).and_return(false)

      result = nil
      expect { result = client.send(:login_sql, 'sa', '', '', '') }.not_to raise_error
      expect(result).to be_falsey
    end

    it 'does not send credentials when there is no pre-login reply' do
      allow(client).to receive_messages(sock: nil, connect: nil, rhost: '192.0.2.1', rport: 1433)
      expect(client).to receive(:mssql_send_recv).once.and_return(false)

      expect { client.send(:login_sql, 'sa', 'secret', '', '') }.to raise_error(Rex::ConnectionError, /No valid pre-login reply/)
    end
  end

  describe '#login_ntlm' do
    it 'returns a failed login flagged as unanswered when the challenge is rejected' do
      allow(client).to receive_messages(mssql_prelogin: {}, rhost: '192.0.2.1', tdsencryption: false, mssql_send_recv: false)

      expect(client.send(:login_ntlm, 'sa', 'secret', '', 'DOMAIN')).to be(false)
      expect(client.initial_connection_info).to include(no_reply: true, prelogin_data: {})
    end
  end
end
