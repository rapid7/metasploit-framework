# -*- coding: binary -*-
# frozen_string_literal: true

require 'bindata'

# The OPC-UA built-in types, from OPC-UA Specification Part 6, section 5.2.2.
#
# The structured built-ins below were checked against
# reference/opcua/Opc.Ua.Types.bsd, the OPC Foundation's own machine-readable
# type definitions, which each one names. The length prefixed built-ins are
# described in Part 6 prose rather than in the schema, so they carry a section
# reference alone.
module Rex::Proto::OpcUa::Types
  # OPC-UA encodes String and ByteString identically on the wire: a signed
  # Int32 length prefix followed by that many bytes. A length of -1 denotes a
  # null value, which the specification treats as distinct from a length of 0
  # denoting an empty value. See OPC-UA Specification Part 6, sections 5.2.2.4
  # (String) and 5.2.2.7 (ByteString).
  #
  # BinData has no native type for a length prefix that doubles as a null
  # sentinel, so the read and write paths are implemented directly against
  # BasePrimitive. This follows LengthPrefixedString in
  # Msf::Util::DotNetDeserialization::Types, which solves the equivalent
  # problem for the .NET remoting 7-bit length prefix.
  #
  # Null is represented in Ruby as nil and empty as an empty string, so the
  # distinction survives a decode and re-encode unchanged.
  class OpcUaByteString < BinData::BasePrimitive
    # The length prefix denoting a null value.
    NULL_LENGTH = -1

    # BasePrimitive#assign rejects nil outright, but null is a legitimate value
    # here and is what several request fields are required to carry, such as
    # the ClientNonce and SenderCertificate of an OpenSecureChannelRequest sent
    # under SecurityPolicy None. Accept nil and store it as the null value.
    #
    # BinData::Base#initialize skips #assign when constructed with nil, so
    # .new(nil) already yields a null; this makes the explicit assignment and
    # field setter paths agree with it.
    #
    # @param val [String, nil] the value, where nil is the null value.
    # @return [String, nil] the assigned value.
    def assign(val)
      return @value = nil if val.nil?

      super
    end

    private

    def value_to_binary_string(val)
      return [NULL_LENGTH].pack('l<') if val.nil?

      raw = val.to_s.dup.force_encoding('BINARY')
      [raw.bytesize].pack('l<') + raw
    end

    def read_and_return_value(io)
      length = io.readbytes(4).unpack1('l<')
      # The specification defines only -1, but any negative length is read as
      # null. A scanner should not discard an otherwise intact response over an
      # out of spec sentinel whose intent is unambiguous.
      return nil if length.negative?

      io.readbytes(length)
    end

    def sensible_default
      nil
    end
  end

  # A String has the ByteString wire format with UTF-8 content. See OPC-UA
  # Specification Part 6, section 5.2.2.4.
  #
  # The bytes arrive from an unauthenticated server, so invalid sequences are
  # scrubbed rather than raised on. Note that scrubbing is not the same as
  # transcoding: String#encode from BINARY to UTF-8 would treat every byte at
  # or above 0x80 as undefined and replace it, turning a valid "cafe" with an
  # e-acute into "caf??". Tagging the bytes UTF-8 and scrubbing preserves valid
  # multi-byte text and replaces only what is genuinely malformed.
  class OpcUaString < OpcUaByteString
    # Substituted for each malformed byte sequence.
    REPLACEMENT_CHARACTER = '?'

    # Characters that steer a terminal rather than appear on it: the C0 and C1
    # controls and DEL (Unicode category Cc), which include CR, LF and the ESC
    # that opens an ANSI sequence, and the invisible format characters
    # (category Cf), which include the bidirectional overrides that reorder
    # how a line reads. Built from a UTF-8 source string because this file is
    # coding: binary, where a Unicode property cannot appear in a literal.
    NON_PRINTING = Regexp.new('[\p{Cc}\p{Cf}]'.dup.force_encoding(::Encoding::UTF_8))

    # Render a decoded string for a console line.
    #
    # Scrubbing on read repairs malformed UTF-8 but leaves valid control
    # characters in place, so a server could otherwise end a line early and
    # print one of its own, or recolor or rewrite what is already on the
    # operator's screen. Each non-printing character is shown as an escape
    # instead: \xHH below U+0100, \u{H} above. Printable text, non-ASCII
    # included, passes through unchanged.
    #
    # This is for display only. The decoded value itself, which is what is
    # reported and stored, keeps the characters the server sent.
    #
    # @param text [String, nil] the text to render.
    # @return [String, nil] the text with its non-printing characters escaped,
    #   or nil for nil.
    def self.printable(text)
      return nil if text.nil?

      str = text.to_s
      str = str.dup.force_encoding('UTF-8').scrub(REPLACEMENT_CHARACTER) unless str.encoding == ::Encoding::UTF_8 && str.valid_encoding?
      str.gsub(NON_PRINTING) { |char| char.ord < 0x100 ? format('\\x%02X', char.ord) : format('\\u{%X}', char.ord) }
    end

    private

    def read_and_return_value(io)
      raw = super
      return nil if raw.nil?

      raw.force_encoding('UTF-8').scrub(REPLACEMENT_CHARACTER)
    end
  end

  # An array is an Int32 element count followed by that many elements. As with
  # String and ByteString a negative count denotes null, which the
  # specification treats as distinct from a count of zero denoting an empty
  # array. See OPC-UA Specification Part 6, section 5.2.5. The schema spells the
  # same encoding out as a NoOf<name> Int32 field followed by the elements it
  # counts; see for instance the ResponseHeader StructuredType in
  # reference/opcua/Opc.Ua.Types.bsd.
  #
  # The element type is supplied as the ordinary BinData :type parameter at the
  # declaration site, and :max_length caps how many elements will be read:
  #
  #   opc_ua_array :endpoints, type: :opc_ua_endpoint_description, max_length: 64
  #
  # The ceiling is load bearing rather than defensive dressing. The count comes
  # off the wire from an unauthenticated server and BinData allocates an object
  # per element, so without it a claimed count of 2**31 - 1 would be attempted.
  #
  # A null array presents as empty, so it can be iterated without a nil check;
  # #null? preserves the wire distinction so that a decode and re-encode is
  # byte for byte unchanged.
  class OpcUaArray < BinData::Array
    # The element count denoting a null array.
    NULL_LENGTH = -1

    # Applied when a declaration site does not give its own ceiling. There is
    # deliberately no way to switch the ceiling off; a declaration site that
    # legitimately needs more raises it explicitly. BinData rejects a nil
    # parameter value in any case.
    DEFAULT_MAX_LENGTH = 512

    default_parameter max_length: DEFAULT_MAX_LENGTH

    # Whether a freshly built array is null rather than empty. The two encode
    # differently, so a request field that is required to be null needs to say
    # so at its declaration site: building the record and leaving the field
    # alone would otherwise send a count of 0 where the server was to be sent
    # -1. BinData drops nil values when a record is built from a hash, so
    # passing null in at construction is not an alternative.
    default_parameter null_default: false

    # BinData::Array selects its read strategy in #initialize_shared_instance
    # and installs it with #extend, which places it ahead of this class in the
    # singleton ancestry. Overriding #do_read as an ordinary instance method is
    # therefore not merely wrong but silently wrong: BinData::Array's
    # #sanitize_parameters! defaults :initial_length to 0 whenever neither it
    # nor :read_until was given, so InitialLengthPlugin is always installed,
    # and every read would return an empty array with nothing raised.
    # Extending after super is what puts the count prefix ahead of it.
    #
    # @return [void]
    def initialize_shared_instance
      super
      extend CountPrefixPlugin
    end

    # @return [void]
    # @return [void]
    def initialize_instance
      super
      @null = eval_parameter(:null_default)
    end

    # @return [Boolean] whether this array was read as, or assigned, null.
    def null?
      @null
    end

    # BinData::Array#assign rejects nil, so null has to be taken here and
    # stored as an empty element list flagged as null.
    #
    # @param array [Array, nil] the elements, where nil is the null array.
    # @return [Array] the assigned elements.
    def assign(array)
      @null = array.nil?
      super(@null ? [] : array)
    end

    # The count prefix. This has to be a module extended onto the instance
    # rather than methods on the class; see #initialize_shared_instance.
    module CountPrefixPlugin
      # @param io [BinData::IO::Read] the stream to read the count and elements
      #   from.
      # @return [void]
      # @raise [BinData::ValidityError] if the count exceeds :max_length.
      def do_read(io)
        count = io.readbytes(4).unpack1('l<')
        @element_list = []

        if count.negative?
          @null = true
          return
        end

        @null = false
        max_length = eval_parameter(:max_length)
        if count > max_length
          raise BinData::ValidityError,
                "array length #{count} exceeds the #{max_length} element ceiling for #{debug_name}"
        end

        count.times { append_new_element.do_read(io) }
      end

      # @param io [BinData::IO::Write] the stream to write the count and
      #   elements to.
      # @return [void]
      def do_write(io)
        io.writebytes([@null ? NULL_LENGTH : length].pack('l<'))
        super unless @null
      end

      # @return [Integer] the encoded length, the count prefix included.
      def do_num_bytes
        @null ? 4 : 4 + super
      end
    end
  end

  # OPC-UA DateTime: a signed Int64 count of 100 nanosecond ticks since
  # 1601-01-01 00:00:00 UTC, the same epoch and resolution as a Windows
  # FILETIME. See OPC-UA Specification Part 6, section 5.2.2.5.
  #
  # The Ruby value is the raw tick count rather than a Time, so that a decode
  # and re-encode is byte for byte unchanged whatever the server sent, including
  # values a Time cannot hold. #to_time converts on demand for the callers that
  # want a date rather than a number.
  class OpcUaDateTime < BinData::Int64le
    # Ticks in one second.
    TICKS_PER_SECOND = 10_000_000

    # Seconds between the OPC-UA epoch of 1601-01-01 and the Unix epoch of
    # 1970-01-01. This is the 134774 days between the two dates in seconds,
    # which is worth stating because the number is otherwise unverifiable by
    # inspection:
    #
    #   (Date.new(1970, 1, 1) - Date.new(1601, 1, 1)).to_i * 86400 == 11_644_473_600
    UNIX_EPOCH_SECONDS = 11_644_473_600

    # The same offset in ticks.
    UNIX_EPOCH_TICKS = UNIX_EPOCH_SECONDS * TICKS_PER_SECOND

    # @param time [Time] the time to encode.
    # @return [Integer] the tick count for that time.
    def self.from_time(time)
      ((time.to_r * TICKS_PER_SECOND) + UNIX_EPOCH_TICKS).to_i
    end

    # @return [Integer] the tick count for the current time, for the Timestamp
    #   of a request being built.
    def self.now
      from_time(::Time.now)
    end

    # @return [Time] this timestamp as a UTC Time. The conversion goes through
    #   a Rational rather than a Float, so no tick is lost on the way.
    def to_time
      ::Time.at(Rational(snapshot - UNIX_EPOCH_TICKS, TICKS_PER_SECOND)).utc
    end
  end

  # NodeId, which names a node in a server's address space and is also how every
  # service names its own encoding. See OPC-UA Specification Part 6,
  # section 5.2.2.9, whose Table 17 lists the six identifier forms as 0x00 to
  # 0x05 and calls out NamespaceUri 0x80 and ServerIndex 0x40 separately, and
  # section 5.2.2.10 for the ExpandedNodeId those two flags belong to.
  #
  # reference/opcua/Opc.Ua.Types.bsd agrees and adds the widths:
  #
  #   NodeIdType is LengthInBits="6", and NodeId follows it with Reserved1 of
  #   Length="2". ExpandedNodeId replaces those two reserved bits with
  #   ServerIndexSpecified and then NamespaceURISpecified, which is bit 0x40 and
  #   bit 0x80 respectively, and appends NamespaceURI before ServerIndex.
  #
  # The six identifier forms are the TwoByteNodeId, FourByteNodeId,
  # NumericNodeId, StringNodeId, GuidNodeId and ByteStringNodeId
  # StructuredTypes, whose field types and order are reproduced in the choice
  # below.
  #
  # The ExpandedNodeId flags are accepted on a NodeId because the two forms are
  # not distinguishable from the bytes alone, so a reader that rejected them
  # would fail against a server that sends one where this expects a NodeId.
  #
  # Only the TwoByte and FourByte forms appear in the captures under
  # spec/file_fixtures/opc_ua; the other four and both flags have hand-built
  # specs, marked as such.
  class OpcUaNodeId < BinData::Record
    endian :little

    # Identifier forms, held in the low nibble of the encoding byte.
    TWO_BYTE = 0x00
    FOUR_BYTE = 0x01
    NUMERIC = 0x02
    STRING = 0x03
    GUID = 0x04
    BYTE_STRING = 0x05

    # Selects the identifier form. Six bits wide, not four: the schema declares
    # NodeIdType with LengthInBits="6" and gives a plain NodeId two reserved
    # bits above it, which ExpandedNodeId replaces with the two flags below.
    # Masking with 0x0F would silently read an encoding byte of 0x11 as the
    # FourByte form instead of rejecting it.
    FORM_MASK = 0x3F
    # Set when a NamespaceUri String follows the identifier.
    NAMESPACE_URI_FLAG = 0x80
    # Set when a ServerIndex UInt32 follows.
    SERVER_INDEX_FLAG = 0x40

    # A GUID identifier is 16 raw bytes.
    GUID_LEN = 16

    # The identifier forms this understands. An encoding byte naming anything
    # else is rejected here rather than at the choice below, so that it fails as
    # a BinData::ValidityError alongside every other decode failure instead of
    # as a bare IndexError from the choice.
    FORMS = [TWO_BYTE, FOUR_BYTE, NUMERIC, STRING, GUID, BYTE_STRING].freeze

    uint8 :encoding_byte, assert: -> { FORMS.include?(value & FORM_MASK) }

    choice :body, selection: -> { encoding_byte & FORM_MASK } do
      # TwoByte carries no NamespaceIndex at all: it is namespace 0 by
      # definition, which is why it can encode a NodeId in two bytes.
      struct TWO_BYTE do
        uint8 :identifier
      end
      struct FOUR_BYTE do
        uint8  :namespace_index
        uint16 :identifier
      end
      struct NUMERIC do
        uint16 :namespace_index
        uint32 :identifier
      end
      struct STRING do
        uint16        :namespace_index
        opc_ua_string :identifier
      end
      struct GUID do
        uint16 :namespace_index
        string :identifier, length: GUID_LEN
      end
      struct BYTE_STRING do
        uint16             :namespace_index
        opc_ua_byte_string :identifier
      end
    end

    opc_ua_string :namespace_uri, onlyif: -> { (encoding_byte & NAMESPACE_URI_FLAG) != 0 }
    uint32        :server_index, onlyif: -> { (encoding_byte & SERVER_INDEX_FLAG) != 0 }

    # Build the FourByte form, which is what every service identifier in this
    # library uses. The default instance is already the null NodeId, the TwoByte
    # form with identifier 0, so there is no helper for that.
    #
    # @param identifier [Integer] the numeric identifier.
    # @param namespace_index [Integer] the namespace, 0 for the standard set.
    # @return [OpcUaNodeId]
    def self.four_byte(identifier, namespace_index: 0)
      new(encoding_byte: FOUR_BYTE, body: { namespace_index: namespace_index, identifier: identifier })
    end

    # The encoded FourByte form, which is how a service TypeId appears on the
    # wire. A message body names the service it carries with a NodeId ahead of
    # the service structure itself, so this is message encoding rather than part
    # of any one service; see the note on that at the head of
    # Rex::Proto::OpcUa::SecureChannel.
    #
    # @param identifier [Integer] the numeric identifier.
    # @param namespace_index [Integer] the namespace, 0 for the standard set.
    # @return [String] the encoded NodeId.
    def self.four_byte_binary(identifier, namespace_index: 0)
      four_byte(identifier, namespace_index: namespace_index).to_binary_s
    end

    # @return [Integer] the NamespaceIndex, which the TwoByte form leaves
    #   implicit at 0.
    def namespace_index
      body.respond_to?(:namespace_index) ? body.namespace_index.snapshot : 0
    end

    # @return [Integer, String, nil] the identifier. Its type follows the form:
    #   an Integer for the three numeric forms, a String for the others.
    def identifier
      body.identifier.snapshot
    end
  end

  # ExtensionObject: a NodeId naming the encoding of the body, an encoding byte,
  # and the body itself where there is one. See OPC-UA Specification Part 6,
  # section 5.2.2.15.
  #
  # Table 25 in that section gives the fields as TypeId (NodeId), Encoding
  # (Byte), Length (Int32) and Body, and states that a null ExtensionObject is a
  # TypeId of i=0 with an Encoding of 0. That is exactly the three bytes 00 00
  # 00 that the captured OpenSecureChannelResponse carries as its
  # AdditionalHeader, and the message accounts for its declared 135 bytes on
  # that reading and on no other.
  #
  # The ExtensionObject StructuredType in reference/opcua/Opc.Ua.Types.bsd
  # describes the same structure abstractly rather than as a byte layout,
  # rendering the Encoding byte as a TypeIdSpecified, BinaryBody and XmlBody bit
  # field and naming the body length separately. It is not a second, conflicting
  # encoding; where the two are read differently, Table 25 is the one that
  # describes the bytes.
  #
  # Every ExtensionObject in the captures is the empty form, a null TypeId with
  # encoding 0x00, which is how an absent AdditionalHeader is sent.
  class OpcUaExtensionObject < BinData::Record
    endian :little

    # No body follows the encoding byte.
    NO_BODY = 0x00
    # The body is a ByteString.
    BYTE_STRING_BODY = 0x01
    # The body is an XmlElement, which has the ByteString wire format.
    XML_ELEMENT_BODY = 0x02

    # The encodings this understands. Anything else is rejected on read rather
    # than being skipped, because the length of an unknown body is unknown and
    # guessing at it would desynchronize everything that follows.
    ENCODINGS = [NO_BODY, BYTE_STRING_BODY, XML_ELEMENT_BODY].freeze

    opc_ua_node_id :type_id
    uint8          :encoding, assert: -> { ENCODINGS.include?(value) }

    choice :body, selection: :encoding do
      string             NO_BODY, length: 0
      opc_ua_byte_string BYTE_STRING_BODY
      opc_ua_byte_string XML_ELEMENT_BODY
    end
  end

  # LocalizedText: a mask byte saying which of Locale and Text follow, then those
  # that do. See OPC-UA Specification Part 6, section 5.2.2.14, and the
  # LocalizedText StructuredType in reference/opcua/Opc.Ua.Types.bsd, which
  # gives LocaleSpecified and TextSpecified as the low two bits followed by six
  # reserved ones, and encodes Locale ahead of Text.
  #
  # Every LocalizedText in the captures under spec/file_fixtures/opc_ua has mask
  # 0x03, both fields present. The three sparser masks have hand-built specs.
  #
  # A field left out by the mask reads as nil, which is the same as a String
  # that was present but null, so the two are not distinguished here. The
  # distinction does not survive into anything a scanner reports, and #text is
  # what callers actually want.
  class OpcUaLocalizedText < BinData::Record
    endian :little

    # Set when a Locale String follows the mask.
    LOCALE_FLAG = 0x01
    # Set when a Text String follows.
    TEXT_FLAG = 0x02

    uint8         :encoding_mask
    opc_ua_string :locale, onlyif: -> { (encoding_mask & LOCALE_FLAG) != 0 }
    opc_ua_string :text, onlyif: -> { (encoding_mask & TEXT_FLAG) != 0 }

    # @return [String, nil] the Text, or nil when the mask omitted it. This is
    #   the human readable half and the only one a scan report wants.
    def to_s
      text? ? text.snapshot.to_s : ''
    end

    # @return [Boolean] whether the mask says a Locale is present.
    def locale?
      (encoding_mask.snapshot & LOCALE_FLAG) != 0
    end

    # @return [Boolean] whether the mask says a Text is present.
    def text?
      (encoding_mask.snapshot & TEXT_FLAG) != 0
    end
  end

  # DiagnosticInfo, in the only form this library will read: empty. See OPC-UA
  # Specification Part 6, section 5.2.2.12, and the DiagnosticInfo
  # StructuredType in reference/opcua/Opc.Ua.Types.bsd.
  #
  # Every request sent from here sets ReturnDiagnostics to zero, so a server
  # that returns a populated DiagnosticInfo has answered a question it was not
  # asked. The schema gives it seven presence bits and a reserved eighth,
  # followed by the fields they select, the last of which is a nested
  # DiagnosticInfo; note also that the schema orders the Locale field ahead of
  # LocalizedText while their presence bits run the other way round. None of
  # that can be exercised against any capture, so reading a populated one raises
  # rather than being decoded against a structure with no coverage.
  class OpcUaDiagnosticInfo < BinData::BasePrimitive
    # The encoding mask of an empty DiagnosticInfo: no optional field present.
    EMPTY = 0x00

    private

    def value_to_binary_string(val)
      raise BinData::ValidityError, format('DiagnosticInfo can only be written empty, not 0x%02X', val) unless val == EMPTY

      [EMPTY].pack('C')
    end

    def read_and_return_value(io)
      mask = io.readbytes(1).unpack1('C')
      unless mask == EMPTY
        raise BinData::ValidityError,
              format('DiagnosticInfo encoding mask 0x%02X, but no diagnostics were requested', mask)
      end

      mask
    end

    def sensible_default
      EMPTY
    end
  end
end
