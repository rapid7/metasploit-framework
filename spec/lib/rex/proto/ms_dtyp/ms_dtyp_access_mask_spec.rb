RSpec.describe Rex::Proto::MsDtyp::MsDtypAccessMask do
  subject(:instance) { described_class.from_sddl_text(sddl_text) }

  describe '.from_sddl_text' do
    it 'raises an exception on invalid flags' do
      expect { described_class.from_sddl_text('XX') }.to raise_error(Rex::Proto::MsDtyp::SDDLParseError, 'unknown ACE access right: XX')
    end

    context 'when the text is FA' do
      let(:sddl_text) { 'FA' }
      subject(:instance) { described_class.from_sddl_text(sddl_text) }

      it 'sets the protocol to 0x1ff' do
        expect(instance.protocol).to eq 0x1ff
      end

      it 'sets the de flag' do
        expect(instance.de).to eq 1
      end

      it 'sets the rc flag' do
        expect(instance.rc).to eq 1
      end

      it 'sets the wd flag' do
        expect(instance.wd).to eq 1
      end

      it 'sets the wo flag' do
        expect(instance.wo).to eq 1
      end

      it 'sets the sy flag' do
        expect(instance.sy).to eq 1
      end

      it 'does not set the ma flag' do
        expect(instance.ma).to eq 0
      end

      it 'does not set the as flag' do
        expect(instance.as).to eq 0
      end
    end

    context 'when the text is KA' do
      let(:sddl_text) { 'KA' }

      it 'sets the protocol to 0x3f' do
        expect(instance.protocol).to eq 0x3f
      end

      it 'sets the de flag' do
        expect(instance.de).to eq 1
      end

      it 'sets the rc flag' do
        expect(instance.rc).to eq 1
      end

      it 'sets the wd flag' do
        expect(instance.wd).to eq 1
      end

      it 'sets the wo flag' do
        expect(instance.wo).to eq 1
      end

      it 'does not set the sy flag' do
        expect(instance.sy).to eq 0
      end

      it 'does not set the ma flag' do
        expect(instance.ma).to eq 0
      end

      it 'does not set the as flag' do
        expect(instance.as).to eq 0
      end
    end

    # values from winnt.h, see: https://learn.microsoft.com/en-us/windows/win32/secauthz/ace-strings
    {
      'FR' => 0x00120089, # FILE_GENERIC_READ
      'FW' => 0x00120116, # FILE_GENERIC_WRITE
      'FX' => 0x001200a0, # FILE_GENERIC_EXECUTE
      'KR' => 0x00020019, # KEY_READ
      'KW' => 0x00020006, # KEY_WRITE
      'KX' => 0x00020019  # KEY_EXECUTE
    }.each do |right, value|
      context "when the text is #{right}" do
        let(:sddl_text) { right }

        it "sets the access mask to 0x#{value.to_s(16).rjust(8, '0')}" do
          expect(instance.to_binary_s.unpack1('L<')).to eq value
        end
      end
    end

    context 'when the text is 0x00001234' do
      let(:sddl_text) { '0x00001234' }

      it 'sets the protocol to 0x1234' do
        expect(instance.protocol).to eq 0x1234
      end
    end
  end

  describe '#permissions' do
    context 'when the access mask is 0x001200a0' do
      subject(:instance) { described_class.read([0x001200a0].pack('L<')) }

      it 'lists the individual rights instead of FX' do
        expect(instance.permissions).to eq %i[WP LO RC]
      end
    end

    context 'when the access mask is 0x00100020' do
      subject(:instance) { described_class.read([0x00100020].pack('L<')) }

      it 'lists the rights that have an abbreviation' do
        expect(instance.permissions).to eq %i[WP]
      end
    end
  end

  describe '#to_sddl_text' do
    context 'when high protocol bits are set' do
      subject(:instance) { described_class.new(protocol: 0x1234) }
      it 'dumps the value in hex' do
        expect(instance.to_sddl_text).to eq "0x00001234"
      end
    end

    {
      0x00120089 => 'FR',
      0x00120116 => 'FW',
      0x001200a0 => 'FX',
      # directory service rights that share low bits with the file rights
      0x00000089 => 'CCSWLO',
      0x00000116 => 'DCLCRPCR',
      0x000000a0 => 'WPLO',
      0x000200a0 => 'WPLORC',
      # SYNCHRONIZE has no abbreviation of its own, so other masks with it are dumped as hex
      0x00160089 => '0x00160089', # FRWD
      0x0012019f => '0x0012019f', # FRFW
      0x00100000 => '0x00100000'  # SYNCHRONIZE only
    }.each do |value, sddl_text|
      context "when the access mask is 0x#{value.to_s(16).rjust(8, '0')}" do
        subject(:instance) { described_class.read([value].pack('L<')) }

        it "dumps the value as #{sddl_text}" do
          expect(instance.to_sddl_text).to eq sddl_text
        end

        it 'round trips through .from_sddl_text' do
          expect(described_class.from_sddl_text(instance.to_sddl_text).to_binary_s.unpack1('L<')).to eq value
        end
      end
    end
  end
end