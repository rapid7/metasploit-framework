require 'spec_helper'

RSpec.describe 'auxiliary/admin/dcerpc/cve_2026_54121_certighost' do
  include_context 'Msf::Simple::Framework#modules loading'

  subject do
    load_and_create_module(
      module_type: 'auxiliary',
      reference_name: 'admin/dcerpc/cve_2026_54121_certighost'
    )
  end

  it 'loads successfully' do
    expect(subject).to be_a(Msf::Auxiliary)
  end

  describe 'metadata' do
    it 'references CVE-2026-54121' do
      expect(subject.references.any? { |r| r.to_s.include?('2026-54121') }).to be(true)
    end

    it 'is filed under the Certighost AKA' do
      expect(subject.notes['AKA']).to include('Certighost')
    end

    it 'defines the three actions the module documents' do
      expect(subject.actions.map(&:name)).to contain_exactly('REQUEST_CERT', 'AUTHENTICATE', 'PRIVESC')
    end

    it 'defaults to the full privesc action' do
      expect(subject.default_action).to eq('PRIVESC')
    end
  end

  describe 'options' do
    it 'requires the target DC name' do
      expect(subject.options['DC_NAME']).to be_required
    end

    it 'exposes the rogue chase-responder address' do
      expect(subject.options['ROGUE_HOST']).to be_a(Msf::OptAddress)
      expect(subject.options['ROGUE_HOST']).to be_required
    end
  end

  describe '#start_rogue_responders (scaffolding)' do
    it 'fails with Failure::NotFound until the rogue responder is implemented' do
      expect { subject.send(:start_rogue_responders, nil) }
        .to raise_error(Msf::Auxiliary::Failed, /Rogue chase responder is not yet implemented/)
    end
  end
end
