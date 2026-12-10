require 'spec_helper'

RSpec.describe 'Zimbra forged-share XSS carrier' do
  include_context 'Msf::Simple::Framework#modules loading'
  let(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'admin/smtp/zimbra_forged_share_xss') }
  let(:source) { "top.alert('quotes \\\" & < > </script> Ω 😀');\n" }

  before do
    mod.datastore.merge!('MAILFROM' => 'sender@example.test', 'MAILTO' => 'recipient@example.test', 'LINK_NAME' => "Quotes \"' & < > Ω😀")
  end

  it 'preserves the Classic grantor-email handler through XML and HTML parsing' do
    mod.datastore['CLIENT'] = 'CLASSIC'
    context = mod.send(:share_context, source)
    document = Nokogiri::XML(mod.send(:share_xml, context)) { |config| config.strict.nonet }
    grantor = document.at_xpath('/s:share/s:grantor', 's' => 'urn:zimbraShare')
    handler = Nokogiri::HTML5.fragment(grantor['email']).at_css('img')['onerror']

    expect(grantor['name']).to eq('')
    expect(handler).to eq(mod.send(:javascript_expression, source))
    expect(document.at_xpath('/s:share/s:link', 's' => 'urn:zimbraShare')['name']).to eq(mod.datastore['LINK_NAME'])
  end

  it 'preserves the Modern script through the nested srcdoc document' do
    mod.datastore['CLIENT'] = 'MODERN'
    context = mod.send(:share_context, source)
    document = Nokogiri::XML(mod.send(:share_xml, context)) { |config| config.strict.nonet }
    grantor = document.at_xpath('/s:share/s:grantor', 's' => 'urn:zimbraShare')
    frame = Nokogiri::HTML5.fragment(grantor['name']).at_css('iframe')
    script = Nokogiri::HTML5.fragment(frame['srcdoc']).at_css('script').text

    expect(script).to eq("top.#{mod.send(:javascript_expression, source)}")
    expect(grantor['email']).to eq('sender@example.test')
  end
end
