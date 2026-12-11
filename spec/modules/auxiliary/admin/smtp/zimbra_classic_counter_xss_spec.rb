require 'spec_helper'

RSpec.describe 'Zimbra Classic COUNTER XSS carrier' do
  include_context 'Msf::Simple::Framework#modules loading'
  let(:mod) { load_and_create_module(module_type: 'auxiliary', reference_name: 'admin/smtp/zimbra_classic_counter_xss') }

  it 'preserves the exact JavaScript through HTML parsing' do
    source = "\n\r\n\x00&<>\"'\\ Ω😀</textarea><img src=x>\u2028\u2029"
    fragment = Nokogiri::HTML5.fragment(mod.send(:stage_html, source, 'a'))
    wrapper = fragment.at_css('textarea#a').text

    expect(fragment.css('textarea, img').map(&:name)).to eq(['textarea'])
    expect(JSON.parse(wrapper.delete_prefix('eval(').delete_suffix(')'))).to eq(source)
  end

  it 'uses percent encoding without changing the quoted From identity' do
    address = %q{"<img src=x onerror='alert(1)'>"@example.test}
    encoded = mod.send(:uri_encode_address, address)

    expect(encoded).to match(/\A[A-Za-z0-9@.%]+\z/)
    expect(URI::DEFAULT_PARSER.unescape(encoded)).to eq(address)
  end
end
