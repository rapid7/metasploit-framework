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

  describe 'console target selection' do
    include_context 'Msf::UIDriver'
    let(:dispatcher) { Msf::Ui::Console::CommandDispatcher::Auxiliary.new(driver) }

    before do
      mod.datastore.merge!('MAILFROM' => 'sender@example.test', 'MAILTO' => 'recipient@example.test', 'AutoCheck' => false)
      allow(driver).to receive(:input).and_return(driver_input)
      allow(driver).to receive(:output).and_return(driver_output)
      Msf::Simple::Framework.simplify_module(mod)
      allow(dispatcher).to receive(:mod).and_return(mod)
    end

    %w[rhost rhosts].each do |option|
      [nil, '192.0.2.10'].each do |previous|
        it "uses inline #{option} when the previous target is #{previous.inspect}" do
          mod.datastore['RHOST'] = previous if previous
          targets = []
          mod.define_singleton_method(:run_simple) { |_options| targets << rhost }

          dispatcher.cmd_run("#{option}=192.0.2.11")

          expect(targets).to eq(['192.0.2.11'])
        end
      end
    end

    it 'rejects multiple relays before dispatching either target' do
      targets = []
      mod.define_singleton_method(:run_simple) { |_options| targets << rhost }

      result = dispatcher.cmd_run('rhosts=192.0.2.10 192.0.2.11')

      expect(result).to be(false)
      expect(targets).to be_empty
    end
  end
end
