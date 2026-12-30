require 'spec_helper'
require 'msf/core/rpc/v10/rpc_module'

RSpec.shared_context 'with mocked RPC_Module framework' do
  let(:job_status_tracker) { double('RpcJobStatusTracker') }
  let(:exploits) { double('ExploitSet', module_refnames: ['unix/misc/distcc_exec']) }
  let(:evasion) { double('EvasionSet', module_refnames: ['windows/windows_defender_exe']) }
  let(:auxiliary) { double('AuxiliarySet', module_refnames: ['scanner/portscan/tcp']) }
  let(:post) { double('PostSet', module_refnames: ['multi/gather/env']) }
  let(:payloads) { double('PayloadSet') }
  let(:encoders) { double('EncoderSet') }
  let(:nops) { double('NopSet') }
  let(:modules) { double('ModuleManager') }
  let(:framework) do
    double(
      'Framework',
      exploits: exploits,
      evasion: evasion,
      auxiliary: auxiliary,
      post: post,
      payloads: payloads,
      encoders: encoders,
      nops: nops,
      modules: modules
    )
  end
  let(:rpc) do
    instance = described_class.allocate
    allow(instance).to receive(:framework).and_return(framework)
    allow(instance).to receive(:job_status_tracker).and_return(job_status_tracker)
    instance
  end
end

RSpec.describe Msf::RPC::RPC_Module, 'module discovery and metadata endpoints' do
  include_context 'with mocked RPC_Module framework'

  let(:sample_payload_class) do
    Class.new do
      def generate
        'REAL_BYTES'
      end
    end
  end

  describe 'module listing endpoints' do
    it 'returns exploit module refnames via #rpc_exploits' do
      expect(rpc.rpc_exploits).to eq('modules' => ['unix/misc/distcc_exec'])
    end

    it 'returns evasion module refnames via #rpc_evasion' do
      expect(rpc.rpc_evasion).to eq('modules' => ['windows/windows_defender_exe'])
    end

    it 'returns auxiliary module refnames via #rpc_auxiliary' do
      expect(rpc.rpc_auxiliary).to eq('modules' => ['scanner/portscan/tcp'])
    end

    it 'returns post module refnames via #rpc_post' do
      expect(rpc.rpc_post).to eq('modules' => ['multi/gather/env'])
    end
  end

  describe '#rpc_payloads' do
    it 'returns payload refnames when module_info is nil' do
      allow(payloads).to receive(:each_module)
        .with('Arch' => nil)
        .and_yield('linux/x64/shell_reverse_tcp', sample_payload_class)

      expect(rpc.rpc_payloads).to eq('modules' => ['linux/x64/shell_reverse_tcp'])
    end

    it 'passes split arch values to payload filtering' do
      allow(payloads).to receive(:each_module)
        .with('Arch' => %w[x86 x64])
        .and_yield('linux/x64/shell_reverse_tcp', sample_payload_class)

      expect(rpc.rpc_payloads(nil, ' x86 , x64 ')).to eq('modules' => ['linux/x64/shell_reverse_tcp'])
    end

    it 'treats a whitespace-only arch filter as nil' do
      allow(payloads).to receive(:each_module)
        .with('Arch' => nil)
        .and_yield('linux/x64/shell_reverse_tcp', sample_payload_class)

      expect(rpc.rpc_payloads(nil, '   ')).to eq('modules' => ['linux/x64/shell_reverse_tcp'])
    end

    it 'returns selected fields and stubs #generate when size is not requested' do
      observed_generate_output = nil
      allow(payloads).to receive(:each_module)
        .with('Arch' => nil)
        .and_yield('linux/x64/shell_reverse_tcp', sample_payload_class)
      allow(Msf::Serializer::Json).to receive(:dump_module) do |mod_instance|
        observed_generate_output = mod_instance.generate
        '{"name":"Reverse TCP","rank":"Normal","size":42}'
      end

      result = rpc.rpc_payloads('name, rank')

      expect(observed_generate_output).to eq('')
      expect(result).to eq(
        'modules' => {
          'linux/x64/shell_reverse_tcp' => {
            name: 'Reverse TCP',
            rank: 'Normal'
          }
        }
      )
    end

    it 'keeps #generate intact when size is requested in module_info' do
      observed_generate_output = nil
      allow(payloads).to receive(:each_module)
        .with('Arch' => nil)
        .and_yield('linux/x64/shell_reverse_tcp', sample_payload_class)
      allow(Msf::Serializer::Json).to receive(:dump_module) do |mod_instance|
        observed_generate_output = mod_instance.generate
        '{"name":"Reverse TCP","size":10}'
      end

      result = rpc.rpc_payloads('name,size')

      expect(observed_generate_output).to eq('REAL_BYTES')
      expect(result).to eq(
        'modules' => {
          'linux/x64/shell_reverse_tcp' => {
            name: 'Reverse TCP',
            size: 10
          }
        }
      )
    end
  end

  describe '#rpc_encoders' do
    let(:encoder_class) { Class.new }

    it 'returns encoder refnames filtered by arch when module_info is nil' do
      allow(encoders).to receive(:each_module)
        .with('Arch' => ['x86'])
        .and_yield('x86/shikata_ga_nai', encoder_class)

      expect(rpc.rpc_encoders(nil, 'x86')).to eq('modules' => ['x86/shikata_ga_nai'])
    end

    it 'returns only the requested serialized fields when module_info is given' do
      allow(encoders).to receive(:each_module)
        .with('Arch' => nil)
        .and_yield('x86/shikata_ga_nai', encoder_class)
      allow(Msf::Serializer::Json).to receive(:dump_module)
        .and_return('{"name":"Shikata Ga Nai","rank":"Excellent","description":"ignored"}')

      expect(rpc.rpc_encoders('name, rank')).to eq(
        'modules' => {
          'x86/shikata_ga_nai' => {
            name: 'Shikata Ga Nai',
            rank: 'Excellent'
          }
        }
      )
    end
  end

  describe '#rpc_nops' do
    let(:nop_class) { Class.new }

    it 'returns nop refnames when module_info is nil' do
      allow(nops).to receive(:each_module)
        .with('Arch' => nil)
        .and_yield('x86/single_byte', nop_class)

      expect(rpc.rpc_nops).to eq('modules' => ['x86/single_byte'])
    end

    it 'returns filtered nop metadata when module_info is specified' do
      allow(nops).to receive(:each_module)
        .with('Arch' => ['x86'])
        .and_yield('x86/single_byte', nop_class)
      allow(Msf::Serializer::Json).to receive(:dump_module)
        .and_return('{"name":"Single Byte","rank":"Normal","author":["spoonm"]}')

      expect(rpc.rpc_nops('name, rank', 'x86')).to eq(
        'modules' => {
          'x86/single_byte' => {
            name: 'Single Byte',
            rank: 'Normal'
          }
        }
      )
    end
  end
end

RSpec.describe Msf::RPC::RPC_Module, 'module info and search endpoints' do
  include_context 'with mocked RPC_Module framework'

  describe '#rpc_info_html' do
    it 'returns the rendered HTML documentation for a valid module' do
      mod = double('ExploitModule')
      allow(modules).to receive(:create).with('exploit/unix/misc/distcc_exec').and_return(mod)
      allow(Msf::Util::DocumentGenerator).to receive(:get_module_document).with(mod).and_return('<html>doc</html>')

      expect(rpc.rpc_info_html('exploit', 'unix/misc/distcc_exec')).to eq('<html>doc</html>')
    end

    it 'raises Msf::RPC::Exception (400) when module type conflicts with prefixed name' do
      expect { rpc.rpc_info_html('auxiliary', 'exploit/unix/misc/distcc_exec') }
        .to raise_error(Msf::RPC::Exception) { |error| expect(error.code).to eq(400) }
    end

    it 'raises Msf::RPC::Exception (500) when the module cannot be created' do
      allow(modules).to receive(:create).with('exploit/missing/mod').and_return(nil)

      expect { rpc.rpc_info_html('exploit', 'missing/mod') }
        .to raise_error(Msf::RPC::Exception) { |error| expect(error.code).to eq(500) }
    end
  end

  describe '#rpc_info' do
    let(:option_rhost) do
      double('OptRhost', type: 'address', required: true, advanced: false, desc: 'Target host', default: nil, enums: [])
    end
    let(:option_proto) do
      double('OptProto', type: 'enum', required: true, advanced: false, desc: 'Protocol', default: 'tcp', enums: %w[tcp udp])
    end
    let(:platform_linux) { double('LinuxPlatform', realname: 'Linux') }
    let(:platform_list) { double('PlatformList', platforms: [platform_linux]) }
    let(:cve_ref) { double('Reference', ctx_id: 'CVE', ctx_val: '2026-0001') }

    it 'returns target and stance metadata for exploit modules' do
      target = double('Target', name: 'Automatic Target')
      mod = double(
        'ExploitModule',
        type: 'exploit',
        name: 'Sample Exploit',
        fullname: 'exploit/linux/http/sample',
        rank: Msf::ExcellentRanking,
        disclosure_date: Date.new(2026, 1, 15),
        description: "  Line one\n  line two  ",
        license: 'Metasploit Framework License (BSD)',
        file_path: '/modules/exploits/linux/http/sample.rb',
        arch: ['x64'],
        platform: platform_list,
        author: ['Author One'],
        privileged?: false,
        has_check?: true,
        default_options: { 'RPORT' => 8080 },
        notes: { 'Stability' => ['crash-safe'] },
        references: [cve_ref],
        targets: [target],
        default_target: 0,
        stance: 'aggressive',
        options: { 'RHOSTS' => option_rhost, 'PROTO' => option_proto }
      )
      allow(modules).to receive(:create).with('exploit/linux/http/sample').and_return(mod)

      info = rpc.rpc_info('exploit', 'linux/http/sample')

      expect(info).to include(
        'type' => 'exploit',
        'name' => 'Sample Exploit',
        'fullname' => 'exploit/linux/http/sample',
        'rank' => 'excellent',
        'disclosuredate' => '2026-01-15',
        'description' => 'Line one line two',
        'arch' => ['x64'],
        'platform' => ['Linux'],
        'authors' => ['Author One'],
        'privileged' => false,
        'check' => true,
        'default_options' => { 'RPORT' => 8080 },
        'references' => [%w[CVE 2026-0001]],
        'targets' => { 0 => 'Automatic Target' },
        'default_target' => 0,
        'stance' => 'aggressive'
      )
      expect(info['options']['RHOSTS']).not_to have_key('default')
      expect(info['options']['PROTO']).to include('default' => 'tcp', 'enums' => %w[tcp udp])
    end

    it 'returns action and stance metadata for auxiliary modules with empty disclosuredate when nil' do
      action = double('Action', name: 'Scan')
      mod = double(
        'AuxiliaryModule',
        type: 'auxiliary',
        name: 'Sample Scanner',
        fullname: 'auxiliary/scanner/http/sample',
        rank: Msf::NormalRanking,
        disclosure_date: nil,
        description: 'Scanner description',
        license: 'Metasploit Framework License (BSD)',
        file_path: '/modules/auxiliary/scanner/http/sample.rb',
        arch: [],
        platform: platform_list,
        author: ['Scanner Author'],
        privileged?: false,
        has_check?: false,
        default_options: {},
        notes: {},
        references: [],
        actions: [action],
        default_action: 'Scan',
        passive?: true,
        options: {}
      )
      allow(modules).to receive(:create).with('auxiliary/scanner/http/sample').and_return(mod)

      info = rpc.rpc_info('auxiliary', 'scanner/http/sample')

      expect(info).to include(
        'disclosuredate' => '',
        'actions' => { 0 => 'Scan' },
        'default_action' => 'Scan',
        'stance' => 'passive'
      )
    end

    it 'returns aggressive stance and targets for evasion modules' do
      target = double('Target', name: 'Windows 11')
      mod = double(
        'EvasionModule',
        type: 'evasion',
        name: 'Defender Evasion',
        fullname: 'evasion/windows/sample',
        rank: Msf::NormalRanking,
        disclosure_date: nil,
        description: 'Evasion description',
        license: 'Metasploit Framework License (BSD)',
        file_path: '/modules/evasion/windows/sample.rb',
        arch: ['x64'],
        platform: platform_list,
        author: ['Evasion Author'],
        privileged?: false,
        has_check?: false,
        default_options: {},
        notes: {},
        references: [],
        targets: [target],
        default_target: 0,
        stance: 'aggressive',
        options: {}
      )
      allow(modules).to receive(:create).with('evasion/windows/sample').and_return(mod)

      info = rpc.rpc_info('evasion', 'windows/sample')

      expect(info).to include(
        'targets' => { 0 => 'Windows 11' },
        'default_target' => 0,
        'stance' => 'aggressive'
      )
    end

    it 'includes actions without stance for post modules' do
      action = double('Action', name: 'Dump')
      mod = double(
        'PostModule',
        type: 'post',
        name: 'Sample Post',
        fullname: 'post/linux/gather/sample',
        rank: Msf::NormalRanking,
        disclosure_date: nil,
        description: 'Post description',
        license: 'Metasploit Framework License (BSD)',
        file_path: '/modules/post/linux/gather/sample.rb',
        arch: [],
        platform: platform_list,
        author: ['Post Author'],
        privileged?: true,
        has_check?: false,
        default_options: {},
        notes: {},
        references: [],
        actions: [action],
        default_action: 'Dump',
        options: {}
      )
      allow(modules).to receive(:create).with('post/linux/gather/sample').and_return(mod)

      info = rpc.rpc_info('post', 'linux/gather/sample')

      expect(info).to include('actions' => { 0 => 'Dump' }, 'default_action' => 'Dump')
      expect(info).not_to have_key('stance')
    end
  end

  describe '#rpc_search' do
    it 'maps framework search results into short metadata hashes' do
      mod = double(
        'Module',
        type: 'exploit',
        name: 'DistCC Exec',
        fullname: 'exploit/unix/misc/distcc_exec',
        rank: Msf::ExcellentRanking,
        disclosure_date: Date.new(2002, 2, 1)
      )
      undated_mod = double(
        'Module',
        type: 'auxiliary',
        name: 'Port Scanner',
        fullname: 'auxiliary/scanner/portscan/tcp',
        rank: Msf::NormalRanking,
        disclosure_date: nil
      )
      allow(framework).to receive(:search).with('distcc').and_return([mod, undated_mod])

      expect(rpc.rpc_search('distcc')).to eq([
        {
          'type' => 'exploit',
          'name' => 'DistCC Exec',
          'fullname' => 'exploit/unix/misc/distcc_exec',
          'rank' => 'excellent',
          'disclosuredate' => '2002-02-01'
        },
        {
          'type' => 'auxiliary',
          'name' => 'Port Scanner',
          'fullname' => 'auxiliary/scanner/portscan/tcp',
          'rank' => 'normal',
          'disclosuredate' => ''
        }
      ])
    end
  end
end

RSpec.describe Msf::RPC::RPC_Module, 'compatibility, options, formats, and encoding endpoints' do
  include_context 'with mocked RPC_Module framework'

  describe 'compatibility endpoints' do
    it 'returns compatible payload refnames for exploits via #rpc_compatible_payloads' do
      mod = double('ExploitModule', compatible_payloads: [['generic/shell_reverse_tcp', double], ['cmd/unix/reverse', double]])
      allow(modules).to receive(:create).with('exploit/unix/misc/distcc_exec').and_return(mod)

      expect(rpc.rpc_compatible_payloads('unix/misc/distcc_exec')).to eq(
        'payloads' => %w[generic/shell_reverse_tcp cmd/unix/reverse]
      )
    end

    it 'exposes #rpc_compatible_exploit_payloads as an alias' do
      mod = double('ExploitModule', compatible_payloads: [['generic/custom', double]])
      allow(modules).to receive(:create).with('exploit/unix/misc/distcc_exec').and_return(mod)

      expect(rpc.rpc_compatible_exploit_payloads('unix/misc/distcc_exec')).to eq(
        'payloads' => ['generic/custom']
      )
    end

    it 'returns compatible payload refnames for evasion modules via #rpc_compatible_evasion_payloads' do
      mod = double('EvasionModule', compatible_payloads: [['windows/meterpreter/reverse_tcp', double]])
      allow(modules).to receive(:create).with('evasion/windows/windows_defender_exe').and_return(mod)

      expect(rpc.rpc_compatible_evasion_payloads('windows/windows_defender_exe')).to eq(
        'payloads' => ['windows/meterpreter/reverse_tcp']
      )
    end

    it 'updates TARGET in datastore for #rpc_target_compatible_payloads' do
      datastore = {}
      mod = double('ExploitModule', datastore: datastore, compatible_payloads: [['linux/x64/shell_reverse_tcp', double]])
      allow(modules).to receive(:create).with('exploit/linux/http/sample').and_return(mod)

      result = rpc.rpc_target_compatible_payloads('linux/http/sample', '2')

      expect(datastore['TARGET']).to eq(2)
      expect(result).to eq('payloads' => ['linux/x64/shell_reverse_tcp'])
    end

    it 'updates TARGET in datastore for #rpc_target_compatible_evasion_payloads' do
      datastore = {}
      mod = double('EvasionModule', datastore: datastore, compatible_payloads: [['windows/x64/shell_reverse_tcp', double]])
      allow(modules).to receive(:create).with('evasion/windows/windows_defender_exe').and_return(mod)

      result = rpc.rpc_target_compatible_evasion_payloads('windows/windows_defender_exe', 1)

      expect(datastore['TARGET']).to eq(1)
      expect(result).to eq('payloads' => ['windows/x64/shell_reverse_tcp'])
    end

    describe '#rpc_compatible_sessions' do
      it 'resolves post modules by default and returns session IDs' do
        mod = double('PostModule', compatible_sessions: [1, 3])
        allow(modules).to receive(:create).with('post/multi/gather/env').and_return(mod)

        expect(rpc.rpc_compatible_sessions('multi/gather/env')).to eq('sessions' => [1, 3])
      end

      it 'supports local exploit modules prefixed with exploit/' do
        mod = double('LocalExploit', compatible_sessions: [2])
        allow(modules).to receive(:create).with('exploit/linux/local/sudo').and_return(mod)

        expect(rpc.rpc_compatible_sessions('exploit/linux/local/sudo')).to eq('sessions' => [2])
      end

      it 'supports auxiliary modules prefixed with auxiliary/' do
        mod = double('LocalAuxiliary', compatible_sessions: [4])
        allow(modules).to receive(:create).with('auxiliary/post_like/sample').and_return(mod)

        expect(rpc.rpc_compatible_sessions('auxiliary/post_like/sample')).to eq('sessions' => [4])
      end

      it 'raises Msf::RPC::Exception (500) for modules without compatible_sessions' do
        mod = double('RemoteExploit')
        allow(modules).to receive(:create).with('exploit/unix/misc/distcc_exec').and_return(mod)

        expect { rpc.rpc_compatible_sessions('exploit/unix/misc/distcc_exec') }
          .to raise_error(Msf::RPC::Exception) { |error| expect(error.code).to eq(500) }
      end
    end
  end

  describe '#rpc_options' do
    it 'returns option schemas including defaults, evasion flags, and multi-choice enums' do
      opt_rport = double('OptRport', type: 'port', required: true, advanced: false, evasion: false, desc: 'Target port', default: 1414, enums: [])
      opt_mode = double('OptMode', type: 'enum', required: false, advanced: true, evasion: true, desc: 'Mode', default: nil, enums: %w[fast stealth])
      mod = double('Module', options: { 'RPORT' => opt_rport, 'MODE' => opt_mode })
      allow(modules).to receive(:create).with('auxiliary/scanner/misc/sample').and_return(mod)

      expect(rpc.rpc_options('auxiliary', 'scanner/misc/sample')).to eq(
        'RPORT' => {
          'type' => 'port',
          'required' => true,
          'advanced' => false,
          'evasion' => false,
          'desc' => 'Target port',
          'default' => 1414
        },
        'MODE' => {
          'type' => 'enum',
          'required' => false,
          'advanced' => true,
          'evasion' => true,
          'desc' => 'Mode',
          'enums' => %w[fast stealth]
        }
      )
    end
  end

  describe 'format, platform, and architecture endpoints' do
    it 'returns executable formats via #rpc_executable_formats' do
      allow(Msf::Util::EXE).to receive(:to_executable_fmt_formats).and_return(%w[elf exe])

      expect(rpc.rpc_executable_formats).to eq(%w[elf exe])
    end

    it 'returns transform formats via #rpc_transform_formats' do
      allow(Msf::Simple::Buffer).to receive(:transform_formats).and_return(%w[c ruby])

      expect(rpc.rpc_transform_formats).to eq(%w[c ruby])
    end

    it 'returns encryption formats via #rpc_encryption_formats' do
      allow(Msf::Simple::Buffer).to receive(:encryption_formats).and_return(%w[aes256 rc4])

      expect(rpc.rpc_encryption_formats).to eq(%w[aes256 rc4])
    end

    it 'returns sorted lowercase platform names via #rpc_platforms' do
      allow(Msf::Module::Platform).to receive(:subclasses).and_return([
        double('WinPlatform', realname: 'Windows'),
        double('LinPlatform', realname: 'Linux')
      ])

      expect(rpc.rpc_platforms).to eq(%w[linux windows])
    end

    it 'returns sorted architectures via #rpc_architectures' do
      stub_const('ARCH_ALL', %w[x64 cmd x86])

      expect(rpc.rpc_architectures).to eq(%w[cmd x64 x86])
    end

    it 'combines transform and executable formats via #rpc_encode_formats' do
      allow(Msf::Simple::Buffer).to receive(:transform_formats).and_return(%w[c raw])
      allow(Msf::Util::EXE).to receive(:to_executable_fmt_formats).and_return(%w[elf exe])

      expect(rpc.rpc_encode_formats).to eq(%w[c raw elf exe])
    end
  end

  describe '#rpc_encode' do
    let(:enc_datastore) { {} }
    let(:encoder) { double('Encoder', refname: 'x86/shikata_ga_nai', datastore: enc_datastore) }
    let(:transformed_platform) { double('PlatformList') }

    before do
      allow(Msf::Simple::Buffer).to receive(:transform_formats).and_return(%w[c ruby raw])
      allow(Msf::Util::EXE).to receive(:to_executable_fmt_formats).and_return(%w[elf exe])
      allow(encoders).to receive(:create).with('x86/shikata_ga_nai').and_return(encoder)
    end

    it 'raises Msf::RPC::Exception (500) when given an unsupported format' do
      expect { rpc.rpc_encode('AAAA', 'x86/shikata_ga_nai', { 'format' => 'invalid_fmt' }) }
        .to raise_error(Msf::RPC::Exception) { |error| expect(error.code).to eq(500) }
    end

    it 'raises Msf::RPC::Exception (500) when encoder does not exist' do
      allow(encoders).to receive(:create).with('x86/missing_encoder').and_return(nil)

      expect { rpc.rpc_encode('AAAA', 'x86/missing_encoder', {}) }
        .to raise_error(Msf::RPC::Exception) do |error|
          expect(error.code).to eq(500)
          expect(error.message).to eq('Invalid Encoder: x86/missing_encoder')
        end
    end

    it 'raises Msf::RPC::Exception (500) when options is not a Hash' do
      expect { rpc.rpc_encode('AAAA', 'x86/shikata_ga_nai', 'not_a_hash') }
        .to raise_error(Msf::RPC::Exception) { |error| expect(error.code).to eq(500) }
    end

    it 'raises Msf::RPC::Exception (500) when options is false' do
      expect { rpc.rpc_encode('AAAA', 'x86/shikata_ga_nai', false) }
        .to raise_error(Msf::RPC::Exception) do |error|
          expect(error.code).to eq(500)
          expect(error.message).to eq('Encoding options must be a Hash')
        end
    end

    it 'defaults options to an empty Hash when nil is passed' do
      allow(encoder).to receive(:encode).with('AAAA', '', nil, nil).and_return('ENCODED')
      allow(Msf::Util::EXE).to receive(:to_executable_fmt).and_return(nil)
      allow(Msf::Simple::Buffer).to receive(:transform).with('ENCODED', 'ruby').and_return('buf = "ENCODED"')

      expect(rpc.rpc_encode('AAAA', 'x86/shikata_ga_nai', nil)).to eq('encoded' => 'buf = "ENCODED"')
    end

    it 'encodes data for ecount iterations and falls back to Buffer.transform when executable fmt returns nil' do
      allow(Msf::Module::PlatformList).to receive(:transform).with('linux').and_return(transformed_platform)
      expect(encoder).to receive(:encode).with('AAAA', "\x00", nil, transformed_platform).ordered.and_return('PASS1')
      expect(encoder).to receive(:encode).with('PASS1', "\x00", nil, transformed_platform).ordered.and_return('PASS2')
      allow(Msf::Util::EXE).to receive(:to_executable_fmt).and_return(nil)
      allow(Msf::Simple::Buffer).to receive(:transform).with('PASS2', 'ruby').and_return('buf = "PASS2"')

      result = rpc.rpc_encode(
        'AAAA',
        'x86/shikata_ga_nai',
        { 'badchars' => "\x00", 'platform' => 'linux', 'arch' => 'x86', 'ecount' => 2 }
      )

      expect(result).to eq('encoded' => 'buf = "PASS2"')
    end

    it 'returns executable output directly when to_executable_fmt succeeds' do
      allow(encoder).to receive(:encode).with('AAAA', '', nil, nil).and_return('ENCODED')
      allow(Msf::Util::EXE).to receive(:to_executable_fmt)
        .with(framework, 'x86', nil, 'ENCODED', 'elf', { inject: nil, template: nil, template_path: nil })
        .and_return("\x7fELF")

      result = rpc.rpc_encode('AAAA', 'x86/shikata_ga_nai', { 'arch' => 'x86', 'format' => 'elf' })

      expect(result).to eq('encoded' => "\x7fELF")
    end

    it 'raises Msf::RPC::Exception (500) without backtrace and logs the exception with backtrace when encoder execution fails' do
      failure = RuntimeError.new('encoding failed')
      failure.set_backtrace(['encoder.rb:42:in `encode\'', 'rpc_module.rb:718:in `rpc_encode\''])
      allow(encoder).to receive(:encode).and_raise(failure)
      allow(rpc).to receive(:elog)

      expect { rpc.rpc_encode('AAAA', 'x86/shikata_ga_nai', { 'format' => 'c' }) }
        .to raise_error(Msf::RPC::Exception) do |error|
          expect(error.code).to eq(500)
          expect(error.message).to eq('x86/shikata_ga_nai failed: encoding failed')
          expect(error.message).not_to include('encoder.rb:42')
        end
      expect(rpc).to have_received(:elog).with(
        "Module encoding failed for x86/shikata_ga_nai\nencoder.rb:42:in `encode'\nrpc_module.rb:718:in `rpc_encode'",
        error: failure
      )
    end
  end
end
