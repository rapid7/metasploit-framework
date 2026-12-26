# -*- coding: binary -*-

require 'rspec'

RSpec.describe 'auxiliary/gather/windows_secrets_dump' do # rubocop:disable Metrics/BlockLength
  include_context 'Msf::Simple::Framework#modules loading'

  let(:mod) do
    load_and_create_module(
      module_type: 'auxiliary',
      reference_name: 'gather/windows_secrets_dump'
    )
  end
  let(:default_name) { nil }
  let(:default_domain) { nil }
  let(:dns_domain_name) { nil }
  let(:smb_client) do
    instance_double(
      RubySMB::Client,
      default_name: default_name,
      default_domain: default_domain,
      dns_domain_name: dns_domain_name
    )
  end
  let(:simple) { double('SimpleClient', client: smb_client, peerhost: '192.0.2.13') }
  let(:tree) { double('SMBTree') }

  before(:each) do
    allow(mod).to receive(:simple).and_return(simple)
    allow(mod).to receive(:vprint_status)
    allow(mod).to receive(:vprint_warning)
    allow(mod).to receive(:print_error)
    mod.instance_variable_set(:@tree, tree)
    mod.datastore['SMBDomain'] = 'AD.EXAMPLE.TEST'
  end

  describe '#get_machine_kerberos_salt' do
    context 'when explicit host and domain are provided' do
      it 'builds the Kerberos machine salt from the provided values' do
        expect(mod.get_machine_kerberos_salt(host: 'DC3', domain: 'corp.test')).to eq('CORP.TESThostdc3.corp.test'.b)
      end

      it 'strips whitespace and trailing dots from domain' do
        expect(mod.get_machine_kerberos_salt(host: ' DC3 ', domain: 'corp.test.')).to eq('CORP.TESThostdc3.corp.test'.b)
      end
    end

    context 'when host or domain is missing' do
      it 'returns an empty binary string when host is nil' do
        expect(mod.get_machine_kerberos_salt(host: nil, domain: 'corp.test')).to eq(''.b)
      end

      it 'returns an empty binary string when domain is blank' do
        expect(mod.get_machine_kerberos_salt(host: 'DC3', domain: '  ')).to eq(''.b)
      end

      it 'returns an empty binary string when domain starts with a dot' do
        expect(mod.get_machine_kerberos_salt(host: 'DC3', domain: '.corp.test')).to eq(''.b)
      end
    end

    context 'when called without arguments' do
      let(:default_name) { 'DC3' }
      let(:dns_domain_name) { 'corp.test' }

      it 'defaults to simple.client attributes' do
        expect(mod.get_machine_kerberos_salt).to eq('CORP.TESThostdc3.corp.test'.b)
      end
    end
  end

  describe '#get_machine_kerberos_keys' do
    let(:raw_secret) { 'A'.b * 16 }

    before(:each) do
      allow(mod).to receive(:vprint_error)
      allow(mod).to receive(:aes256_cts_hmac_sha1_96).and_return('aes256-key'.b)
      allow(mod).to receive(:aes128_cts_hmac_sha1_96).and_return('aes128-key'.b)
      allow(mod).to receive(:des_cbc_md5).and_return('des-key'.b)
    end

    context 'when explicit host and domain are provided and client identity is unset' do
      it 'forwards host and domain to derive keys with the expected salt' do
        expected_salt = 'CORP.TESThostdc3.corp.test'.b
        expect(mod).to receive(:aes256_cts_hmac_sha1_96).with(anything, expected_salt).and_return('aes256-key'.b)
        expect(mod).to receive(:aes128_cts_hmac_sha1_96).with(anything, expected_salt).and_return('aes128-key'.b)
        expect(mod).to receive(:des_cbc_md5).with(anything, expected_salt).and_return('des-key'.b)

        keys = mod.get_machine_kerberos_keys(raw_secret, 'CORP\\DC3$', host: 'DC3', domain: 'corp.test.')
        expect(keys.map { |k| [k[:enctype], k[:salt]] }).to eq([
          [Rex::Proto::Kerberos::Crypto::Encryption::AES256, expected_salt],
          [Rex::Proto::Kerberos::Crypto::Encryption::AES128, expected_salt],
          [Rex::Proto::Kerberos::Crypto::Encryption::DES_CBC_MD5, expected_salt],
          [Rex::Proto::Kerberos::Crypto::Encryption::RC4_HMAC, nil]
        ])
      end
    end

    context 'when host or domain is missing' do
      it 'returns an empty array without invoking key derivation helpers' do
        expect(mod).not_to receive(:aes256_cts_hmac_sha1_96)
        expect(mod).not_to receive(:aes128_cts_hmac_sha1_96)
        expect(mod).not_to receive(:des_cbc_md5)
        expect(mod).to receive(:vprint_error).with('Unable to get the salt')

        expect(mod.get_machine_kerberos_keys(raw_secret, 'CORP\\DC3$', host: nil, domain: 'corp.test')).to eq([])
      end
    end

    context 'when called without keyword arguments' do
      let(:default_name) { 'DC3' }
      let(:dns_domain_name) { 'corp.test' }

      it 'defaults to simple.client attributes' do
        keys = mod.get_machine_kerberos_keys(raw_secret, 'CORP\\DC3$')
        expect(keys.first[:salt]).to eq('CORP.TESThostdc3.corp.test'.b)
      end
    end
  end

  describe '#print_secret' do
    context 'when printing a $MACHINE.ACC secret' do
      let(:raw_secret) { 'A'.b * 16 }

      before(:each) do
        allow(mod).to receive(:print_line)
        allow(mod).to receive(:get_machine_name_and_domain_info).and_return(['DC3', 'CORP', 'corp.test'])
        allow(mod).to receive(:report_creds).and_return(true)
      end

      it 'forwards discovered machine and domain to get_machine_kerberos_keys' do
        expect(mod).to receive(:get_machine_kerberos_keys).with(
          raw_secret,
          'CORP\\DC3$',
          host: 'DC3',
          domain: 'corp.test'
        ).and_return([])

        mod.print_secret('$MACHINE.ACC', raw_secret)
      end

      context 'when the machine name could not be identified' do
        before(:each) do
          allow(mod).to receive(:get_machine_name_and_domain_info).and_return([nil, nil, 'corp.test'])
          allow(mod).to receive(:get_machine_kerberos_keys).and_return([])
        end

        it 'does not attach an Active Directory realm when reporting credentials' do
          expect(mod).to receive(:report_creds).with('\\$', anything).ordered.and_return(true)
          expect(mod).to receive(:report_creds).with('\\$', anything, type: :password).ordered.and_return(true)

          mod.print_secret('$MACHINE.ACC', raw_secret)
        end
      end
    end
  end

  let(:lsa_netbios_name) { 'CORP' }
  let(:dns_domain_value) { 'corp.test' }
  let(:policy_info) do
    response = RubySMB::Dcerpc::Lsarpc::LsarQueryInformationPolicyResponse.new(
      policy_information: {
        policy_information_class: RubySMB::Dcerpc::Lsarpc::POLICY_DNS_DOMAIN_INFORMATION,
        policy_information: {
          name: lsa_netbios_name,
          dns_domain_name: dns_domain_value,
          dns_forest_name: dns_domain_value
        }
      },
      error_status: 0
    )
    RubySMB::Dcerpc::Lsarpc::LsarQueryInformationPolicyResponse.read(response.to_binary_s).policy_information
  end

  describe '#get_machine_dns_domain_name' do
    let(:lsarpc) { double('LsarpcPipe', is_connected?: true, close: nil, lsar_close_handle: nil) }
    let(:policy_handle) { double('PolicyHandle') }

    context 'when simple.client.dns_domain_name is already populated' do
      let(:dns_domain_name) { 'existing.test' }

      it 'returns simple.client.dns_domain_name without querying lsarpc' do
        expect(tree).not_to receive(:open_file)
        expect(mod.get_machine_dns_domain_name).to eq('existing.test')
      end
    end

    context 'when simple.client.dns_domain_name is blank' do
      before(:each) do
        allow(tree).to receive(:open_file).with(filename: 'lsarpc', write: true, read: true).and_return(lsarpc)
        allow(lsarpc).to receive(:bind).with(endpoint: RubySMB::Dcerpc::Lsarpc)
        allow(lsarpc).to receive(:lsar_open_policy2).and_return(policy_handle)
        allow(lsarpc).to receive(:lsar_query_information_policy).with(
          policy_handle: policy_handle,
          information_class: RubySMB::Dcerpc::Lsarpc::POLICY_DNS_DOMAIN_INFORMATION
        ).and_return(policy_info)
      end

      it 'queries lsarpc POLICY_DNS_DOMAIN_INFORMATION and closes handle and pipe' do
        expect(lsarpc).to receive(:lsar_close_handle).with(policy_handle: policy_handle)
        expect(lsarpc).to receive(:close)
        expect(mod.get_machine_dns_domain_name).to eq('corp.test')
        # Second call uses memoized value
        expect(mod.get_machine_dns_domain_name).to eq('corp.test')
        expect(tree).to have_received(:open_file).once
      end

      context 'when lsarpc returns a blank dns_domain_name' do
        let(:dns_domain_value) { :null }

        it 'returns nil, memoizes the blank result, and does not fall back to SMBDomain' do
          expect(mod.get_machine_dns_domain_name).to be_nil
          expect(mod.get_machine_dns_domain_name).to be_nil
          expect(tree).to have_received(:open_file).once
        end
      end

      context 'when lsarpc returns a NetBIOS domain mismatching expected_domain' do
        let(:lsa_netbios_name) { 'OTHER' }
        let(:dns_domain_value) { 'other.test' }

        it 'returns nil and logs a warning without re-querying lsarpc' do
          expect(mod).to receive(:vprint_warning).with(/ignoring mismatched DNS domain/).twice
          expect(mod.get_machine_dns_domain_name(expected_domain: 'CORP')).to be_nil
          expect(mod.get_machine_dns_domain_name(expected_domain: 'CORP')).to be_nil
          expect(tree).to have_received(:open_file).once
        end
      end

      context 'when lsarpc returns a null policy_information pointer' do
        let(:policy_info) do
          response = RubySMB::Dcerpc::Lsarpc::LsarQueryInformationPolicyResponse.new(
            policy_information: :null,
            error_status: 0
          )
          RubySMB::Dcerpc::Lsarpc::LsarQueryInformationPolicyResponse.read(response.to_binary_s).policy_information
        end

        it 'returns nil without raising an error' do
          expect(mod.get_machine_dns_domain_name).to be_nil
        end
      end

      context 'when lsarpc returns a null inner dns domain info pointer' do
        let(:policy_info) do
          response = RubySMB::Dcerpc::Lsarpc::LsarQueryInformationPolicyResponse.new(
            policy_information: {
              policy_information_class: RubySMB::Dcerpc::Lsarpc::POLICY_DNS_DOMAIN_INFORMATION,
              policy_information: :null
            },
            error_status: 0
          )
          RubySMB::Dcerpc::Lsarpc::LsarQueryInformationPolicyResponse.read(response.to_binary_s).policy_information
        end

        it 'returns nil without raising an error' do
          expect(mod.get_machine_dns_domain_name).to be_nil
        end
      end

      context 'when lsarpc returns an unexpected policy_information_class' do
        let(:policy_info) do
          response = RubySMB::Dcerpc::Lsarpc::LsarQueryInformationPolicyResponse.new(
            policy_information: {
              policy_information_class: RubySMB::Dcerpc::Lsarpc::POLICY_PRIMARY_DOMAIN_INFORMATION,
              policy_information: {
                name: 'CORP',
                sid: 'S-1-5-21-1-2-3'
              }
            },
            error_status: 0
          )
          RubySMB::Dcerpc::Lsarpc::LsarQueryInformationPolicyResponse.read(response.to_binary_s).policy_information
        end

        it 'returns nil without raising an error' do
          expect(mod.get_machine_dns_domain_name).to be_nil
        end
      end

      context 'when lsarpc raises RubySMB::Error::RubySMBError' do
        before(:each) do
          allow(lsarpc).to receive(:lsar_query_information_policy).and_raise(RubySMB::Error::CommunicationError, 'boom')
        end

        it 'returns nil without memoizing the failure and closes handle and pipe' do
          expect(lsarpc).to receive(:lsar_close_handle).with(policy_handle: policy_handle).twice
          expect(lsarpc).to receive(:close).twice
          expect(mod.get_machine_dns_domain_name).to be_nil
          expect(mod.get_machine_dns_domain_name).to be_nil
          expect(tree).to have_received(:open_file).twice
        end

        it 'recovers on a subsequent lookup when the transient error clears' do
          call_count = 0
          allow(lsarpc).to receive(:lsar_query_information_policy) do
            call_count += 1
            raise RubySMB::Error::CommunicationError, 'transient' if call_count == 1

            policy_info
          end

          expect(mod.get_machine_dns_domain_name).to be_nil
          expect(mod.get_machine_dns_domain_name).to eq('corp.test')
          expect(mod.get_machine_dns_domain_name).to eq('corp.test')
          expect(tree).to have_received(:open_file).twice
        end
      end

      context 'when checking lsarpc connectivity raises RubySMB::Error::RubySMBError' do
        before(:each) do
          allow(lsarpc).to receive(:is_connected?).and_raise(RubySMB::Error::CommunicationError, 'boom')
        end

        it 'still attempts to close the pipe' do
          expect(lsarpc).to receive(:close)
          expect(mod.get_machine_dns_domain_name).to eq('corp.test')
        end
      end

      context 'when lsarpc reports disconnected' do
        before(:each) do
          allow(lsarpc).to receive(:is_connected?).and_return(false)
        end

        it 'does not call close on the pipe' do
          expect(lsarpc).not_to receive(:close)
          expect(mod.get_machine_dns_domain_name).to eq('corp.test')
        end
      end
    end
  end

  describe '#get_machine_name_and_domain_info' do
    let(:wkssvc) { double('WkssvcPipe', is_connected?: true, close: nil) }
    let(:wksta_info) { { wki100_computername: 'DC3', wki100_langroup: 'CORP' } }
    let(:lsarpc) { double('LsarpcPipe', is_connected?: true, close: nil, lsar_close_handle: nil) }
    let(:policy_handle) { double('PolicyHandle') }

    before(:each) do
      allow(tree).to receive(:open_file).with(filename: 'wkssvc', write: true, read: true).and_return(wkssvc)
      allow(wkssvc).to receive(:bind).with(endpoint: RubySMB::Dcerpc::Wkssvc)
      allow(wkssvc).to receive(:netr_wksta_get_info).and_return(wksta_info)
      allow(tree).to receive(:open_file).with(filename: 'lsarpc', write: true, read: true).and_return(lsarpc)
      allow(lsarpc).to receive(:bind).with(endpoint: RubySMB::Dcerpc::Lsarpc)
      allow(lsarpc).to receive(:lsar_open_policy2).and_return(policy_handle)
      allow(lsarpc).to receive(:lsar_query_information_policy).and_return(policy_info)
    end

    context 'when all simple.client peer info attributes are set' do
      let(:default_name) { 'DC3' }
      let(:default_domain) { 'CORP' }
      let(:dns_domain_name) { 'corp.test' }

      it 'returns simple.client values without calling wkssvc or lsarpc' do
        expect(tree).not_to receive(:open_file)
        expect(mod.get_machine_name_and_domain_info).to eq(['DC3', 'CORP', 'corp.test'])
      end
    end

    context 'when default_name and default_domain are nil (Kerberos auth)' do
      it 'queries wkssvc and lsarpc for authoritative names and closes pipes' do
        expect(wkssvc).to receive(:close)
        expect(lsarpc).to receive(:close)
        expect(mod.get_machine_name_and_domain_info).to eq(['DC3', 'CORP', 'corp.test'])
      end
    end

    context 'when default_name is set but default_domain is blank' do
      let(:default_name) { 'DC3' }
      let(:default_domain) { '' }

      it 'still queries wkssvc for the authoritative NetBIOS domain' do
        expect(wkssvc).to receive(:netr_wksta_get_info).and_return(wksta_info)
        expect(mod.get_machine_name_and_domain_info).to eq(['DC3', 'CORP', 'corp.test'])
      end
    end

    context 'when default_name and default_domain are set but dns_domain_name is blank' do
      let(:default_name) { 'DC3' }
      let(:default_domain) { 'CORP' }
      let(:dns_domain_name) { nil }

      it 'discovers dns_domain_name via lsarpc without calling wkssvc' do
        expect(tree).not_to receive(:open_file).with(filename: 'wkssvc', write: true, read: true)
        expect(mod.get_machine_name_and_domain_info).to eq(['DC3', 'CORP', 'corp.test'])
      end
    end

    context 'when wkssvc returns null pointer fields' do
      let(:wksta_info) do
        response = RubySMB::Dcerpc::Wkssvc::NetrWkstaGetInfoResponse.new(
          wksta_info: {
            level: RubySMB::Dcerpc::Wkssvc::WKSTA_INFO_100,
            info: {
              wki100_platform_id: 500,
              wki100_computername: :null,
              wki100_langroup: :null,
              wki100_ver_major: 10,
              wki100_ver_minor: 0
            }
          },
          error_status: 0
        )
        RubySMB::Dcerpc::Wkssvc::NetrWkstaGetInfoResponse.read(response.to_binary_s).wksta_info.info
      end

      it 'treats null NDR pointers as nil instead of raising or returning "null"' do
        expect(mod.get_machine_name_and_domain_info).to eq([nil, nil, 'corp.test'])
      end
    end

    context 'when wkssvc returns a NetBIOS domain that does not match lsarpc' do
      let(:lsa_netbios_name) { 'OTHER' }
      let(:dns_domain_value) { 'other.test' }

      it 'drops the mismatched DNS domain name' do
        expect(mod.get_machine_name_and_domain_info).to eq(['DC3', 'CORP', nil])
      end
    end

    context 'when wkssvc raises RubySMB::Error::RubySMBError' do
      before(:each) do
        allow(wkssvc).to receive(:netr_wksta_get_info).and_raise(RubySMB::Error::CommunicationError, 'boom')
      end

      it 'returns available client identity with discovered DNS domain and closes the wkssvc pipe' do
        expect(wkssvc).to receive(:close)
        expect(mod.get_machine_name_and_domain_info).to eq([nil, nil, 'corp.test'])
      end
    end
  end
end
