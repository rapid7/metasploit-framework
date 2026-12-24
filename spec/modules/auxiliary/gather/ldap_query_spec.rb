require 'rspec'

RSpec.describe 'LDAP query action loading' do
  include_context 'Msf::Simple::Framework#modules loading'

  let(:config_directory) { Dir.mktmpdir }

  let(:subject) do
    load_and_create_module(
      module_type: 'auxiliary',
      reference_name: 'gather/ldap_query'
    )
  end

  before(:each) do
    allow(Msf::Config).to receive(:config_directory).and_return(config_directory)
    File.write(File.join(config_directory, 'ldap_queries.yaml'), user_queries)
  end

  after(:each) do
    FileUtils.rm_rf(config_directory)
  end

  context 'when the user query file contains an invalid entry' do
    let(:user_queries) do
      <<~YAML
        ---
        queries:
          - action: MY_QUERY_WITHOUT_ATTRIBUTES
            filter: '(objectClass=user)'
          - action: MY_VALID_QUERY
            filter: '(objectClass=user)'
            attributes:
              - dn
      YAML
    end

    it 'skips the invalid entry and keeps the other actions' do
      action_names = subject.actions.map(&:name)

      expect(action_names).to include('ENUM_ACCOUNTS', 'MY_VALID_QUERY', 'RUN_QUERY_FILE', 'RUN_SINGLE_QUERY')
      expect(action_names).not_to include('MY_QUERY_WITHOUT_ATTRIBUTES')
    end
  end

  context 'when the user query file contains an entry without an action' do
    let(:user_queries) do
      <<~YAML
        ---
        queries:
          - filter: '(objectClass=user)'
            attributes:
              - dn
          - action: MY_VALID_QUERY
            filter: '(objectClass=user)'
            attributes:
              - dn
      YAML
    end

    it 'skips the invalid entry and keeps the other actions' do
      action_names = subject.actions.map(&:name)

      expect(action_names).to include('ENUM_ACCOUNTS', 'MY_VALID_QUERY', 'RUN_QUERY_FILE', 'RUN_SINGLE_QUERY')
      expect(action_names).to all(be_present)
    end
  end

  context 'when the user query file contains an entry without a filter' do
    let(:user_queries) do
      <<~YAML
        ---
        queries:
          - action: MY_QUERY_WITHOUT_FILTER
            attributes:
              - dn
          - action: MY_VALID_QUERY
            filter: '(objectClass=user)'
            attributes:
              - dn
      YAML
    end

    it 'skips the invalid entry and keeps the other actions' do
      action_names = subject.actions.map(&:name)

      expect(action_names).to include('ENUM_ACCOUNTS', 'MY_VALID_QUERY', 'RUN_QUERY_FILE', 'RUN_SINGLE_QUERY')
      expect(action_names).not_to include('MY_QUERY_WITHOUT_FILTER')
    end
  end

  context 'when the user query file uses a reserved action name' do
    let(:user_queries) do
      <<~YAML
        ---
        queries:
          - action: RUN_SINGLE_QUERY
            filter: '(objectClass=user)'
            attributes:
              - dn
      YAML
    end

    it 'skips the entry and keeps the other actions' do
      action_names = subject.actions.map(&:name)

      expect(action_names).to include('ENUM_ACCOUNTS', 'RUN_QUERY_FILE', 'RUN_SINGLE_QUERY')
      expect(action_names.count('RUN_SINGLE_QUERY')).to eq(1)
    end
  end
end
