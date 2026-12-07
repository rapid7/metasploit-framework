# -*- coding: binary -*-

require 'bindata'

require 'rex/proto/kerberos/credential_cache/krb5_ccache_credential_address'
require 'rex/proto/kerberos/credential_cache/krb5_ccache_credential_authdata'
require 'rex/proto/kerberos/credential_cache/krb5_ccache_credential_keyblock'
require 'rex/proto/kerberos/credential_cache/krb5_ccache_principal'
require 'rex/proto/kerberos/credential_cache/primitive'

module Rex::Proto::Kerberos::CredentialCache
  class Krb5CcacheCredential < BinData::Record
    endian :big
    search_prefix :krb5_ccache

    principal           :client
    principal           :server
    credential_keyblock :keyblock
    epoch               :authtime
    epoch               :starttime
    epoch               :endtime
    epoch               :renew_till
    bool                :is_skey
    uint32              :ticket_flags
    uint32              :address_count, initial_value: -> { addresses.length }
    array               :addresses, initial_length: :address_count, type: :credential_address
    uint32              :authdata_count, initial_value: -> { authdatas.length }
    array               :authdatas, initial_length: :authdata_count, type: :credential_authdata
    data                :ticket
    data                :second_ticket

    # Return a Rex::Proto::Kerberos::CredentialCache::Krb5Ccache instance that wraps this credential object.
    # @return [Rex::Proto::Kerberos::CredentialCache::Krb5Ccache]
    # @see Rex::Proto::Kerberos::CredentialCache::Krb5Ccache.from_responses
    # MIT Kerberos stores cache configuration (e.g. fast_avail, pa_type) as credentials whose server principal is in
    # this realm. Their ticket field holds the configuration value rather than a ticket.
    # @see https://web.mit.edu/kerberos/krb5-devel/doc/formats/ccache_file_format.html
    CONFIG_ENTRY_REALM = 'X-CACHECONF:'.freeze

    # @return [Boolean] True if this is a cache configuration entry rather than a ticket
    def config_entry?
      server.realm.to_s == CONFIG_ENTRY_REALM
    end

    def to_ccache
      Rex::Proto::Kerberos::CredentialCache::Krb5Ccache.new(
        default_principal: client,
        credentials: [ self ]
      )
    end
  end
end
