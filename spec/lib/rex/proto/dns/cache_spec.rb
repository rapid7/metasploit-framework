require 'rex/proto/dns'

RSpec.describe Rex::Proto::DNS::Cache do
  subject(:cache) { described_class.new }

  # cache_record no-ops unless the monitor is running; pretend it is so the
  # validation path actually runs during the test
  before { cache.instance_variable_set(:@monitor_thread, true) }

  describe '#cache_record' do
    it 'caches a record whose name is a valid hostname' do
      record = Dnsruby::RR.create(name: 'good.example.com.', type: 'A', address: '192.0.2.10')
      cache.cache_record(record)
      expect(cache.records.keys).to include(record)
    end

    it 'skips a forwarded record whose name is not a valid hostname instead of raising' do
      # Regression: real upstream responses carry records whose names fail
      # MATCH_HOSTNAME (e.g. SRV-style underscore labels). Caching them used to
      # raise and kill the dispatch thread; they must be skipped silently.
      record = Dnsruby::RR.create(name: '_ldap._tcp.example.com.', type: 'A', address: '192.0.2.20')
      expect { cache.cache_record(record) }.not_to raise_error
      expect(cache.records).to be_empty
    end
  end

  describe '#stop' do
    # #stop kills the monitor thread when one is running; these unit tests have
    # no real thread, so clear the handle the top-level before sets.
    before { cache.instance_variable_set(:@monitor_thread, nil) }

    # Regression: the flush branch iterated a Hash#select result with a single
    # block arg, binding it to the [record, expire] pair, so delete() never
    # matched a real key and stop(true) removed nothing.
    it 'flushes non-static (ttl > 0) records when flush is requested' do
      record = double('dynamic record', ttl: 300)
      cache.records[record] = ::Time.now.to_i + 300

      cache.stop(true)

      expect(cache.records).to be_empty
    end

    it 'keeps records when flush is not requested' do
      record = double('dynamic record', ttl: 300)
      cache.records[record] = ::Time.now.to_i + 300

      cache.stop(false)

      expect(cache.records).to include(record)
    end

    it 'keeps static (ttl 0) records when flushing' do
      record = double('static record', ttl: 0)
      cache.records[record] = 0

      cache.stop(true)

      expect(cache.records).to include(record)
    end
  end
end
