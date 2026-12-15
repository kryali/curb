require File.expand_path(File.join(File.dirname(__FILE__), 'helper'))
require 'socket'
require 'stringio'

begin
  require 'async'
rescue LoadError
  HAS_ASYNC_SHARED = false
else
  HAS_ASYNC_SHARED = true
end

# Tests for the fiber-scheduler spike: configurable scheduler multi, shared
# connection cache across per-thread scheduler multis, Multi#perform_easy and
# Curl.scheduler_stats.
class TestCurbFiberSharedMulti < Test::Unit::TestCase
  # Minimal keep-alive HTTP/1.1 server that counts accepted TCP connections and
  # the peak number of simultaneously open connections.
  class CountingServer
    attr_reader :port, :accepts, :max_open

    def open_connections
      @lock.synchronize { @open }
    end

    def initialize(delay: 0.02, close_after_response: false)
      @delay = delay
      @close_after_response = close_after_response
      @accepts = 0
      @open = 0
      @max_open = 0
      @lock = Mutex.new
      @srv = TCPServer.new('127.0.0.1', 0)
      @srv.listen(512)
      @port = @srv.addr[1]
      @thread = Thread.new do
        loop do
          client = @srv.accept
          @lock.synchronize { @accepts += 1; @open += 1; @max_open = [@max_open, @open].max }
          Thread.new(client) { |c| serve(c) }
        rescue IOError, SystemCallError
          break
        end
      end
    end

    def url(path = '/x')
      "http://127.0.0.1:#{@port}#{path}"
    end

    def close
      @thread.kill
      @srv.close unless @srv.closed?
    end

    private

    def serve(client)
      loop do
        request_line = client.gets or break
        while (line = client.gets) && line != "\r\n"; end
        sleep(request_line.include?('/slow') ? 30 : @delay)
        if @close_after_response
          client.write "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
          break
        end
        client.write "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
      end
    rescue IOError, SystemCallError
    ensure
      @lock.synchronize { @open -= 1 }
      client.close rescue nil
    end
  end

  def setup
    @servers = []
  end

  def teardown
    Curl.scheduler_multi_options = nil
    Curl.scheduler_share = nil
    @servers.each(&:close)
  end

  def server(**opts)
    CountingServer.new(**opts).tap { |s| @servers << s }
  end

  def skip_unless_async
    omit('Async gem not available') unless HAS_ASYNC_SHARED
    omit('Fiber scheduler unsupported') unless Fiber.respond_to?(:set_scheduler)
    omit('Windows') if WINDOWS
  end

  # Runs +block+ in a fresh thread inside an Async reactor.
  # A stranded transfer would leave the reactor waiting forever, so bound it.
  def join_or_fail(thread, seconds = 30)
    return thread.value if thread.join(seconds)

    thread.kill
    flunk "thread did not finish within #{seconds}s (stuck reactor or stranded transfer)"
  end

  def in_async_thread(&block)
    join_or_fail(Thread.new { Async { |task| block.call(task) }.wait })
  end

  def perform_many(task, url, count)
    count.times.map do
      task.async do
        e = Curl::Easy.new(url)
        e.perform
        e.response_code
      end
    end.map(&:wait)
  end

  # ---------------- item 1: scheduler_multi_options ----------------

  def test_scheduler_multi_options_validation
    assert_raise(ArgumentError) { Curl.scheduler_multi_options = {bogus: 1} }
    assert_raise(ArgumentError) { Curl.scheduler_multi_options = {max_connects: -1} }
    assert_raise(ArgumentError) { Curl.scheduler_multi_options = {max_host_connections: 'x'} }
    assert_raise(ArgumentError) { Curl.scheduler_multi_options = 5 }

    Curl.scheduler_multi_options = {pipeline: Curl::CURLPIPE_MULTIPLEX, max_connects: 1000, max_host_connections: 64}
    assert_equal 64, Curl.scheduler_multi_options[:max_host_connections]
    assert Curl.scheduler_multi_options.frozen?

    Curl.scheduler_multi_options = nil
    assert_equal({}, Curl.scheduler_multi_options)
  end

  def test_scheduler_multi_options_applied_to_new_multi
    skip_unless_async
    srv = server(delay: 0.05)
    Curl.scheduler_multi_options = {max_host_connections: 2, max_connects: 10}

    codes = in_async_thread { |task| perform_many(task, srv.url, 8) }

    assert_equal [200] * 8, codes
    assert_operator srv.max_open, :<=, 2, 'max_host_connections should cap parallel connections'
  end

  def test_scheduler_multi_options_applied_to_existing_multi_on_next_use
    skip_unless_async
    srv = server(delay: 0.05)

    in_async_thread do |task|
      perform_many(task, srv.url, 6)                    # multi created, unrestricted
      assert_operator srv.max_open, :>=, 3
      peak_before = srv.max_open

      Curl.scheduler_multi_options = {max_host_connections: 1}
      # Idle connections already exist from the first burst; let them be reused.
      codes = perform_many(task, srv.url, 6)
      assert_equal [200] * 6, codes
      assert_equal peak_before, srv.max_open, 'reconfigured multi must not open more connections'
      # And the state records that the new generation was applied.
      state = Curl.scheduler_state
      assert_equal Curl.__send__(:ractor_local_state)[:scheduler_config_generation], state[:config_generation]
    end
  end

  # ---------------- item 2: scheduler_share ----------------

  def test_scheduler_share_validation
    assert_raise(ArgumentError) { Curl.scheduler_share = 'nope' }
    Curl.scheduler_share = true
    assert_kind_of Curl::Share, Curl.scheduler_share
    Curl.scheduler_share = nil
    assert_nil Curl.scheduler_share
  end

  # Threads that burst at different times: per-thread pools each open their own
  # connections, a shared pool reuses idle ones.
  def run_staggered_threads(srv, threads: 4, fibers: 5)
    threads.times.map do |i|
      Thread.new do
        sleep(i * 0.4)
        Async { |task| perform_many(task, srv.url, fibers) }.wait
      end
    end.each { |t| join_or_fail(t) }
  end

  def test_scheduler_share_reduces_connections_across_threads
    skip_unless_async
    Curl.scheduler_multi_options = {max_connects: 1000, max_host_connections: 64}

    plain = server(delay: 0.02)
    run_staggered_threads(plain)
    without_share = plain.accepts

    Curl.scheduler_share = true
    shared = server(delay: 0.02)
    run_staggered_threads(shared)
    with_share = shared.accepts
    process_stats = Curl.scheduler_stats(scope: :process)

    assert_equal 20, without_share, 'each thread keeps its own pool'
    assert_operator with_share, :<, without_share
    assert_operator with_share, :<=, 8, "shared pool should need about one burst of connections (got #{with_share})"
    assert_operator process_stats[:connections_opened], :>=, with_share + without_share
  end

  def capture_stderr
    old = $stderr
    $stderr = StringIO.new
    yield
    $stderr.string
  ensure
    $stderr = old
  end

  def test_scheduler_share_warns_once_without_max_connects
    Curl.__send__(:ractor_local_state).delete(:scheduler_share_warned)
    Curl.scheduler_multi_options = nil
    err = capture_stderr { Curl.scheduler_share = true; Curl.scheduler_share = true }
    assert_equal 1, err.scan('curb: Curl.scheduler_share is set').size
    Curl.__send__(:ractor_local_state).delete(:scheduler_share_warned)
    Curl.scheduler_multi_options = {max_connects: 100}
    err = capture_stderr { Curl.scheduler_share = true }
    assert_equal '', err
  end

  def test_scheduler_share_does_not_override_explicit_share
    skip_unless_async
    srv = server
    mine = Curl::Share.new
    mine.enable :dns
    Curl.scheduler_share = true
    in_async_thread do
      e = Curl::Easy.new(srv.url)
      e.share = mine
      e.perform
      assert_same mine, e.share
      e2 = Curl::Easy.new(srv.url)
      e2.perform
      assert_same Curl.scheduler_share, e2.share
    end
  end

  # ---------------- item 3: Multi#perform_easy ----------------

  def test_perform_easy_many_fibers_one_multi
    skip_unless_async
    srv = server(delay: 0.1)
    multi = Curl::Multi.new
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)

    codes = in_async_thread do |task|
      task.async {}.wait
      10.times.map do
        task.async do
          e = Curl::Easy.new(srv.url)
          assert_equal true, multi.perform_easy(e)
          e.response_code
        end
      end.map(&:wait)
    end

    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    assert_equal [200] * 10, codes
    assert_operator elapsed, :<, 0.7, 'requests should overlap (serial would be ~1.0s)'
    assert_operator srv.max_open, :>=, 5
    assert multi.idle?
    stats = multi.perform_easy_stats
    assert_equal 10, stats[:completed]
    assert_equal 0, stats[:in_flight]
    assert_equal 0, stats[:waiters]
  ensure
    multi&.close
  end

  def test_perform_easy_raises_for_failed_transfer_only_in_that_fiber
    skip_unless_async
    srv = server(delay: 0.01)
    multi = Curl::Multi.new
    unused = TCPServer.new('127.0.0.1', 0)
    dead_port = unused.addr[1]
    unused.close

    results = in_async_thread do |task|
      bad = task.async do
        multi.perform_easy(Curl::Easy.new("http://127.0.0.1:#{dead_port}/"))
        :no_error
      rescue Curl::Err::CurlError => e
        e.class
      end
      good = task.async do
        e = Curl::Easy.new(srv.url)
        multi.perform_easy(e)
        e.response_code
      end
      [bad.wait, good.wait]
    end

    assert_equal Curl::Err::ConnectionFailedError, results[0]
    assert_equal 200, results[1]
  ensure
    multi&.close
  end

  def test_perform_easy_requires_scheduler
    multi = Curl::Multi.new
    assert_raise(ArgumentError) { multi.perform_easy(Curl::Easy.new('http://127.0.0.1:1/')) }
  ensure
    multi&.close
  end

  # ---------------- item 4: scheduler_stats ----------------

  def test_scheduler_stats_without_activity
    result = Thread.new { Curl.scheduler_stats }.value
    assert_equal({in_flight: 0, pending: 0, waiters: 0, driver_running: false, completed: 0, cancelled: 0, cancel_errors: 0, connections_opened: 0}, result)
    assert_raise(ArgumentError) { Curl.scheduler_stats(scope: :bogus) }
  end

  def test_scheduler_stats_reports_in_flight_and_waiters
    skip_unless_async
    srv = server(delay: 0.3)
    snapshot = nil

    final = in_async_thread do |task|
      workers = 6.times.map do
        task.async { Curl::Easy.new(srv.url).perform }
      end
      sleep 0.1
      snapshot = Curl.scheduler_stats
      workers.each(&:wait)
      Curl.scheduler_stats
    end

    assert_equal 6, snapshot[:waiters]
    assert_equal 6, snapshot[:in_flight] + snapshot[:pending]
    assert_operator snapshot[:in_flight], :>, 0
    assert_equal true, snapshot[:driver_running]

    assert_equal 0, final[:in_flight]
    assert_equal 0, final[:pending]
    assert_equal 0, final[:waiters]
    assert_equal 6, final[:completed]
    assert_equal srv.accepts, final[:connections_opened]
  end

  # ---------------- cancellation (timeout / stop) ----------------

  def wait_until(timeout = 2.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.01
    end
    true
  end

  # in_flight/pending/waiters must be zero immediately; the driver fiber itself
  # exits on its next turn, so it gets a short bounded wait.
  def assert_quiescent(stats, msg = nil, refresh: nil)
    assert_equal 0, stats[:in_flight], "in_flight stuck #{msg}"
    assert_equal 0, stats[:pending], "pending stuck #{msg}"
    assert_equal 0, stats[:waiters], "waiters stuck #{msg}"
    if refresh
      assert wait_until(1.0) { !refresh.call[:driver_running] }, "driver still running #{msg}"
    end
  end

  # Each variant: [name, lambda(task, srv, multi) running one blocked perform].
  CANCEL_VARIANTS = {
    easy_perform: ->(srv, _multi) { Curl::Easy.new(srv.url).perform },
    perform_easy: ->(srv, multi) { multi.perform_easy(Curl::Easy.new(srv.url)) },
  }.freeze

  def stats_for(variant, multi)
    variant == :perform_easy ? multi.perform_easy_stats : Curl.scheduler_stats
  end

  CANCEL_VARIANTS.each do |variant, work|
    define_method("test_#{variant}_timeout_withdraws_the_transfer") do
      skip_unless_async
      srv = server(delay: 2.0)
      multi = Curl::Multi.new
      outcome = nil

      in_async_thread do |task|
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        outcome = begin
          Async::Task.current.with_timeout(0.1) { work.call(srv, multi) }
        rescue Async::TimeoutError => e
          e
        end
        assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 1.0
        # No waiting for the 2s server delay: the withdrawal is immediate.
        assert_quiescent stats_for(variant, multi), 'right after timeout', refresh: -> { stats_for(variant, multi) }
        assert_equal 1, stats_for(variant, multi)[:cancelled]
        assert multi.idle? if variant == :perform_easy
      end

      assert_kind_of Async::TimeoutError, outcome
      assert wait_until { srv.open_connections == 0 }, 'cancelled transfer leaked its connection'
    ensure
      multi&.close
    end

    define_method("test_#{variant}_stop_withdraws_the_transfer") do
      skip_unless_async
      srv = server(delay: 2.0)
      multi = Curl::Multi.new

      in_async_thread do |task|
        jobs = 5.times.map { task.async { work.call(srv, multi) } }
        sleep 0.1
        assert_equal 5, stats_for(variant, multi)[:waiters]
        jobs.each(&:stop)
        sleep 0.01
        assert_quiescent stats_for(variant, multi), 'right after stop', refresh: -> { stats_for(variant, multi) }
        assert_equal 5, stats_for(variant, multi)[:cancelled]
        assert jobs.all? { |j| j.stopped? }
      end

      assert wait_until { srv.open_connections == 0 }, 'stopped transfers leaked connections'
    ensure
      multi&.close
    end

    define_method("test_#{variant}_cancelled_fiber_is_never_woken_again") do
      skip_unless_async
      srv = server(delay: 0.3)
      multi = Curl::Multi.new
      unblocked = []

      in_async_thread do |task|
        scheduler = Fiber.scheduler
        spy = scheduler.method(:unblock)
        scheduler.define_singleton_method(:unblock) do |blocker, fiber|
          unblocked << [blocker.class, fiber]
          spy.call(blocker, fiber)
        end

        victim_fiber = nil
        slept = nil
        victim = task.async do
          victim_fiber = Fiber.current
          begin
            Async::Task.current.with_timeout(0.05) { work.call(srv, multi) }
          rescue Async::TimeoutError
            nil
          end
          before = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          sleep 0.6   # outlives the server's 0.3s response for the abandoned transfer
          slept = Process.clock_gettime(Process::CLOCK_MONOTONIC) - before
        end
        # A sibling keeps the driver busy past the moment the abandoned transfer
        # would have completed.
        sibling = task.async do
          e = Curl::Easy.new(srv.url)
          variant == :perform_easy ? multi.perform_easy(e) : e.perform
        end
        victim.wait
        sibling.wait

        assert_operator slept, :>=, 0.55, 'sleeping fiber was woken early'
        assert_empty unblocked.select { |_, f| f.equal?(victim_fiber) }, 'cancelled fiber was unblocked'
      end
    ensure
      multi&.close
    end

  end

  # Race: siblings are still being queued/added (their sockets not yet or only
  # partly announced) when the fiber that started the driver is stopped. Repeat
  # because it is timing dependent; every sibling must finish promptly.
  [:easy_perform, :perform_easy].each do |variant|
    [true].each do |close_after|
      define_method("test_#{variant}_stop_parent_right_after_starting_siblings_repeated_close_#{close_after}") do
        skip_unless_async
        srv = server(delay: 0.0, close_after_response: close_after)
        multi = Curl::Multi.new
        run = lambda do |url|
          e = Curl::Easy.new(url)
          e.timeout = 10
          variant == :perform_easy ? multi.perform_easy(e) : e.perform
          e.response_code
        end

        slowest = 0.0
        # A fresh reactor per iteration on one thread: the thread's scheduler
        # multi (and its driver state) survives across reactors.
        results = Thread.new do
          20.times.flat_map do
            Sync do |task|
              parent = task.async { run.call(srv.url('/slow')) }
              sleep 0.1
              started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
              siblings = 3.times.map { task.async { run.call(srv.url('/fast')) } }
              parent.stop
              codes = Async::Task.current.with_timeout(8) { siblings.map(&:wait) }
              slowest = [slowest, Process.clock_gettime(Process::CLOCK_MONOTONIC) - started].max
              sleep 0.05
              codes
            end
          end
        end
        results = join_or_fail(results)

        assert_equal [200] * 60, results
        assert_operator slowest, :<, 2.0, 'a sibling was left unwatched until a long timeout'
      ensure
        multi&.close
      end
    end
  end
end
