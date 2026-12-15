# frozen_string_literal: true
require 'curb_core'
require 'curl/download'
require 'curl/easy'
require 'curl/multi'
require 'ipaddr'
require 'uri'

# expose shortcut methods
module Curl
  # Module/class instance variables cannot be read or written by non-main
  # Ractors, even when the value itself would otherwise be safe. Keep curb's
  # mutable Ruby-side configuration in storage owned by the current Ractor.
  # Older Rubies retain the historical process-wide state.
  # Ractor capabilities can't change at runtime, so probe them once instead of
  # on every call: this lookup sits on the per-request path.
  RACTOR_LOCAL_STORAGE = !!(defined?(Ractor) && Ractor.respond_to?(:current) &&
                            Ractor.current.respond_to?(:[]) && Ractor.current.respond_to?(:[]=))
  private_constant :RACTOR_LOCAL_STORAGE

  def self.ractor_local_state
    if RACTOR_LOCAL_STORAGE
      Ractor.current[:__curb_ractor_local_state] ||= {scheduler_registry_lock: Mutex.new}
    else
      @legacy_local_state ||= {scheduler_registry_lock: Mutex.new}
    end
  end

  class SafetyConfig
    DEFAULT_PROTOCOLS = [:http, :https].freeze
    DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024
    DEFAULT_TIMEOUT = 60
    DEFAULT_MAX_REDIRECTS = 20

    attr_reader :max_body_bytes, :network_policy, :timeout, :max_redirects
    attr_accessor :allow_proxies, :allow_resolve, :allow_connect_to, :allow_doh, :allow_unix_socket

    def self.normalize_max_body_bytes(bytes)
      return nil if bytes.nil?

      bytes = Integer(bytes)
      raise ArgumentError, "max_body_bytes must be greater than or equal to zero" if bytes < 0

      bytes.zero? ? nil : bytes
    end

    def self.normalize_timeout(seconds)
      return nil if seconds.nil?

      seconds = Float(seconds)
      raise ArgumentError, "timeout must be greater than zero" unless seconds > 0

      seconds
    end

    def self.normalize_max_redirects(count)
      return nil if count.nil?

      count = Integer(count)
      raise ArgumentError, "max_redirects must be greater than or equal to zero" if count < 0

      count
    end

    def initialize
      @protocols = DEFAULT_PROTOCOLS
      @redirect_protocols = nil
      @max_body_bytes = DEFAULT_MAX_BODY_BYTES
      @timeout = DEFAULT_TIMEOUT
      @max_redirects = DEFAULT_MAX_REDIRECTS
      @network_policy = :public
      @allowed_hosts = nil
      @allowed_hosts_lookup = nil
      @allowed_proxy_hosts = nil
      @allowed_proxy_hosts_lookup = nil
      @allowed_cidrs = nil
      @allow_proxies = false
      @allow_resolve = false
      @allow_connect_to = false
      @allow_doh = false
      @allow_unix_socket = false
    end

    def protocols
      @protocols.dup
    end

    def protocols=(protocols)
      @protocols = normalize_protocols(protocols)
    end

    def redirect_protocols
      @redirect_protocols&.dup
    end

    def redirect_protocols=(protocols)
      @redirect_protocols = protocols.nil? ? nil : normalize_protocols(protocols)
    end

    def allowed_hosts
      @allowed_hosts&.map(&:dup)
    end

    def allowed_proxy_hosts
      @allowed_proxy_hosts&.map(&:dup)
    end

    def allowed_cidrs
      @allowed_cidrs&.map(&:dup)
    end

    # Internal zero-copy readers for hot-path safety enforcement.
    # Returned arrays and strings are frozen and must not be mutated.
    def __curb_protocols
      @protocols
    end

    def __curb_redirect_protocols
      @redirect_protocols
    end

    def __curb_allowed_hosts
      @allowed_hosts
    end

    def __curb_allowed_hosts_lookup
      @allowed_hosts_lookup
    end

    def __curb_allowed_proxy_hosts
      @allowed_proxy_hosts
    end

    def __curb_allowed_proxy_hosts_lookup
      @allowed_proxy_hosts_lookup
    end

    def __curb_allowed_cidrs
      @allowed_cidrs
    end

    def max_body_bytes=(bytes)
      @max_body_bytes = self.class.normalize_max_body_bytes(bytes)
    end

    # Seconds; applied to handles with no timeout of their own. nil disables.
    def timeout=(seconds)
      @timeout = self.class.normalize_timeout(seconds)
    end

    # Applied to handles whose max_redirects is unset or unlimited. nil disables.
    def max_redirects=(count)
      @max_redirects = self.class.normalize_max_redirects(count)
    end

    def network_policy=(policy)
      @network_policy = normalize_network_policy(policy)
    end

    def allowed_hosts=(hosts)
      @allowed_hosts = normalize_allowed_hosts(hosts)
      @allowed_hosts_lookup = build_lookup_table(@allowed_hosts)
    end

    def allowed_proxy_hosts=(hosts)
      @allowed_proxy_hosts = normalize_allowed_hosts(hosts)
      @allowed_proxy_hosts_lookup = build_lookup_table(@allowed_proxy_hosts)
    end

    def allowed_cidrs=(cidrs)
      @allowed_cidrs = normalize_allowed_cidrs(cidrs)
    end

    private

    def build_lookup_table(list)
      return nil unless list

      list.each_with_object({}) { |entry, map| map[entry] = true }.freeze
    end

    def normalize_protocols(protocols)
      protocol_names = Array(protocols).map { |protocol| protocol.to_s.downcase.to_sym }
      raise ArgumentError, "at least one protocol is required" if protocol_names.empty?

      protocol_names.freeze
    end

    def normalize_network_policy(policy)
      return nil if policy.nil?

      policy_name = policy.to_s.downcase.to_sym
      return policy_name if policy_name == :none || policy_name == :public

      raise ArgumentError, "network_policy must be one of :none, :public"
    end

    def normalize_allowed_hosts(hosts)
      list = normalize_optional_list(hosts)
      return nil unless list

      list.map { |host| normalize_allowed_host(host).freeze }.uniq.freeze
    end

    def normalize_allowed_cidrs(cidrs)
      list = normalize_optional_list(cidrs)
      return nil unless list

      list.map do |cidr|
        cidr = cidr.to_s.strip
        raise ArgumentError, "allowed_cidrs cannot include blank entries" if cidr.empty?

        IPAddr.new(cidr)
        cidr.freeze
      end.uniq.freeze
    rescue IPAddr::InvalidAddressError => e
      raise ArgumentError, "invalid CIDR range: #{e.message}"
    end

    def normalize_optional_list(values)
      Array(values) unless values.nil?
    end

    def normalize_allowed_host(host)
      host = host.to_s.strip.downcase
      raise ArgumentError, "allowed_hosts cannot include blank entries" if host.empty?

      parsed_host = begin
        URI.parse(host).host if host.include?("://")
      rescue URI::InvalidURIError
        nil
      end

      host = parsed_host.downcase if parsed_host
      host = normalize_host_authority(host) unless parsed_host
      host = host[1...-1] if host.start_with?("[") && host.end_with?("]")
      host = host.chomp(".")

      raise ArgumentError, "allowed_hosts cannot include blank entries" if host.empty?

      host
    end

    def normalize_host_authority(host)
      authority = host.split(/[\/?#]/, 2).first
      authority = authority[(authority.rindex("@") + 1)..-1] if authority.include?("@")

      if authority.start_with?("[")
        closing = authority.index("]")
        raise ArgumentError, "invalid allowed host: #{host}" unless closing

        return authority[1...closing]
      end

      if authority.count(":") <= 1
        authority = authority.split(":", 2).first
      end

      authority
    end

    DEFAULT_INSTANCE = new.freeze
  end

  HAS_CURLOPT_PREREQFUNCTION = const_defined?(:CURLOPT_PREREQFUNCTION)
  CURLOPT_NOPROXY_OPT = const_defined?(:CURLOPT_NOPROXY) ? CURLOPT_NOPROXY : nil
  SAFE_HTTP_OPTION_KEYS = { max_body_bytes: true, timeout: true, max_redirects: true }.freeze
  EMPTY_HASH = {}.freeze
  SIMPLE_HTTP_HOST_RE = /\Ahttps?:\/\/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*(?::\d+)?(?:\/[A-Za-z0-9._~\/-]*)?\z/
  private_constant :HAS_CURLOPT_PREREQFUNCTION, :CURLOPT_NOPROXY_OPT,
                   :SAFE_HTTP_OPTION_KEYS, :EMPTY_HASH, :SIMPLE_HTTP_HOST_RE

  def self.safe!
    config = SafetyConfig.new
    yield config if block_given?
    ractor_local_state[:safety_config] = config
    bump_safety_generation!
  end

  def self.apply_safety!(easy)
    config = ractor_local_state[:safety_config]
    override = safety_override_for(easy)
    return easy unless config || override

    protocols = config&.__curb_protocols
    redirect_protocols = config && (config.__curb_redirect_protocols || protocols)

    if override
      override_protocols = override[:protocols]
      protocols = safety_protocol_intersection(protocols, override_protocols) if override_protocols

      override_redirect_protocols = override[:redirect_protocols] || override_protocols
      redirect_protocols = safety_protocol_intersection(redirect_protocols, override_redirect_protocols) if override_redirect_protocols
    end

    if protocols
      easy.allowed_protocols = protocols
      easy.allowed_redirect_protocols = redirect_protocols || protocols
    end

    if config
      allowed_hosts = config.__curb_allowed_hosts
      apply_allowed_hosts!(easy, allowed_hosts, config.__curb_allowed_hosts_lookup) if allowed_hosts

      allowed_cidrs = config.__curb_allowed_cidrs
      apply_allowed_cidrs!(easy, config, allowed_cidrs) if allowed_cidrs
    end

    network_policy = config&.network_policy
    network_policy = :public if override && override[:network_policy] == :public
    if network_policy
      easy.network_policy = network_policy
      apply_public_network_policy_controls!(easy, config || SafetyConfig::DEFAULT_INSTANCE) if network_policy == :public
    end

    apply_max_body_bytes!(easy, config.max_body_bytes) if config&.max_body_bytes
    apply_max_body_bytes!(easy, override[:max_body_bytes]) if override && override.key?(:max_body_bytes)
    apply_default_timeout!(easy, override && override.key?(:timeout) ? override[:timeout] : config&.timeout)
    apply_default_max_redirects!(easy, override && override.key?(:max_redirects) ? override[:max_redirects] : config&.max_redirects)
    easy
  end

  # Only fills in a limit the handle has not chosen itself.
  def self.apply_default_timeout!(easy, seconds)
    return unless seconds
    return unless easy.timeout_ms.to_i.zero?

    easy.timeout = seconds
  end

  def self.apply_default_max_redirects!(easy, count)
    return unless count

    current = easy.max_redirects
    easy.max_redirects = count if current.nil? || current < 0
  end

  def self.clear_safe!
    ractor_local_state[:safety_config] = nil
    bump_safety_generation!
  end

  def self.safety_active_for?(easy)
    !!(ractor_local_state[:safety_config] || safety_override_for(easy))
  end

  def self.safety_signature_for(easy)
    return nil unless safety_active_for?(easy)

    override_generation = if easy.respond_to?(:__curb_safety_override_generation, true)
      easy.__send__(:__curb_safety_override_generation)
    end

    [safety_generation, override_generation.to_i]
  end

  def self.safety_override_for(easy)
    easy.instance_variable_get(:@__curb_safety_override)
  end

  def self.safety_generation
    ractor_local_state[:safety_generation] ||= 0
  end

  def self.bump_safety_generation!
    ractor_local_state[:safety_generation] = safety_generation + 1
  end

  def self.safety_protocol_intersection(base_protocols, override_protocols)
    return override_protocols unless base_protocols

    protocols = override_protocols & base_protocols
    raise ArgumentError, "safety policies allow no protocols" if protocols.empty?

    protocols
  end

  def self.apply_max_body_bytes!(easy, max_body_bytes)
    return unless max_body_bytes

    current_max_body_bytes = easy.max_body_bytes
    easy.max_body_bytes = max_body_bytes if current_max_body_bytes.nil? || current_max_body_bytes > max_body_bytes
  end

  def self.apply_public_network_policy_controls!(easy, config)
    reject_resolve_override!(easy) unless config.allow_resolve
    reject_connect_to_override!(easy) unless config.allow_connect_to
    reject_doh_override!(easy) unless config.allow_doh
    reject_dns_servers_override!(easy)
    allowed_proxy_hosts = config.__curb_allowed_proxy_hosts
    allow_proxy = allowed_proxy_hosts ? !allowed_proxy_hosts.empty? : config.allow_proxies
    easy.__send__(:__curb_allow_proxy=, allow_proxy) if easy.respond_to?(:__curb_allow_proxy=, true)
    easy.__send__(:__curb_allow_unix_socket=, config.allow_unix_socket) if easy.respond_to?(:__curb_allow_unix_socket=, true)
    reject_unix_socket_override!(easy) unless config.allow_unix_socket
    if allowed_proxy_hosts
      apply_allowed_proxy!(easy, allowed_proxy_hosts, config.__curb_allowed_proxy_hosts_lookup)
    elsif !config.allow_proxies
      disable_proxy!(easy)
    end
  end

  def self.apply_allowed_hosts!(easy, allowed_hosts, allowed_hosts_lookup = nil)
    raw_url = easy.url
    if raw_url.is_a?(String) && SIMPLE_HTTP_HOST_RE.match?(raw_url)
      start = raw_url.getbyte(4) == 58 ? 7 : 8
      stop = raw_url.index('/', start) || raw_url.bytesize
      colon = raw_url.index(':', start)
      stop = colon if colon && colon < stop
      host = normalized_host = raw_url.byteslice(start, stop - start)
    else
      host = begin
        URI.parse(raw_url.to_s).host
      rescue URI::InvalidURIError
        nil
      end

      normalized_host = host.to_s.downcase.chomp(".")
      normalized_host = normalized_host[1...-1] if normalized_host.start_with?("[") && normalized_host.end_with?("]")
    end

    allowed = allowed_hosts_lookup ? allowed_hosts_lookup.key?(normalized_host) : allowed_hosts.include?(normalized_host)
    unless allowed
      raise Curl::Err::UnsafeDestinationError,
            "URL host #{host.inspect} is not allowed by safe mode host allowlist"
    end

    if easy.respond_to?(:follow_location?) && easy.follow_location? &&
       !HAS_CURLOPT_PREREQFUNCTION
      raise NotImplementedError, "redirect-aware host allowlists require CURLOPT_PREREQFUNCTION support"
    end

    easy.allowed_hosts = allowed_hosts if easy.respond_to?(:allowed_hosts=)
  end

  def self.apply_allowed_cidrs!(easy, config, allowed_cidrs = config.__curb_allowed_cidrs)
    unless config.network_policy == :public
      raise ArgumentError, "allowed_cidrs require network_policy = :public"
    end

    easy.allowed_cidrs = allowed_cidrs if easy.respond_to?(:allowed_cidrs=)
  end

  def self.apply_allowed_proxy!(easy, allowed_proxy_hosts, allowed_proxy_hosts_lookup = nil)
    proxy_url = easy.proxy_url if easy.respond_to?(:proxy_url)
    if proxy_url.nil? || proxy_url.to_s.empty?
      disable_proxy!(easy)
      return
    end

    proxy_host = normalize_proxy_host(proxy_url)
    allowed = allowed_proxy_hosts_lookup ? allowed_proxy_hosts_lookup.key?(proxy_host) : allowed_proxy_hosts.include?(proxy_host)
    unless allowed
      raise Curl::Err::UnsafeDestinationError,
            "proxy host #{proxy_host.inspect} is not allowed by safe mode proxy allowlist"
    end

    easy.setopt(CURLOPT_NOPROXY_OPT, "") if CURLOPT_NOPROXY_OPT
  end

  def self.normalize_proxy_host(proxy_url)
    value = proxy_url.to_s.strip
    raise Curl::Err::UnsafeDestinationError, "proxy URL is empty" if value.empty?

    uri = begin
      URI.parse(value.include?("://") ? value : "http://#{value}")
    rescue URI::InvalidURIError
      nil
    end

    host = uri&.host
    raise Curl::Err::UnsafeDestinationError, "proxy URL host is invalid" if host.nil? || host.empty?

    host = host.downcase.chomp(".")
    host = host[1...-1] if host.start_with?("[") && host.end_with?("]")
    host
  end

  def self.reject_resolve_override!(easy)
    return unless easy.respond_to?(:resolve)

    resolve = easy.resolve
    return if resolve.nil? || (resolve.respond_to?(:empty?) && resolve.empty?)

    raise Curl::Err::UnsafeDestinationError, "resolve overrides are disabled by public network policy"
  end

  def self.reject_connect_to_override!(easy)
    return unless easy.respond_to?(:connect_to)

    connect_to = easy.connect_to
    return if connect_to.nil? || (connect_to.respond_to?(:empty?) && connect_to.empty?)

    raise Curl::Err::UnsafeDestinationError, "connect_to overrides are disabled by public network policy"
  end

  def self.reject_doh_override!(easy)
    return unless easy.respond_to?(:doh_url)

    doh_url = easy.doh_url
    return if doh_url.nil? || (doh_url.respond_to?(:empty?) && doh_url.empty?)

    raise Curl::Err::UnsafeDestinationError, "DoH URL overrides are disabled by public network policy"
  end

  def self.reject_dns_servers_override!(easy)
    return unless easy.respond_to?(:dns_servers)

    dns_servers = easy.dns_servers
    return if dns_servers.nil? || (dns_servers.respond_to?(:empty?) && dns_servers.empty?)

    raise Curl::Err::UnsafeDestinationError, "DNS server overrides are disabled by public network policy"
  end

  def self.reject_unix_socket_override!(easy)
    return unless easy.respond_to?(:unix_socket_path)

    unix_socket_path = easy.unix_socket_path
    return if unix_socket_path.nil? || (unix_socket_path.respond_to?(:empty?) && unix_socket_path.empty?)

    raise Curl::Err::UnsafeDestinationError, "Unix socket paths are disabled by public network policy"
  end

  def self.disable_proxy!(easy)
    easy.proxy_url = "" if easy.respond_to?(:proxy_url=)
    easy.proxy_tunnel = false if easy.respond_to?(:proxy_tunnel=)
    easy.setopt(CURLOPT_NOPROXY_OPT, "*") if CURLOPT_NOPROXY_OPT
  end

  private_class_method :ractor_local_state,
                       :apply_safety!, :clear_safe!, :safety_active_for?,
                       :safety_signature_for, :safety_override_for,
                       :safety_generation, :bump_safety_generation!,
                       :safety_protocol_intersection,
                       :apply_max_body_bytes!, :apply_public_network_policy_controls!,
                       :apply_default_timeout!, :apply_default_max_redirects!,
                       :apply_allowed_hosts!, :apply_allowed_cidrs!,
                       :apply_allowed_proxy!, :normalize_proxy_host,
                       :reject_resolve_override!, :reject_connect_to_override!,
                       :reject_doh_override!, :reject_dns_servers_override!,
                       :reject_unix_socket_override!,
                       :disable_proxy!

  # Multi#perform under a fiber scheduler uses the socket-action loop, which
  # waits through the scheduler, exactly when this native method exists
  # (same build condition). Otherwise it falls back to a thread-blocking wait.
  SCHEDULER_COOPERATIVE_PERFORM = Curl::Multi.private_method_defined?(:_socket_perform)
  private_constant :SCHEDULER_COOPERATIVE_PERFORM

  def self.scheduler_active?
    Fiber.respond_to?(:scheduler) && !Fiber.scheduler.nil?
  end

  def self.deferred_exception_source_id(state)
    return unless state[:multi].instance_variable_defined?(:@__curb_deferred_exception_source_id)

    state[:multi].instance_variable_get(:@__curb_deferred_exception_source_id)
  end

  def self.scheduler_waiter_blocking_supported?
    scheduler = Fiber.scheduler
    scheduler && scheduler.respond_to?(:block) && scheduler.respond_to?(:unblock)
  end

  def self.wake_scheduler_waiter(waiter)
    fiber = waiter[:fiber]
    scheduler = waiter[:scheduler]
    return unless fiber&.alive? && scheduler&.respond_to?(:unblock)

    scheduler.unblock(waiter, fiber)
  end

  def self.complete_scheduler_waiter(waiter)
    return if waiter[:done]

    waiter[:done] = true
    wake_scheduler_waiter(waiter)
  end

  def self.fail_scheduler_waiter(waiter, error)
    return if waiter[:error]

    waiter[:error] = error
    wake_scheduler_waiter(waiter)
  end

  def self.release_scheduler_error(state, error)
    source_waiter = state[:waiters][deferred_exception_source_id(state)]

    if source_waiter
      fail_scheduler_waiter(source_waiter, error)
    else
      state[:error] = error
      state[:waiters].each_value { |waiter| wake_scheduler_waiter(waiter) }
    end
  end

  def self.block_scheduler_waiter(waiter)
    unless scheduler_waiter_blocking_supported?
      sleep 0
      return
    end

    waiter[:fiber] = Fiber.current
    waiter[:scheduler] ||= Fiber.scheduler
    return if waiter[:done] || waiter[:error]

    waiter[:scheduler].block(waiter, nil)
  ensure
    waiter[:fiber] = nil if waiter[:fiber].equal?(Fiber.current)
  end

  def self.scheduler_yield
    scheduler = Fiber.scheduler

    if scheduler&.respond_to?(:kernel_sleep)
      scheduler.kernel_sleep(0)
    else
      sleep 0
    end
  end

  # Wakes the waiters whose transfers finished since the last call. Completions
  # are queued by the on_complete wrapper in perform_with_scheduler, so each
  # drive-loop pass costs O(new completions) rather than O(all waiters).
  def self.release_scheduler_waiters(state)
    completed = state[:completed]
    return if completed.empty?

    source_id = deferred_exception_source_id(state)
    retained = nil

    until completed.empty?
      easy_id, waiter = completed.shift
      # A waiter whose perform already returned (it raised) is no longer
      # blocked on this completion; waking its fiber would be spurious.
      next unless state[:waiters][easy_id].equal?(waiter)

      if source_id == easy_id
        # The transfer that raised the deferred exception gets that error via
        # release_scheduler_error. Keep it queued in case the source changes.
        (retained ||= []) << [easy_id, waiter]
        next
      end

      complete_scheduler_waiter(waiter)
    end

    completed.concat(retained) if retained
  end

  def self.perform_with_scheduler(easy, state = scheduler_state)
    waiter = nil
    unless state[:thread].equal?(Thread.current)
      raise ThreadError, "a Curl::Multi driven by fibers can only be used from the thread that first used it"
    end
    refresh_scheduler_config(state) if state[:per_thread]
    easy_id = easy.object_id
    waiter = {completed: false, done: false, error: nil, fiber: nil, scheduler: Fiber.scheduler}
    state[:waiters][easy_id] = waiter
    previous_complete = easy.on_complete do |completed_easy|
      previous_complete.call(completed_easy) if previous_complete
      waiter[:completed] = true
      stats = state[:stats]
      stats[:completed] += 1
      if completed_easy.respond_to?(:num_connects)
        stats[:connections_opened] += completed_easy.num_connects.to_i
      end
      state[:completed] << [easy_id, waiter]
    end

    if state[:per_thread] && (share = scheduler_share) && easy.share.nil?
      easy.share = share
    end

    state[:pending] << easy
    ensure_scheduler_driver(state)

    until waiter[:done]
      raise waiter[:error] if waiter[:error]
      raise state[:error] if state[:error]
      # The driver fiber is a child of whichever fiber started it. If that
      # fiber is stopped the driver dies with it; the dying driver wakes a
      # surviving waiter (see hand_off_scheduler_driver) and that waiter
      # restarts the driver here. No-op while a driver is running.
      ensure_scheduler_driver(state) if !state[:driver_running] && (!state[:pending].empty? || !state[:multi].idle?)
      block_scheduler_waiter(waiter)
    end

    while state[:driver_running] && state[:pending].empty? &&
          state[:waiters].length == 1 && state[:waiters].key?(easy.object_id)
      scheduler_yield
    end

    true
  ensure
    # If this fiber leaves before its transfer finished (Async timeout/stop,
    # Thread#raise, any exception from the wait), withdraw the easy so the
    # multi neither keeps a transfer nobody awaits nor counts it in_flight.
    cancel_scheduler_transfer(state, easy) if waiter && !waiter[:done] && !waiter[:completed]
    state[:waiters].delete(easy.object_id) if defined?(state) && state[:waiters]
    if defined?(previous_complete)
      if previous_complete
        easy.on_complete(&previous_complete)
      else
        easy.on_complete
      end
    end
  end

  # Remove an abandoned transfer: drop it from the not-yet-added queue, or from
  # the multi (libcurl closes the connection of an aborted transfer, so it is not
  # returned to the pool half-used). Never raises into the cancellation path.
  def self.cancel_scheduler_transfer(state, easy)
    state[:pending].delete_if { |queued| queued.equal?(easy) }
    multi = state[:multi]
    multi.remove(easy) if multi.requests[easy.object_id]
    state[:stats][:cancelled] += 1
  rescue StandardError => e
    state[:stats][:cancel_errors] += 1
    state[:last_cancel_error] = e
  end

  # ---------------------------------------------------------------------
  # Scheduler multi configuration (process-wide, applied per thread's multi)
  # ---------------------------------------------------------------------

  SCHEDULER_MULTI_OPTION_KEYS = [:pipeline, :max_connects, :max_host_connections].freeze
  private_constant :SCHEDULER_MULTI_OPTION_KEYS

  # call-seq:
  #   Curl.scheduler_multi_options = { pipeline: Curl::CURLPIPE_MULTIPLEX,
  #                                    max_connects: 1000,
  #                                    max_host_connections: 64 }
  #
  # Options applied to the Curl::Multi that backs Easy#perform under a fiber
  # scheduler (one per thread). Supported keys: :pipeline, :max_connects,
  # :max_host_connections (same meaning as the Curl::Multi setters).
  #
  # Multis that already exist pick the new values up on their next
  # Easy#perform; nothing is interrupted. Assigning nil or {} clears the
  # options, which does NOT reset values already applied to existing multis
  # (libcurl has no "unset"); it only stops applying anything new.
  def self.scheduler_multi_options=(options)
    options = {} if options.nil?
    raise ArgumentError, "scheduler_multi_options must be a Hash" unless options.is_a?(Hash)

    unknown = options.keys - SCHEDULER_MULTI_OPTION_KEYS
    raise ArgumentError, "unsupported scheduler multi option(s): #{unknown.join(', ')}" unless unknown.empty?

    [:max_connects, :max_host_connections].each do |key|
      next unless options.key?(key)
      value = options[key]
      raise ArgumentError, "#{key} must be a non-negative Integer" unless value.is_a?(Integer) && value >= 0
    end

    config = ractor_local_state
    config[:scheduler_multi_options] = options.dup.freeze
    config[:scheduler_config_generation] = (config[:scheduler_config_generation] || 0) + 1
    warn_scheduler_share_without_max_connects
    options
  end

  def self.warn_scheduler_share_without_max_connects
    config = ractor_local_state
    return if config[:scheduler_share].nil? || config[:scheduler_share_warned]
    return if (config[:scheduler_multi_options] || EMPTY_HASH).key?(:max_connects)

    config[:scheduler_share_warned] = true
    warn "curb: Curl.scheduler_share is set but Curl.scheduler_multi_options has no :max_connects; " \
         "with libcurl's default connection limit a shared pool discards idle connections " \
         "(set e.g. max_connects: 1000)."
  end
  private_class_method :warn_scheduler_share_without_max_connects

  def self.scheduler_multi_options
    ractor_local_state[:scheduler_multi_options] || EMPTY_HASH
  end

  # call-seq:
  #   Curl.scheduler_share = Curl::Share.new.tap { |s| s.enable(:connections) }
  #   Curl.scheduler_share = true   # builds a share for :connections, :dns, :ssl_session
  #   Curl.scheduler_share = nil
  #
  # A Curl::Share attached to every easy performed through the scheduler path
  # (unless the easy already has its own share), so the per-thread scheduler
  # multis draw on one connection cache. Cookies are never shared by the
  # +true+ shortcut. Affects easies performed after assignment; easies that
  # already got the old share keep it.
  #
  # Set <tt>Curl.scheduler_multi_options[:max_connects]</tt> (for example 1000)
  # when sharing: with libcurl's default connection limit a shared pool
  # discards idle connections and opens many more than it saves (a warning is
  # printed once if it is unset). Sharing only saves connections when threads'
  # bursts do not overlap, and only idle connections are reused.
  #
  # Do not combine a share with HTTP/2 multiplexing waits
  # (<tt>easy.setopt(Curl::CURLOPT_PIPEWAIT, 1)</tt>) across threads: a transfer
  # can wait to multiplex onto a connection owned by another thread's multi and
  # never proceed (libcurl 8.23.0 on Linux/musl: timeouts; 8.21.0 on macOS: a
  # hang even with a timeout). Without a share, per-thread multis with
  # PIPEWAIT multiplex correctly (one connection per thread).
  def self.scheduler_share=(share)
    if share == true
      share = Curl::Share.new
      share.enable(:connections)
      share.enable(:dns)
      share.enable(:ssl_session)
    elsif !share.nil? && !share.is_a?(Curl::Share)
      raise ArgumentError, "scheduler_share must be a Curl::Share, true or nil"
    end
    ractor_local_state[:scheduler_share] = share
    warn_scheduler_share_without_max_connects
    share
  end

  def self.scheduler_share
    ractor_local_state[:scheduler_share]
  end

  def self.refresh_scheduler_config(state)
    generation = ractor_local_state[:scheduler_config_generation] || 0
    return if state[:config_generation] == generation

    options = scheduler_multi_options
    multi = state[:multi]
    # Order matters little; each maps to one curl_multi_setopt.
    multi.pipeline = options[:pipeline] if options.key?(:pipeline)
    multi.max_connects = options[:max_connects] if options.key?(:max_connects)
    multi.max_host_connections = options[:max_host_connections] if options.key?(:max_host_connections)
    state[:config_generation] = generation
  end

  def self.new_fiber_driver_state(multi, per_thread:)
    {
      multi: multi,
      thread: Thread.current,
      per_thread: per_thread,
      config_generation: nil,
      pending: [],
      driver_running: false,
      error: nil,
      waiters: {},
      # [easy object_id, waiter] pairs completed but not yet woken
      completed: [],
      stats: {completed: 0, connections_opened: 0, cancelled: 0, cancel_errors: 0},
    }
  end

  def self.scheduler_state
    Thread.current.thread_variable_get(:curb_scheduler_state) || begin
      state = new_fiber_driver_state(Curl::Multi.new, per_thread: true)
      refresh_scheduler_config(state)
      Thread.current.thread_variable_set(:curb_scheduler_state, state)
      register_scheduler_state(state)
      state
    end
  end

  # Driver state for a user-owned Curl::Multi shared by many fibers
  # (Curl::Multi#perform_easy). Kept on the multi itself.
  def self.fiber_multi_state(multi)
    multi.instance_variable_get(:@__curb_fiber_state) ||
      multi.instance_variable_set(:@__curb_fiber_state, new_fiber_driver_state(multi, per_thread: false))
  end

  def self.register_scheduler_state(state)
    scheduler_registry_lock.synchronize do
      registry = (ractor_local_state[:scheduler_states] ||= [])
      prune_scheduler_registry(registry)
      registry << state
    end
  end

  # Drop states of dead threads, folding their cumulative counters into a
  # retired total so process-wide completed/connections_opened stay monotonic.
  # Caller holds the registry lock (scheduler_registry_lock).
  def self.prune_scheduler_registry(registry)
    retired = (ractor_local_state[:scheduler_retired] ||= {completed: 0, cancelled: 0, cancel_errors: 0, connections_opened: 0})
    registry.reject! do |st|
      next false if st[:thread].alive?
      retired[:completed] += st[:stats][:completed]
      retired[:cancelled] += st[:stats][:cancelled]
      retired[:cancel_errors] += st[:stats][:cancel_errors]
      retired[:connections_opened] += st[:stats][:connections_opened]
      true
    end
  end

  # Registry bookkeeping is per Ractor (each Ractor has its own scheduler
  # states), so the lock lives in the Ractor-local state, not in a constant.
  def self.scheduler_registry_lock
    ractor_local_state[:scheduler_registry_lock]
  end

  def self.fiber_driver_stats(state)
    stats = state[:stats]
    {
      in_flight: state[:multi].requests.size,
      pending: state[:pending].size,
      waiters: state[:waiters].size,
      driver_running: state[:driver_running],
      completed: stats[:completed],
      cancelled: stats[:cancelled],
      # Failures while withdrawing a cancelled transfer (never raised, to keep
      # the cancellation itself intact).
      cancel_errors: stats[:cancel_errors],
      # Cumulative new connections opened by completed transfers
      # (sum of Easy#num_connects). libcurl has no cheap "currently open
      # connections" query for a multi, so this is the available proxy.
      connections_opened: stats[:connections_opened],
    }
  end

  # call-seq:
  #   Curl.scheduler_stats                  => Hash for the calling thread's scheduler multi
  #   Curl.scheduler_stats(scope: :process) => Hash aggregated over all live threads
  #                                            (of the calling Ractor; Ractors keep separate state)
  #
  # Cheap counters (no libcurl calls) for saturation alerts:
  #   in_flight  - easies added to the multi and not yet complete
  #   pending    - queued by Easy#perform but not yet added to the multi
  #   waiters    - fibers blocked in Easy#perform on this multi
  #   completed, cancelled, cancel_errors, connections_opened - cumulative
  #     (cancelled = fibers that left Easy#perform before their transfer finished)
  # The process scope adds :threads (live threads) and :per_thread (array of
  # hashes); its cumulative counters also include threads that have exited.
  # Counters are read without locking; treat them as approximate samples.
  def self.scheduler_stats(scope: :thread)
    case scope
    when :thread
      state = Thread.current.thread_variable_get(:curb_scheduler_state)
      return fiber_driver_stats(state) if state
      {in_flight: 0, pending: 0, waiters: 0, driver_running: false, completed: 0, cancelled: 0, cancel_errors: 0, connections_opened: 0}
    when :process
      states, retired = scheduler_registry_lock.synchronize do
        registry = (ractor_local_state[:scheduler_states] ||= [])
        prune_scheduler_registry(registry)
        [registry.dup, ractor_local_state[:scheduler_retired] || {completed: 0, cancelled: 0, cancel_errors: 0, connections_opened: 0}]
      end
      per_thread = states.map { |st| fiber_driver_stats(st) }
      total = {in_flight: 0, pending: 0, waiters: 0,
               completed: retired[:completed], cancelled: retired[:cancelled], cancel_errors: retired[:cancel_errors], connections_opened: retired[:connections_opened]}
      per_thread.each { |h| total.each_key { |k| total[k] += h[k] } }
      total.merge(threads: states.size, per_thread: per_thread)
    else
      raise ArgumentError, "scope must be :thread or :process"
    end
  end

  def self.ensure_scheduler_driver(state)
    return if state[:driver_running]

    state[:driver_running] = true
    state[:error] = nil

    runner = proc do
      begin
        # Give sibling fibers a chance to enqueue work so the shared multi can
        # batch scheduler-driven Easy#perform calls together.
        pending_count = -1
        until pending_count == state[:pending].size
          pending_count = state[:pending].size
          scheduler_yield
        end

        loop do
          drain_scheduler_pending(state)
          break if state[:multi].idle?

          begin
            state[:multi].perform do
              drain_scheduler_pending(state)
              release_scheduler_waiters(state)
              # The socket-action loop already waits through the scheduler on
              # every pass, so sibling fibers run without an extra yield (which
              # cost ~4 yields per request). The fallback loop blocks the thread
              # while waiting, so it still needs one.
              scheduler_yield unless SCHEDULER_COOPERATIVE_PERFORM
            end
          ensure
            # Release any siblings that completed just before a deferred
            # callback exception is re-raised.
            release_scheduler_waiters(state)
          end
        end
      rescue => e
        release_scheduler_waiters(state)
        release_scheduler_error(state, e)
      ensure
        state[:driver_running] = false
        # Normally both are empty here. If not, this driver was interrupted
        # (its parent fiber was stopped) or raced with new work: starting a
        # replacement from this fiber would parent it to a dying task, so ask a
        # surviving waiter to restart it from its own fiber instead.
        if state[:error].nil? && (!state[:pending].empty? || !state[:multi].idle?)
          hand_off_scheduler_driver(state)
        end
      end
    end

    if Fiber.respond_to?(:schedule)
      Fiber.schedule(&runner)
    else
      Fiber.new(blocking: false, &runner).resume
    end
  end

  # Wake every blocked waiter so a surviving fiber restarts the driver (see the
  # wait loop in perform_with_scheduler). Waking only one is not enough: the
  # first waiter may be the very fiber that is being stopped (the driver's
  # parent), and the wake-up would be lost. Extra wake-ups are harmless: each
  # waiter re-checks its state, and ensure_scheduler_driver is a no-op once a
  # driver is running.
  def self.hand_off_scheduler_driver(state)
    woken = false
    state[:waiters].each_value do |waiter|
      next if waiter[:done] || !waiter[:fiber]&.alive?

      wake_scheduler_waiter(waiter)
      woken = true
    end
    woken
  end

  def self.drain_scheduler_pending(state)
    pending = state[:pending]
    until pending.empty?
      easy = pending.first

      break if state[:multi].instance_variable_defined?(:@__curb_deferred_exception)

      state[:multi].add(easy)
      break unless state[:multi].requests.key?(easy.object_id)

      pending.shift
    end
  end

  def self.http(verb, url, post_body=nil, put_data=nil, &block)
    handle = Curl::Easy.new
    handle.url = url
    handle.post_body = post_body if post_body
    handle.put_data = put_data if put_data
    yield handle if block_given?
    handle.http(verb)
    handle
  end

  def self.safe_http(verb, url, post_body=nil, put_data=nil, options=nil, &block)
    options = safe_http_options(options)

    http(verb, url, post_body, put_data) do |handle|
      yield handle if block
      handle.safe_http!(options)
    end
  end

  def self.get(url, params=nil, &block)
    http :GET, urlalize(url, params), nil, nil, &block
  end

  def self.safe_get(url, params=nil, options=nil, &block)
    params, options = split_safe_http_params_options(params, options)
    safe_http :GET, urlalize(url, params), nil, nil, options, &block
  end

  def self.post(url, params=nil, &block)
    http :POST, url, postalize(params), nil, &block
  end

  def self.safe_post(url, params=nil, options=nil, &block)
    safe_http :POST, url, postalize(params), nil, options, &block
  end

  def self.put(url, params=nil, &block)
    http :PUT, url, nil, postalize(params), &block
  end

  def self.safe_put(url, params=nil, options=nil, &block)
    safe_http :PUT, url, nil, postalize(params), options, &block
  end

  def self.delete(url, params=nil, &block)
    http :DELETE, url, postalize(params), nil, &block
  end

  def self.safe_delete(url, params=nil, options=nil, &block)
    safe_http :DELETE, url, postalize(params), nil, options, &block
  end

  def self.patch(url, params=nil, &block)
    http :PATCH, url, postalize(params), nil, &block
  end

  def self.safe_patch(url, params=nil, options=nil, &block)
    safe_http :PATCH, url, postalize(params), nil, options, &block
  end

  def self.head(url, params=nil, &block)
    http :HEAD, urlalize(url, params), nil, nil, &block
  end

  def self.safe_head(url, params=nil, options=nil, &block)
    params, options = split_safe_http_params_options(params, options)
    safe_http :HEAD, urlalize(url, params), nil, nil, options, &block
  end

  def self.options(url, params=nil, &block)
    http :OPTIONS, urlalize(url, params), nil, nil, &block
  end

  def self.safe_options(url, params=nil, options=nil, &block)
    params, options = split_safe_http_params_options(params, options)
    safe_http :OPTIONS, urlalize(url, params), nil, nil, options, &block
  end

  def self.urlalize(url, params=nil)
    uri = URI(url)
    # early return if we didn't specify any extra params
    return uri.to_s if !params || params.empty?

    params_query = URI.encode_www_form(params)
    return uri.to_s if params_query.empty?

    existing = uri.query
    uri.query = (existing && !existing.empty?) ? "#{existing}&#{params_query}" : params_query
    uri.to_s
  end

  def self.postalize(params=nil)
    return +"" if params.nil? || (params.is_a?(Hash) && params.empty?)

    params.respond_to?(:map) ? URI.encode_www_form(params) : (params.respond_to?(:to_s) ? params.to_s : params)
  end

  def self.safe_http_options(options)
    return EMPTY_HASH if !options || (options.is_a?(Hash) && options.empty?)
    raise ArgumentError, "safe HTTP options must be a Hash" unless options.is_a?(Hash)

    unsupported = nil
    options.each_key do |key|
      next if SAFE_HTTP_OPTION_KEYS.key?(key)
      (unsupported ||= []) << key
    end
    raise ArgumentError, "unsupported safe HTTP option(s): #{unsupported.join(', ')}" if unsupported

    options.dup
  end

  def self.split_safe_http_params_options(params, options)
    if (options.nil? || (options.is_a?(Hash) && options.empty?)) && safe_http_option_hash?(params)
      [nil, params]
    else
      [params, options]
    end
  end

  def self.safe_http_option_hash?(value)
    return false unless value.is_a?(Hash) && !value.empty?

    value.each_key do |key|
      return false unless SAFE_HTTP_OPTION_KEYS.key?(key)
    end
    true
  end

  def self.safe_http_option_keys
    SAFE_HTTP_OPTION_KEYS.keys
  end

  def self.reset
    Thread.current[:curb_curl] = Curl::Easy.new
  end

end
