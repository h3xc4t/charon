# frozen_string_literal: true

module Charon
  # The numbers that the C API has for names.
  module Numbers
    OPEN = {
      read: 1 << 0, write: 1 << 1, create: 1 << 2, truncate: 1 << 3, exclusive: 1 << 4,
      direct: 1 << 5, sequential: 1 << 6, random: 1 << 7, same_file_system: 1 << 8,
      no_magic_links: 1 << 9, no_symlinks: 1 << 10, beneath: 1 << 11, in_root: 1 << 12
    }.freeze #: Hash[Symbol, Integer]
    SYNC = { wait_before: 1, write: 2, wait_after: 4 }.freeze #: Hash[Symbol, Integer]
    ALLOCATE = { reserve: 0, reserve_keep_size: 1, punch_hole: 2, zero: 3 }.freeze #: Hash[Symbol, Integer]
    ADVICE = {
      normal: 0, random: 1, sequential: 2, will_need: 3, dont_need: 4, no_reuse: 5
    }.freeze #: Hash[Symbol, Integer]
    MEMORY_ADVICE = {
      will_need: 1, dont_need: 2, cold: 3, page_out: 4, populate_read: 5, populate_write: 6,
      huge_pages: 7, no_huge_pages: 8
    }.freeze #: Hash[Symbol, Integer]
    ATTRIBUTE = { set: 0, create: 1, replace: 2 }.freeze #: Hash[Symbol, Integer]
    READY = { read: 1, priority: 2, write: 4, error: 8, hang_up: 16 }.freeze #: Hash[Symbol, Integer]
    PARITY = { none: 0, even: 1, odd: 2 }.freeze #: Hash[Symbol, Integer]
    FLOW = { none: 0, hardware: 1, software: 2 }.freeze #: Hash[Symbol, Integer]
    SERIAL_QUEUE = { received: 1, unsent: 2 }.freeze #: Hash[Symbol, Integer]
    LINE_EVENT = {
      input: 1 << 0, output_empty: 1 << 2, cts: 1 << 3, dsr: 1 << 4, carrier: 1 << 5,
      break: 1 << 6, error: 1 << 7, ring: 1 << 8
    }.freeze #: Hash[Symbol, Integer]
    CHANGE = {
      delete: 1 << 0, write: 1 << 1, extend: 1 << 2, attributes: 1 << 3, link: 1 << 4,
      rename: 1 << 5, revoke: 1 << 6
    }.freeze #: Hash[Symbol, Integer]
    MEMORY_USE = { read: 2, write: 3, read_write: 4 }.freeze #: Hash[Symbol, Integer]
    SMBUS = {
      quick_read: 0, quick_write: 1, receive_byte: 2, send_byte: 3, read_byte: 4, write_byte: 5,
      read_word: 6, write_word: 7
    }.freeze #: Hash[Symbol, Integer]
    FAMILY = { ipv4: 1, ipv6: 2, unix: 3, unix_abstract: 4, vsock: 5 }.freeze #: Hash[Symbol, Integer]
    SOCKET = { stream: 1, datagram: 2, sequenced: 3 }.freeze #: Hash[Symbol, Integer]
    SOCKET_OPTION = {
      no_delay: 1, keep_alive: 2, broadcast: 4, reuse_address: 8, share_port: 16, ipv6_only: 32,
      dual_stack: 64
    }.freeze #: Hash[Symbol, Integer]
    STREAM_OPTION = {
      no_delay: 1, keep_alive: 2, linger: 3, receive_buffer: 4, send_buffer: 5, ttl: 6, hop_limit: 7,
      type_of_service: 8, traffic_class: 9,
      not_sent_low: 10, receive_low: 11, max_segment: 12, ack_frequency: 13, keep_alive_times: 14,
      busy_poll: 15, prefer_busy_poll: 16, busy_poll_budget: 17, max_pacing_rate: 18, mark: 19,
      priority: 20, quick_ack: 21, user_timeout: 22, thin_linear_timeouts: 23, cork: 24,
      no_push: 25, connect_timeout: 26, service_type: 27, user_cookie: 28, vsock_buffer: 29,
      vsock_buffer_min: 30, vsock_buffer_max: 31, vsock_connect_timeout: 32,
      keep_alive_idle: 33, keep_alive_interval: 34, keep_alive_count: 35, fast_open: 36,
      segment_size: 37, multicast_loop: 38, multicast_loop_ipv6: 39, multicast_ttl: 40,
      multicast_hops: 41, multicast_interface: 42, multicast_interface_ipv6: 43, defer_accept: 44,
      free_bind: 45, transparent: 46, tcp_timestamps: 47, processor: 48, fail_on_icmp_error: 49,
      random_port: 50, reuse_unicast_port: 51, port_scalability: 52, incoming_cpu: 53,
      routing_table: 54, bound_interface: 55, share_with_user: 56,
      coalesce: 57, report_hop_limit: 58, report_traffic_class: 59, report_timestamp: 60,
      report_destination: 61, transmit_reports: 62, transmit_clock: 63
    }.freeze #: Hash[Symbol, Integer]
    NAME_OPTION = { congestion: 1, tcp_stack: 2, device: 3 }.freeze #: Hash[Symbol, Integer]
    LINGER_OFF = 0xffff_ffff_ffff_ffff
    SHUTDOWN = { receive: 1, send: 2, both: 3 }.freeze #: Hash[Symbol, Integer]

    SIGNAL = %i[
      kill hangup interrupt quit terminate user1 user2 pipe alarm virtual_alarm profile child continue
      terminal_stop terminal_input terminal_output window_change urgent io cpu_limit
    ].each.with_index(1).to_h.freeze

    def self.of(numbers, name)
      numbers.fetch(name) { raise Error, :invalid_input }
    end

    def self.flags(numbers, names)
      names.uniq.sum { |name| of(numbers, name) }
    end

    # An option of a new socket as the library reads it.
    def self.setting(option, value)
      return packed(of(STREAM_OPTION, option), value || LINGER_OFF) unless value.is_a?(String)
      raise Error, :invalid_input if value.empty?

      packed(of(NAME_OPTION, option), 0, value)
    end

    # The number, the length of the name, the value and the name.
    def self.packed(number, value, name = '')
      raise Error, :invalid_input unless (0..LINGER_OFF).cover?(value)

      [number, name.bytesize, value].pack('L<L<Q<') + name.b
    end
  end
  private_constant :Numbers
end
