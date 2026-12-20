//! Networking through UEFI protocols before ExitBootServices.
//! UEFI socket objects carry protocol handles. Addresses use std.Io.net types.
const std = @import("std");
const builtin = @import("builtin");
const firmware = std.os.uefi;
const BootServices = firmware.tables.BootServices;
const Event = firmware.Event;
const Ip4Address = std.Io.net.Ip4Address;
const Ip6Address = std.Io.net.Ip6Address;
const Duration = std.Io.Duration;

pub const Udp4 = Udp(Ip4Address, Udp4Protocol, Udp4Service);
pub const Udp6 = Udp(Ip6Address, firmware.protocol.Udp6, firmware.protocol.Udp6ServiceBinding);
pub const Tcp4 = Tcp(Ip4Address, Tcp4Config, Tcp4Service, tcp4_protocol_guid);
pub const Tcp6 = Tcp(Ip6Address, Tcp6Config, Tcp6Service, tcp6_protocol_guid);

const CompletionError = error{Timeout} || firmware.Error ||
    BootServices.CreateEventError || BootServices.SetTimerError || BootServices.WaitForEventError;

fn hasScopeOrFlow(address: anytype) bool {
    if (@TypeOf(address) == Ip4Address) return false;
    return address.interface.index != 0 or address.flow != 0;
}

fn isUnicastPeer(address: anytype) bool {
    if (address.port == 0 or hasScopeOrFlow(address) or std.mem.allEqual(u8, &address.bytes, 0)) return false;
    if (@TypeOf(address) == Ip4Address) return address.bytes[0] < 224;
    return address.bytes[0] != 0xff;
}

fn Udp(comptime Address: type, comptime Protocol: type, comptime Service: type) type {
    return struct {
        const Self = @This();
        boot: *BootServices,
        service: *Service,
        child: firmware.Handle,
        protocol: *Protocol,

        pub const BindOptions = struct {
            local: Address = .unspecified(0),
            /// Select a handle exposing the matching UDP service binding.
            /// Null selects the first service firmware exposes.
            controller: ?firmware.Handle = null,
            ipv4_subnet_mask: if (Address == Ip4Address) [4]u8 else void = if (Address == Ip4Address) .{ 255, 255, 255, 0 } else {},
        };

        pub const BindError = error{ NetworkUnavailable, InvalidAddress } ||
            BootServices.HandleProtocolError || BootServices.LocateProtocolError ||
            Service.CreateChildError || Protocol.ConfigureError;
        pub const CloseError = Service.DestroyChildError;
        pub const SendError = CompletionError || Protocol.TransmitError || error{InvalidAddress};
        pub const ReceiveError = CompletionError || Protocol.ReceiveError;

        pub const Datagram = struct {
            source: Address,
            destination: Address,
            /// Number of bytes copied into the caller's buffer.
            len: usize,
            truncated: bool,
        };

        /// NoMapping means firmware does not yet have a suitable local address.
        pub fn bind(options: BindOptions) BindError!Self {
            if (builtin.os.tag != .uefi) return error.NetworkUnavailable;
            if (hasScopeOrFlow(options.local)) return error.InvalidAddress;
            const boot = firmware.system_table.boot_services orelse return error.NetworkUnavailable;
            const service = (if (options.controller) |controller|
                try boot.handleProtocol(Service, controller)
            else
                try boot.locateProtocol(Service, null)) orelse return error.NetworkUnavailable;
            const child = try service.createChild();
            errdefer service.destroyChild(child) catch {};
            const protocol = (try boot.handleProtocol(Protocol, child)) orelse return error.NetworkUnavailable;
            const config: Protocol.Config = if (Address == Ip4Address) .{
                .accept_broadcast = false,
                .accept_promiscuous = false,
                .accept_any_port = false,
                .allow_duplicate_port = false,
                .type_of_service = 0,
                .time_to_live = 64,
                .do_not_fragment = false,
                .receive_timeout = 0,
                .transmit_timeout = 0,
                .use_default_address = std.mem.allEqual(u8, &options.local.bytes, 0),
                .station_address = options.local.bytes,
                .subnet_mask = options.ipv4_subnet_mask,
                .station_port = options.local.port,
                .remote_address = @splat(0),
                .remote_port = 0,
            } else .{
                .accept_promiscuous = false,
                .accept_any_port = false,
                .allow_duplicate_port = false,
                .traffic_class = 0,
                .hop_limit = 64,
                .receive_timeout = 0,
                .transmit_timeout = 0,
                .station_address = options.local.bytes,
                .station_port = options.local.port,
                .remote_address = @splat(0),
                .remote_port = 0,
            };
            try protocol.configure(&config);
            return .{ .boot = boot, .service = service, .child = child, .protocol = protocol };
        }

        /// Releases a bound socket. The socket is invalid after successful close.
        pub fn close(self: *Self) CloseError!void {
            try self.service.destroyChild(self.child);
            self.* = undefined;
        }

        /// Send a nonempty datagram to a unicast peer. A null timeout waits until
        /// firmware completes the request. Calls on one socket must be serialized.
        pub fn sendTo(self: *Self, peer: Address, bytes: []const u8, timeout: ?Duration) SendError!void {
            if (!isUnicastPeer(peer)) return error.InvalidAddress;
            if (bytes.len == 0 or bytes.len > (if (Address == Ip4Address) @as(usize, 65507) else 65527)) return error.BadBufferSize;

            var completion = try Completion.init(self.boot, timeout);
            defer completion.deinit(self.boot);
            var session: Protocol.SessionData = .{
                .source_address = @splat(0),
                .source_port = 0,
                .destination_address = peer.bytes,
                .destination_port = peer.port,
            };
            // EFI's fragment table is physically part of the transmit descriptor.
            const Packet = extern struct { header: Protocol.TransmitData, fragment: Fragment };
            var packet: Packet = .{
                .header = if (Address == Ip4Address) .{
                    .udp_session_data = &session,
                    .gateway_address = null,
                    .data_length = @intCast(bytes.len),
                    .fragment_count = 1,
                } else .{
                    .udp6_session_data = &session,
                    .data_length = @intCast(bytes.len),
                    .fragment_count = 1,
                },
                .fragment = .{ .fragment_length = @intCast(bytes.len), .fragment_buffer = @constCast(bytes.ptr) },
            };
            var token: Protocol.CompletionToken = .{
                .event = completion.notify,
                .status = @backingInt(firmware.Status.not_ready),
                .packet = .{ .tx_data = &packet.header },
            };
            try self.protocol.transmit(&token);
            try completion.wait(self.boot, self.protocol, &token, &token.status);
        }

        /// Receive one UDP datagram, copying as much as fits in buffer. The
        /// returned metadata indicates whether the firmware packet was larger.
        pub fn receiveFrom(self: *Self, buffer: []u8, timeout: ?Duration) ReceiveError!Datagram {
            var completion = try Completion.init(self.boot, timeout);
            defer completion.deinit(self.boot);
            var token: Protocol.CompletionToken = .{
                .event = completion.notify,
                .status = @backingInt(firmware.Status.not_ready),
                .packet = undefined,
            };
            try self.protocol.receive(&token);
            defer if (tokenStatus(&token.status) == .success) {
                self.boot.signalEvent(token.packet.rx_data.recycle_signal) catch {};
            };
            try completion.wait(self.boot, self.protocol, &token, &token.status);
            const packet = token.packet.rx_data;
            const session = if (Address == Ip4Address) packet.udp_session else packet.udp6_session;
            var len: usize = 0;
            for (packet.getFragments()) |fragment| {
                const count = @min(buffer.len - len, fragment.fragment_length);
                @memcpy(buffer[len..][0..count], fragment.fragment_buffer[0..count]);
                len += count;
                if (len == buffer.len) break;
            }
            return .{
                .source = .{ .bytes = session.source_address, .port = session.source_port },
                .destination = .{ .bytes = session.destination_address, .port = session.destination_port },
                .len = len,
                .truncated = len < packet.data_length,
            };
        }
    };
}

fn tokenStatus(status: *const volatile usize) firmware.Status {
    return @fromBackingInt(@intCast(status.*));
}

const Completion = struct {
    ready: Event,
    notify: Event,
    timer: ?Event,

    fn init(boot: *BootServices, timeout: ?Duration) CompletionError!Completion {
        const ready = try boot.createEvent(.{}, .{});
        errdefer boot.closeEvent(ready) catch {};
        // Network protocols require EVT_NOTIFY_SIGNAL, which WaitForEvent cannot wait
        // on directly. The notification signals a separate waitable event.
        const notify = try boot.createEvent(.{ .signal = true }, .{
            .tpl = .callback,
            .function = signalReady,
            .context = ready,
        });
        errdefer boot.closeEvent(notify) catch {};
        const timer: ?Event = if (timeout) |duration| blk: {
            const event = try boot.createEvent(.{ .timer = true }, .{});
            errdefer boot.closeEvent(event) catch {};
            const ns = @max(1, duration.nanoseconds);
            const ticks: u64 = @intCast(@min(@divTrunc(ns - 1, 100) + 1, std.math.maxInt(u64)));
            try boot.setTimer(event, .relative, ticks);
            break :blk event;
        } else null;
        return .{ .ready = ready, .notify = notify, .timer = timer };
    }

    fn signalReady(_: Event, context: ?*anyopaque) callconv(firmware.cc) void {
        const boot = firmware.system_table.boot_services orelse return;
        boot.signalEvent(@ptrCast(context.?)) catch {};
    }

    fn deinit(self: Completion, boot: *BootServices) void {
        if (self.timer) |event| boot.closeEvent(event) catch {};
        boot.closeEvent(self.notify) catch {};
        boot.closeEvent(self.ready) catch {};
    }

    fn wait(self: Completion, boot: *BootServices, protocol: anytype, token: anytype, status_ptr: *const usize) CompletionError!void {
        const events = [2]Event{ self.ready, self.timer orelse self.ready };
        const ready = boot.waitForEvent(events[0..if (self.timer == null) 1 else 2]) catch |err| {
            drain(boot, protocol, token, status_ptr);
            return err;
        };
        if (ready[1] == 1) {
            drain(boot, protocol, token, status_ptr);
            if (tokenStatus(status_ptr) != .success) return error.Timeout;
        }
        const status = tokenStatus(status_ptr);
        try status.err();
        if (status != .success) return error.Unexpected;
    }

    // The queue borrows the caller's stack and payload until cancellation or
    // completion. Even a failed WaitForEvent must release that borrow.
    fn drain(boot: *BootServices, protocol: anytype, token: anytype, status_ptr: *const usize) void {
        if (tokenStatus(status_ptr) != .not_ready) return;
        protocol.cancel(token) catch |err| switch (err) {
            error.NotFound, error.NotStarted => return,
            else => {
                while (tokenStatus(status_ptr) == .not_ready) {
                    protocol.poll() catch {};
                    boot.stall(1000) catch {};
                }
            },
        };
    }
};

const Udp4Service = firmware.protocol.ServiceBinding(.{
    .time_low = 0x83f01464,
    .time_mid = 0x99bd,
    .time_high_and_version = 0x45e5,
    .clock_seq_high_and_reserved = 0xb3,
    .clock_seq_low = 0x83,
    .node = .{ 0xaf, 0x63, 0x05, 0xd8, 0xe9, 0xe6 },
});

const Fragment = firmware.protocol.Udp6.Fragment;

// Slots unused by the wrapper still occupy their positions in the EFI vtable.
const Udp4Protocol = extern struct {
    _get_mode_data: *const anyopaque,
    _configure: *const fn (*Udp4Protocol, ?*const Config) callconv(firmware.cc) firmware.Status,
    _groups: *const anyopaque,
    _routes: *const anyopaque,
    _transmit: *const fn (*Udp4Protocol, *CompletionToken) callconv(firmware.cc) firmware.Status,
    _receive: *const fn (*Udp4Protocol, *CompletionToken) callconv(firmware.cc) firmware.Status,
    _cancel: *const fn (*Udp4Protocol, ?*CompletionToken) callconv(firmware.cc) firmware.Status,
    _poll: *const fn (*Udp4Protocol) callconv(firmware.cc) firmware.Status,

    pub const guid align(8) = firmware.Guid{
        .time_low = 0x3ad9df29,
        .time_mid = 0x4501,
        .time_high_and_version = 0x478d,
        .clock_seq_high_and_reserved = 0xb1,
        .clock_seq_low = 0xf8,
        .node = .{ 0x7f, 0x7f, 0xe7, 0x0e, 0x50, 0xf3 },
    };

    const ConfigureError = firmware.Error;
    const TransmitError = firmware.Error;
    const ReceiveError = firmware.Error;

    const Config = extern struct {
        accept_broadcast: bool,
        accept_promiscuous: bool,
        accept_any_port: bool,
        allow_duplicate_port: bool,
        type_of_service: u8,
        time_to_live: u8,
        do_not_fragment: bool,
        receive_timeout: u32,
        transmit_timeout: u32,
        use_default_address: bool,
        station_address: [4]u8,
        subnet_mask: [4]u8,
        station_port: u16,
        remote_address: [4]u8,
        remote_port: u16,
    };

    const SessionData = extern struct {
        source_address: [4]u8,
        source_port: u16,
        destination_address: [4]u8,
        destination_port: u16,
    };

    const TransmitData = extern struct {
        udp_session_data: ?*SessionData,
        gateway_address: ?*const [4]u8,
        data_length: u32,
        fragment_count: u32,
    };

    const ReceiveData = extern struct {
        timestamp: firmware.Time,
        recycle_signal: Event,
        udp_session: SessionData,
        data_length: u32,
        fragment_count: u32,

        fn getFragments(self: *ReceiveData) []Fragment {
            const bytes: [*]u8 = @ptrCast(self);
            const fragments: [*]Fragment = @ptrCast(@alignCast(bytes + @sizeOf(ReceiveData)));
            return fragments[0..self.fragment_count];
        }
    };

    const CompletionToken = extern struct {
        event: Event,
        status: usize,
        packet: extern union { tx_data: *TransmitData, rx_data: *ReceiveData },
    };

    fn configure(self: *Udp4Protocol, config: *const Config) ConfigureError!void {
        try checkStatus(self._configure(self, config));
    }

    fn transmit(self: *Udp4Protocol, token: *CompletionToken) TransmitError!void {
        try checkStatus(self._transmit(self, token));
    }

    fn receive(self: *Udp4Protocol, token: *CompletionToken) ReceiveError!void {
        try checkStatus(self._receive(self, token));
    }

    fn cancel(self: *Udp4Protocol, token: *CompletionToken) firmware.Error!void {
        try checkStatus(self._cancel(self, token));
    }

    fn poll(self: *Udp4Protocol) firmware.Error!void {
        try checkStatus(self._poll(self));
    }
};

fn checkStatus(status: firmware.Status) firmware.Error!void {
    try status.err();
    if (status != .success) return error.Unexpected;
}

const Tcp4Service = firmware.protocol.ServiceBinding(.{
    .time_low = 0x00720665,
    .time_mid = 0x67eb,
    .time_high_and_version = 0x4a99,
    .clock_seq_high_and_reserved = 0xba,
    .clock_seq_low = 0xf7,
    .node = .{ 0xd3, 0xc3, 0x3a, 0x1c, 0x7c, 0xc9 },
});
const tcp4_protocol_guid: firmware.Guid = .{
    .time_low = 0x65530bc7,
    .time_mid = 0xa359,
    .time_high_and_version = 0x410f,
    .clock_seq_high_and_reserved = 0xb0,
    .clock_seq_low = 0x10,
    .node = .{ 0x5a, 0xad, 0xc7, 0xec, 0x2b, 0x62 },
};

const Tcp6Service = firmware.protocol.ServiceBinding(.{
    .time_low = 0xec20eb79,
    .time_mid = 0x6c1a,
    .time_high_and_version = 0x4664,
    .clock_seq_high_and_reserved = 0x9a,
    .clock_seq_low = 0x0d,
    .node = .{ 0xd2, 0xe4, 0xcc, 0x16, 0xd6, 0x64 },
});
const tcp6_protocol_guid: firmware.Guid = .{
    .time_low = 0x46e44855,
    .time_mid = 0xbd60,
    .time_high_and_version = 0x4ab7,
    .clock_seq_high_and_reserved = 0xab,
    .clock_seq_low = 0x0d,
    .node = .{ 0xa6, 0x79, 0xb9, 0x44, 0x7d, 0x77 },
};

const Tcp4Config = extern struct {
    type_of_service: u8 = 0,
    time_to_live: u8 = 64,
    access_point: extern struct {
        use_default_address: bool,
        station_address: [4]u8,
        subnet_mask: [4]u8,
        station_port: u16,
        remote_address: [4]u8,
        remote_port: u16,
        active: bool,
    },
    control_option: ?*const anyopaque = null,
};

const Tcp6Config = extern struct {
    traffic_class: u8 = 0,
    hop_limit: u8 = 64,
    access_point: extern struct {
        station_address: [16]u8,
        station_port: u16,
        remote_address: [16]u8,
        remote_port: u16,
        active: bool,
    },
    control_option: ?*const anyopaque = null,
};

const TcpCompletionToken = extern struct {
    event: Event,
    status: usize = @backingInt(firmware.Status.not_ready),
};
const TcpListenToken = extern struct {
    completion: TcpCompletionToken,
    child: ?firmware.Handle = null,
};
const TcpCloseToken = extern struct {
    completion: TcpCompletionToken,
    abort: bool,
};
const TcpRxData = extern struct {
    urgent: bool = false,
    data_length: u32,
    fragment_count: u32 = 1,
    fragment: Fragment,
};
const TcpTxData = extern struct {
    push: bool = true,
    urgent: bool = false,
    data_length: u32,
    fragment_count: u32 = 1,
    fragment: Fragment,
};
const TcpIoToken = extern struct {
    completion: TcpCompletionToken,
    packet: extern union { rx: *TcpRxData, tx: *TcpTxData },
};

fn Tcp(comptime Address: type, comptime Config: type, comptime Service: type, comptime protocol_guid: firmware.Guid) type {
    const Protocol = extern struct {
        const Interface = @This();
        const cc = firmware.cc;
        pub const guid align(8) = protocol_guid;

        _get_mode_data: *const anyopaque,
        _configure: *const fn (*Interface, ?*const Config) callconv(cc) firmware.Status,
        _routes: [if (Address == Ip4Address) 1 else 0]*const anyopaque,
        _connect: *const fn (*Interface, *TcpCompletionToken) callconv(cc) firmware.Status,
        _accept: *const fn (*Interface, *TcpListenToken) callconv(cc) firmware.Status,
        _transmit: *const fn (*Interface, *TcpIoToken) callconv(cc) firmware.Status,
        _receive: *const fn (*Interface, *TcpIoToken) callconv(cc) firmware.Status,
        _close: *const fn (*Interface, *TcpCloseToken) callconv(cc) firmware.Status,
        _cancel: *const fn (*Interface, ?*TcpCompletionToken) callconv(cc) firmware.Status,
        _poll: *const fn (*Interface) callconv(cc) firmware.Status,

        fn cancel(self: *Interface, token: *TcpCompletionToken) firmware.Error!void {
            checkStatus(self._cancel(self, token)) catch |err| switch (err) {
                error.NotFound => {
                    // Some firmware excludes a pending close from Cancel.
                    // Reset the protocol before releasing its close token.
                    if (tokenStatus(&token.status) == .not_ready) {
                        try checkStatus(self._configure(self, null));
                    }
                },
                else => return err,
            };
        }

        fn poll(self: *Interface) firmware.Error!void {
            try checkStatus(self._poll(self));
        }
    };

    return struct {
        const Self = @This();

        boot: *BootServices,
        service: *Service,
        child: firmware.Handle,
        protocol: *Protocol,

        pub const Options = struct {
            local: Address = .unspecified(0),
            /// Handle exposing the corresponding TCP service binding.
            controller: ?firmware.Handle = null,
            ipv4_subnet_mask: if (Address == Ip4Address) [4]u8 else void = if (Address == Ip4Address) .{ 255, 255, 255, 0 } else {},
        };

        pub const Error = CompletionError || error{ NetworkUnavailable, InvalidAddress } ||
            BootServices.LocateProtocolError || BootServices.HandleProtocolError || Service.CreateChildError;

        /// Open a stream to a peer. Calls on the stream must be serialized.
        pub fn connect(peer: Address, options: Options, timeout: ?Duration) Error!Self {
            if (!isUnicastPeer(peer)) return error.InvalidAddress;
            var socket = try open(options, peer, true);
            errdefer socket.close() catch {};
            const completion = try Completion.init(socket.boot, timeout);
            defer completion.deinit(socket.boot);
            var token: TcpCompletionToken = .{ .event = completion.notify };
            try checkStatus(socket.protocol._connect(socket.protocol, &token));
            try completion.wait(socket.boot, socket.protocol, &token, &token.status);
            return socket;
        }

        /// Open a passive socket on the requested local port.
        pub fn listen(options: Options) Error!Self {
            if (options.local.port == 0) return error.InvalidAddress;
            return open(options, .unspecified(0), false);
        }

        /// Accept a connection. The result owns a distinct firmware child.
        pub fn accept(self: *Self, timeout: ?Duration) Error!Self {
            const completion = try Completion.init(self.boot, timeout);
            defer completion.deinit(self.boot);
            var token: TcpListenToken = .{ .completion = .{ .event = completion.notify } };
            try checkStatus(self.protocol._accept(self.protocol, &token));
            errdefer if (token.child) |child| self.service.destroyChild(child) catch {};
            try completion.wait(self.boot, self.protocol, &token.completion, &token.completion.status);
            const child = token.child orelse return error.Unexpected;
            const protocol = (try self.boot.handleProtocol(Protocol, child)) orelse return error.NetworkUnavailable;
            return .{ .boot = self.boot, .service = self.service, .child = child, .protocol = protocol };
        }

        /// Read up to buffer.len bytes. A zero result on a nonempty buffer
        /// means the peer has finished sending.
        pub fn read(self: *Self, buffer: []u8, timeout: ?Duration) Error!usize {
            if (buffer.len == 0) return 0;
            const completion = try Completion.init(self.boot, timeout);
            defer completion.deinit(self.boot);
            const len: u32 = @intCast(@min(buffer.len, std.math.maxInt(u32)));
            var packet: TcpRxData = .{ .data_length = len, .fragment = .{ .fragment_length = len, .fragment_buffer = buffer.ptr } };
            var token: TcpIoToken = .{ .completion = .{ .event = completion.notify }, .packet = .{ .rx = &packet } };
            checkStatus(self.protocol._receive(self.protocol, &token)) catch |err| switch (err) {
                error.ConnectionFin => return 0,
                else => return err,
            };
            completion.wait(self.boot, self.protocol, &token.completion, &token.completion.status) catch |err| switch (err) {
                error.ConnectionFin => return 0,
                else => return err,
            };
            return packet.data_length;
        }

        /// Submit all bytes in one transmit request. On timeout some bytes
        /// may have reached the peer.
        pub fn writeAll(self: *Self, bytes: []const u8, timeout: ?Duration) Error!void {
            if (bytes.len == 0) return;
            const len = std.math.cast(u32, bytes.len) orelse return error.BadBufferSize;
            const completion = try Completion.init(self.boot, timeout);
            defer completion.deinit(self.boot);
            var packet: TcpTxData = .{ .data_length = len, .fragment = .{ .fragment_length = len, .fragment_buffer = @constCast(bytes.ptr) } };
            var token: TcpIoToken = .{ .completion = .{ .event = completion.notify }, .packet = .{ .tx = &packet } };
            try checkStatus(self.protocol._transmit(self.protocol, &token));
            try completion.wait(self.boot, self.protocol, &token.completion, &token.completion.status);
        }

        /// Finish a connection gracefully. A timeout may reset the stream.
        /// Call close afterward to release the firmware child.
        pub fn finish(self: *Self, timeout: ?Duration) Error!void {
            const completion = try Completion.init(self.boot, timeout);
            defer completion.deinit(self.boot);
            var token: TcpCloseToken = .{ .completion = .{ .event = completion.notify }, .abort = false };
            try checkStatus(self.protocol._close(self.protocol, &token));
            try completion.wait(self.boot, self.protocol, &token.completion, &token.completion.status);
        }

        /// Release the firmware child. An open connection is aborted.
        pub fn close(self: *Self) Service.DestroyChildError!void {
            try self.service.destroyChild(self.child);
            self.* = undefined;
        }

        fn open(options: Options, peer: Address, active: bool) Error!Self {
            if (builtin.os.tag != .uefi) return error.NetworkUnavailable;
            if (hasScopeOrFlow(options.local)) return error.InvalidAddress;
            const boot = firmware.system_table.boot_services orelse return error.NetworkUnavailable;
            const service = (if (options.controller) |controller|
                try boot.handleProtocol(Service, controller)
            else
                try boot.locateProtocol(Service, null)) orelse return error.NetworkUnavailable;
            const child = try service.createChild();
            errdefer service.destroyChild(child) catch {};
            const protocol = (try boot.handleProtocol(Protocol, child)) orelse return error.NetworkUnavailable;
            const config: Config = if (Address == Ip4Address) .{ .access_point = .{
                .use_default_address = std.mem.allEqual(u8, &options.local.bytes, 0),
                .station_address = options.local.bytes,
                .subnet_mask = options.ipv4_subnet_mask,
                .station_port = options.local.port,
                .remote_address = peer.bytes,
                .remote_port = peer.port,
                .active = active,
            } } else .{ .access_point = .{
                .station_address = options.local.bytes,
                .station_port = options.local.port,
                .remote_address = peer.bytes,
                .remote_port = peer.port,
                .active = active,
            } };
            try checkStatus(protocol._configure(protocol, &config));
            return .{ .boot = boot, .service = service, .child = child, .protocol = protocol };
        }
    };
}
