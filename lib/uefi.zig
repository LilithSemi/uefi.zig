//! uefi - one per-target console a program opts into from its root source file.
//! std.log, panics, and plain data all reach a single writer: con_out on UEFI,
//! stdout everywhere else.
//!
//! Opt in from the root source file:
//!
//!     const uefi = @import("uefi");
//!     pub const std_options: std.Options = uefi.std_options; // routes std.log.*
//!     pub const panic = uefi.panic;                          // routes panics
//!
//! Call `uefi.init()` once at entry; it returns the active `*std.Io.Writer`. On
//! the host that writer is buffered, so `flush()` before exit. std.debug.print
//! is not routable on UEFI; use std.log or `uefi.writer()`.

const std = @import("std");
const builtin = @import("builtin");

const Writer = std.Io.Writer;

pub const is_uefi = builtin.os.tag == .uefi;
pub const Io = @import("uefi/Io.zig");
pub const net = @import("uefi/net.zig");
pub const shell = @import("uefi/shell.zig");

const uefi_ns = std.os.uefi;

/// Encode `bytes` (UTF-8) to UTF-16, translating a bare '\n' to "\r\n", and call
/// `emit(ctx, chunk)` for each filled, NUL-terminated chunk (the slice excludes
/// the NUL). No allocator: a fixed [buf_units:0]u16 buffer is flushed before any
/// unit that might need two slots, so every chunk stays valid.
pub fn encodeUtf16(
    comptime buf_units: usize,
    bytes: []const u8,
    ctx: anytype,
    comptime emit: fn (@TypeOf(ctx), [:0]const u16) void,
) void {
    var encoder: TextEncoder(buf_units, @TypeOf(ctx), emit) = .{ .ctx = ctx };
    encoder.write(bytes);
    encoder.finish();
}

/// Keep UTF-8 prefixes and CRLF pairs intact across slices of a vectored write.
pub fn TextEncoder(
    comptime buf_units: usize,
    comptime Context: type,
    comptime emit: fn (Context, [:0]const u16) void,
) type {
    return struct {
        ctx: Context,
        units: [buf_units:0]u16 = undefined,
        len: usize = 0,
        pending: [4]u8 = undefined,
        pending_len: usize = 0,
        expected_len: usize = 0,
        after_cr: bool = false,

        const Encoder = @This();

        pub fn write(self: *Encoder, bytes: []const u8) void {
            for (bytes) |byte| {
                if (self.pending_len != 0) {
                    if (byte & 0xc0 == 0x80) {
                        self.pending[self.pending_len] = byte;
                        self.pending_len += 1;
                        if (self.pending_len == self.expected_len) {
                            self.append(std.unicode.utf8Decode(self.pending[0..self.pending_len]) catch 0xfffd);
                            self.pending_len = 0;
                        }
                        continue;
                    }
                    self.append(0xfffd);
                    self.pending_len = 0;
                }
                const len = std.unicode.utf8ByteSequenceLength(byte) catch {
                    self.append(0xfffd);
                    continue;
                };
                if (len == 1) {
                    self.append(if (byte == 0) 0xfffd else byte);
                } else {
                    self.expected_len = len;
                    self.pending[0] = byte;
                    self.pending_len = 1;
                }
            }
        }

        fn append(self: *Encoder, codepoint: u21) void {
            comptime std.debug.assert(buf_units >= 2);
            if (self.units.len - self.len < 2) self.flush();
            if (codepoint == '\n' and !self.after_cr) {
                self.units[self.len] = '\r';
                self.len += 1;
            }
            self.after_cr = codepoint == '\r';
            if (codepoint <= 0xffff) {
                self.units[self.len] = @intCast(codepoint);
                self.len += 1;
            } else {
                const supplementary = codepoint - 0x10000;
                self.units[self.len] = @intCast(0xd800 + (supplementary >> 10));
                self.units[self.len + 1] = @intCast(0xdc00 + (supplementary & 0x3ff));
                self.len += 2;
            }
        }

        fn flush(self: *Encoder) void {
            if (self.len == 0) return;
            self.units[self.len] = 0;
            emit(self.ctx, self.units[0..self.len :0]);
            self.len = 0;
        }

        pub fn finish(self: *Encoder) void {
            if (self.pending_len != 0) self.append(0xfffd);
            self.flush();
        }
    };
}

// Chunk buffer size: 256 code units plus the sentinel.
const chunk_units = 256;

/// A std.Io.Writer over EFI SimpleTextOutput. Unbuffered: the drain runs each
/// slice through encodeUtf16 into con_out. `con` is nullable so an absent
/// con_out (or a non-uefi target) drains to nothing rather than faulting.
pub const Console = struct {
    writer: Writer,
    con: if (is_uefi) ?*uefi_ns.protocol.SimpleTextOutput else void,

    const vtable: Writer.VTable = .{ .drain = drain };

    fn emitChunk(self: *Console, chunk: [:0]const u16) void {
        if (is_uefi) {
            const con = self.con orelse return;
            _ = con.outputString(chunk) catch {};
        }
    }

    fn emit(self: *Console, bytes: []const u8) void {
        const S = struct {
            fn sink(s: *Console, chunk: [:0]const u16) void {
                s.emitChunk(chunk);
            }
        };
        encodeUtf16(chunk_units, bytes, self, S.sink);
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const self: *Console = @alignCast(@fieldParentPtr("writer", w));
        var written: usize = 0;
        for (data[0 .. data.len - 1]) |slice| {
            self.emit(slice);
            written += slice.len;
        }
        const pattern = data[data.len - 1];
        var i: usize = 0;
        while (i < splat) : (i += 1) self.emit(pattern);
        written += splat * pattern.len;
        return written;
    }
};

// Host writer state: a buffered std.Io.File.Writer over stdout. Module scope so
// the returned *Writer stays valid for the program's lifetime.
var stdout_buf: [4096]u8 = undefined;
var threaded: std.Io.Threaded = undefined;
var file_writer: std.Io.File.Writer = undefined;

// The shared UEFI con_out console.
var console: Console = undefined;

// The active writer for this target, set by init(); null until then.
var current: ?*Writer = null;

/// Set up and return the active `*std.Io.Writer` for this target. Call once at
/// entry. UEFI: resets con_out and returns its unbuffered writer (draining to
/// nothing if con_out is absent). Host: returns a buffered stdout writer, so
/// remember to `flush()` before exit or buffered output is lost.
pub fn init() *Writer {
    if (is_uefi) {
        const con = uefi_ns.system_table.con_out;
        if (con) |c| _ = c.reset(false) catch {};
        console = .{ .writer = .{ .vtable = &Console.vtable, .buffer = &.{} }, .con = con };
        current = &console.writer;
        return &console.writer;
    } else {
        threaded = std.Io.Threaded.init(std.mem.Allocator.failing, .{});
        file_writer = std.Io.File.stdout().writer(threaded.io(), &stdout_buf);
        current = &file_writer.interface;
        return current.?;
    }
}

/// The active writer for this target, lazily calling init() the first time.
pub fn writer() *Writer {
    return current orelse init();
}

/// Flush the active writer. A no-op on UEFI (con_out is unbuffered); on the host
/// it drains the buffered stdout writer.
pub fn flush() void {
    const w = current orelse return;
    w.flush() catch {};
}

/// Spin forever with the output left on screen, so a UEFI app does not return
/// to firmware before the output can be read.
pub fn halt() noreturn {
    writer().print("\n>>> HALTED - read or photograph the output above, then power-cycle. <<<\n", .{}) catch {};
    flush();
    while (true) {
        if (is_uefi) asm volatile ("");
    }
}

/// Power off via UEFI Runtime Services (ACPI on x86, PSCI on ARM, SBI on
/// RISC-V), so under QEMU this terminates the VM. Falls back to halt() on a
/// non-uefi target. The test harness uses this to end a run.
pub fn shutdown() noreturn {
    if (is_uefi) {
        uefi_ns.system_table.runtime_services.resetSystem(.shutdown, .success, null);
    }
    halt();
}

/// std.Options whose logFn routes std.log.* to con_out, formatted like std's
/// defaultLog ("level(scope): message\n") minus the ANSI colours con_out lacks.
pub const std_options: std.Options = .{
    .logFn = logFn,
};

fn logFn(
    comptime level: std.log.Level,
    comptime scope: @EnumLiteral(),
    comptime format: []const u8,
    args: anytype,
) void {
    const w = writer();
    w.writeAll(level.asText()) catch {};
    if (scope != .default) {
        w.print("({t})", .{scope}) catch {};
    }
    w.writeAll(": ") catch {};
    w.print(format ++ "\n", args) catch {};
}

/// The 0.16 panic namespace: a FullPanic that writes the message to con_out then
/// halts.
pub const panic = std.debug.FullPanic(panicFn);

fn panicFn(msg: []const u8, first_trace_addr: ?usize) noreturn {
    _ = first_trace_addr;
    const w = writer();
    w.print("\n>>> PANIC: {s}\n", .{msg}) catch {};
    halt();
}

// Tests run inside QEMU under real firmware (see build.zig). std.heap
// .page_allocator (and so std.testing.allocator) is unavailable on UEFI, so
// use UEFI pool memory there and the testing allocator on a host build.
const test_allocator = if (is_uefi) uefi_ns.pool_allocator else std.testing.allocator;

// std.testing's assertions pull in std.debug's stderr machinery, which does not
// compile on UEFI. These helpers just return an error on mismatch; the test
// runner prints the failing test's name and error.
const expect = struct {
    fn ok(cond: bool) !void {
        if (!cond) return error.TestUnexpectedResult;
    }
    fn eql(comptime T: type, expected: T, actual: T) !void {
        if (expected != actual) return error.TestUnexpectedResult;
    }
    fn eqlSlices(comptime T: type, expected: []const T, actual: []const T) !void {
        if (expected.len != actual.len) return error.TestUnexpectedResult;
        for (expected, actual) |e, a| if (e != a) return error.TestUnexpectedResult;
    }
};

const TestSink = struct {
    out: std.ArrayList(u16),

    fn append(self: *TestSink, chunk: [:0]const u16) void {
        self.out.appendSlice(test_allocator, chunk) catch unreachable;
    }
};

fn encodeToOwned(bytes: []const u8) ![]u16 {
    var sink = TestSink{ .out = .empty };
    encodeUtf16(chunk_units, bytes, &sink, TestSink.append);
    return sink.out.toOwnedSlice(test_allocator);
}

test "utf16 translation expands LF to CRLF" {
    const got = try encodeToOwned("ab\nc");
    defer test_allocator.free(got);
    const want = [_]u16{ 'a', 'b', '\r', '\n', 'c' };
    try expect.eqlSlices(u16, &want, got);
}

test "utf16 translation leaves non-newline bytes alone" {
    const got = try encodeToOwned("x: 0xFF");
    defer test_allocator.free(got);
    const want = [_]u16{ 'x', ':', ' ', '0', 'x', 'F', 'F' };
    try expect.eqlSlices(u16, &want, got);
}

test "utf16 translation chunks a long line and still ends in CRLF" {
    // Longer than one chunk buffer (256 units): force the chunk-flush path and
    // confirm the trailing '\n' still becomes "\r\n" and nothing is dropped.
    var buf: [600]u8 = undefined;
    for (0..599) |i| buf[i] = 'A';
    buf[599] = '\n';
    const got = try encodeToOwned(&buf);
    defer test_allocator.free(got);
    // 599 'A' + "\r\n" = 601 code units.
    try expect.eql(usize, 601, got.len);
    try expect.eql(u16, 'A', got[0]);
    try expect.eql(u16, '\r', got[599]);
    try expect.eql(u16, '\n', got[600]);
}

test "utf16 translation handles split UTF-8 and CRLF" {
    var sink: TestSink = .{ .out = .empty };
    defer sink.out.deinit(test_allocator);
    var encoder: TextEncoder(2, *TestSink, TestSink.append) = .{ .ctx = &sink };
    encoder.write("\xc3");
    encoder.write("\xa9\xf0\x9f");
    encoder.write("\x98\x80\r");
    encoder.write("\n\x00");
    encoder.finish();
    try expect.eqlSlices(u16, &.{ 0xe9, 0xd83d, 0xde00, '\r', '\n', 0xfffd }, sink.out.items);
}

test "init() returns the active writer and formats without faulting" {
    const w = init();
    try expect.ok(@TypeOf(w) == *Writer);
    try w.print("test: 0x{x} {d}\n", .{ @as(u32, 0xcafef00d), @as(u32, 42) });
    flush();
}

test "writer() lazily inits and returns the same active writer" {
    const a = writer();
    const b = writer();
    try expect.eql(*Writer, a, b);
    flush();
}

test "std_options + panic are the documented 0.16 shapes" {
    try expect.ok(@TypeOf(std_options) == std.Options);
    try expect.ok(@TypeOf(panic) == type);
    try expect.ok(@hasDecl(panic, "call"));
}

test "std.Io streams to the active target and runs async work inline" {
    var backend = Io.init();
    const interface = backend.io();
    var buffer: [32]u8 = undefined;
    var stream = Io.console().writerStreaming(interface, &buffer);
    try stream.interface.writeAll("std.Io console\n");
    try stream.interface.flush();

    const Work = struct {
        fn run(value: usize) usize {
            return value + 1;
        }
    };
    var future = interface.async(Work.run, .{@as(usize, 41)});
    try expect.eql(usize, 42, future.await(interface));

    if (is_uefi) {
        {
            const locked = try interface.lockStderr(&buffer, null);
            defer interface.unlockStderr();
            try locked.terminal().writer.writeAll("std.Io stderr\n");
        }
        try std.Io.sleep(interface, .fromMilliseconds(1), .awake);
        var storage: [1]std.Io.Operation.Storage = undefined;
        var batch: std.Io.Batch = .init(&storage);
        defer batch.cancel(interface);
        const index = batch.add(.{ .file_write_streaming = .{
            .file = Io.console(),
            .data = &.{"std.Io batch\n"},
        } });
        try batch.awaitAsync(interface);
        const completion = batch.next() orelse return error.TestUnexpectedResult;
        try expect.eql(u32, index, completion.index);
        try expect.eql(usize, "std.Io batch\n".len, try completion.result.file_write_streaming);
    }
}

test "std.Io completes ready operations while another batch entry waits for input" {
    if (!is_uefi) return;
    var backend = Io.init();
    const interface = backend.io();
    var storage: [2]std.Io.Operation.Storage = undefined;
    var batch: std.Io.Batch = .init(&storage);
    defer batch.cancel(interface);
    var byte: [1]u8 = undefined;
    const input = batch.add(.{ .file_read_streaming = .{ .file = Io.console(), .data = &.{&byte} } });
    const output = batch.add(.{ .file_write_streaming = .{ .file = Io.console(), .data = &.{"std.Io ready\n"} } });
    const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(20), .clock = .awake } };
    try batch.awaitConcurrent(interface, timeout);
    const completion = batch.next() orelse return error.TestUnexpectedResult;
    try expect.eql(u32, output, completion.index);
    try expect.eql(usize, "std.Io ready\n".len, try completion.result.file_write_streaming);
    batch.awaitConcurrent(interface, timeout) catch |err| {
        try expect.eql(anyerror, error.Timeout, err);
        try expect.eql(u32, input, batch.submitted.head.toIndex());
        return;
    };
    return error.TestUnexpectedResult;
}

test "std.Io futex can be woken from a firmware notification" {
    if (!is_uefi) return;
    const Wake = struct {
        io: std.Io,
        value: u32 = 0,

        fn notify(_: uefi_ns.Event, context: ?*anyopaque) callconv(uefi_ns.cc) void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            @atomicStore(u32, &self.value, 1, .monotonic);
            self.io.futexWake(u32, &self.value, 1);
        }
    };
    var backend = Io.init();
    var wake: Wake = .{ .io = backend.io() };
    const boot = uefi_ns.system_table.boot_services orelse return error.TestUnexpectedResult;
    const event = try boot.createEvent(.{ .timer = true, .signal = true }, .{
        .tpl = .callback,
        .function = Wake.notify,
        .context = &wake,
    });
    defer boot.closeEvent(event) catch {};
    try boot.setTimer(event, .relative, 100_000);
    try wake.io.futexWaitTimeout(u32, &wake.value, 0, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } });
    try expect.eql(u32, 1, @atomicLoad(u32, &wake.value, .monotonic));
}

test "std.Io gets the running UEFI application's path" {
    if (!is_uefi) return;
    var backend = Io.init();
    var buffer: [256]u8 = undefined;
    const len = try std.process.executablePath(backend.io(), &buffer);
    try expect.ok(std.mem.startsWith(u8, buffer[0..len], "/EFI/BOOT/"));
    try expect.ok(std.ascii.endsWithIgnoreCase(buffer[0..len], ".efi"));
}
