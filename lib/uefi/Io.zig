//! Single-threaded std.Io for a UEFI application running before ExitBootServices.
const Io = @This();

const std = @import("std");
const uefi = @import("../uefi.zig");
const firmware = std.os.uefi;
const StdIo = std.Io;
const File = StdIo.File;
const Operation = StdIo.Operation;

input_bytes: [3]u8 = undefined,
input_start: u2 = 0,
input_end: u2 = 0,
cancel_protection: StdIo.CancelProtection = .unblocked,
stderr_writer: File.Writer = undefined,
stderr_depth: usize = 0,
futex_waiter: ?*const FutexWaiter = null,

pub fn init() Io {
    return .{};
}

/// Keep this instance at a stable address while using the returned interface.
pub fn io(self: *Io) StdIo {
    if (!uefi.is_uefi) return StdIo.Threaded.global_single_threaded.io();
    return .{ .userdata = self, .vtable = &vtable };
}

/// Streaming reads use firmware input and streaming writes use firmware output.
/// Zig's UEFI target has a void File.Handle, so both use this single token.
pub fn console() File {
    if (!uefi.is_uefi) return .stdout();
    return .{ .handle = {}, .flags = .{ .nonblocking = false } };
}

fn from(userdata: ?*anyopaque) *Io {
    return @ptrCast(@alignCast(userdata.?));
}

fn operate(userdata: ?*anyopaque, op: Operation) StdIo.Cancelable!Operation.Result {
    return switch (op) {
        .file_read_streaming => |read| .{ .file_read_streaming = from(userdata).readConsole(read) },
        .file_write_streaming => |write| .{ .file_write_streaming = writeConsole(write) },
        else => StdIo.failingOperate(userdata, op),
    };
}

fn readConsole(self: *Io, read: Operation.FileReadStreaming) Operation.FileReadStreaming.Result {
    // One keystroke at a time. Keep any bytes that did not fit in the caller's
    // first nonempty buffer for the next read.
    for (read.data) |buffer| {
        if (buffer.len == 0) continue;
        if (self.input_start == self.input_end) {
            const input = firmware.system_table.con_in orelse return error.NotOpenForReading;
            const boot = firmware.system_table.boot_services orelse return error.NotOpenForReading;
            while (true) {
                const key = input.readKeyStroke() catch |err| switch (err) {
                    error.NotReady => {
                        if (read.file.flags.nonblocking) return error.WouldBlock;
                        _ = boot.waitForEvent(&.{input.wait_for_key}) catch return error.InputOutput;
                        continue;
                    },
                    else => return error.InputOutput,
                };
                const unit = key.unicode_char;
                if (unit == 0) continue; // Scan-code-only key.
                const codepoint: u21 = switch (unit) {
                    '\r' => '\n',
                    0xd800...0xdfff => 0xfffd, // Simple Text Input supplies UCS-2.
                    else => unit,
                };
                self.input_start = 0;
                self.input_end = @intCast(std.unicode.utf8Encode(codepoint, &self.input_bytes) catch unreachable);
                break;
            }
        }
        const n = @min(buffer.len, self.input_end - self.input_start);
        @memcpy(buffer[0..n], self.input_bytes[self.input_start..][0..n]);
        self.input_start += @intCast(n);
        return n;
    }
    return 0;
}

const Output = struct {
    con: *firmware.protocol.SimpleTextOutput,
    failed: bool = false,

    fn emit(self: *Output, chunk: [:0]const u16) void {
        if (self.failed) return;
        _ = self.con.outputString(chunk) catch {
            self.failed = true;
            return;
        };
    }
};

fn writeConsole(write: Operation.FileWriteStreaming) Operation.FileWriteStreaming.Result {
    var output: Output = .{ .con = firmware.system_table.con_out orelse return error.NoDevice };
    var encoder: uefi.TextEncoder(256, *Output, Output.emit) = .{ .ctx = &output };
    encoder.write(write.header);
    var written = write.header.len;
    if (write.data.len != 0) {
        for (write.data[0 .. write.data.len - 1]) |bytes| {
            encoder.write(bytes);
            if (output.failed) return error.InputOutput;
            written += bytes.len;
        }
        const pattern = write.data[write.data.len - 1];
        if (pattern.len != 0) {
            for (0..write.splat) |_| {
                encoder.write(pattern);
                if (output.failed) return error.InputOutput;
            }
            written += pattern.len * write.splat;
        }
    }
    encoder.finish();
    if (output.failed) return error.InputOutput;
    return written;
}

fn batchAwaitAsync(userdata: ?*anyopaque, batch: *StdIo.Batch) StdIo.Cancelable!void {
    if (batch.completed.head != .none) return;
    const index = batch.submitted.head;
    if (index == .none) return;
    const result = try operate(userdata, batch.storage[index.toIndex()].submission.operation);
    complete(batch, index, .none, result);
}

fn complete(batch: *StdIo.Batch, index: Operation.OptionalIndex, prev: Operation.OptionalIndex, result: Operation.Result) void {
    const storage = &batch.storage[index.toIndex()];
    const next = storage.submission.node.next;
    if (prev == .none) {
        batch.submitted.head = next;
    } else {
        batch.storage[prev.toIndex()].submission.node.next = next;
    }
    if (next == .none) batch.submitted.tail = prev;
    storage.* = .{ .completion = .{ .node = .{ .next = .none }, .result = result } };
    batch.completed = .{ .head = index, .tail = index };
}

fn batchAwaitConcurrent(userdata: ?*anyopaque, batch: *StdIo.Batch, timeout: StdIo.Timeout) StdIo.Batch.AwaitConcurrentError!void {
    if (batch.completed.head != .none or batch.submitted.head == .none) return;
    const self = from(userdata);
    var events: [2]firmware.Event = undefined;
    var event_count: usize = 1;
    const boot = firmware.system_table.boot_services orelse return error.ConcurrencyUnavailable;
    defer if (event_count == 2) boot.closeEvent(events[1]) catch {};

    while (true) {
        var prev: Operation.OptionalIndex = .none;
        var index = batch.submitted.head;
        while (index != .none) {
            const submission = batch.storage[index.toIndex()].submission;
            var op = submission.operation;
            const blocking_read = op == .file_read_streaming and !op.file_read_streaming.file.flags.nonblocking;
            if (blocking_read) op.file_read_streaming.file.flags.nonblocking = true;
            const result = try operate(userdata, op);
            const would_block = blocking_read and blk: {
                _ = result.file_read_streaming catch |err| break :blk err == error.WouldBlock;
                break :blk false;
            };
            if (!would_block) {
                complete(batch, index, prev, result);
                return;
            }
            prev = index;
            index = submission.node.next;
        }

        const input = firmware.system_table.con_in orelse return error.ConcurrencyUnavailable;
        events[0] = input.wait_for_key;
        if (event_count == 1) {
            if (self.timeoutTicks(timeout) catch return error.ConcurrencyUnavailable) |ticks| {
                if (ticks == 0) return error.Timeout;
                events[1] = createTimer(boot, ticks) catch return error.ConcurrencyUnavailable;
                event_count = 2;
            }
        }
        const ready = boot.waitForEvent(events[0..event_count]) catch return error.ConcurrencyUnavailable;
        if (ready[1] == 1) return error.Timeout;
    }
}

fn batchCancel(_: ?*anyopaque, _: *StdIo.Batch) void {}

fn swapCancelProtection(userdata: ?*anyopaque, new: StdIo.CancelProtection) StdIo.CancelProtection {
    const self = from(userdata);
    const old = self.cancel_protection;
    self.cancel_protection = new;
    return old;
}

fn checkCancel(_: ?*anyopaque) StdIo.Cancelable!void {}
fn recancel(_: ?*anyopaque) void {}

const FutexWaiter = struct {
    ptr: *const u32,
    event: firmware.Event,
};

fn futexWait(userdata: ?*anyopaque, ptr: *const u32, expected: u32, timeout: StdIo.Timeout) StdIo.Cancelable!void {
    const self = from(userdata);
    if (@atomicLoad(u32, ptr, .monotonic) != expected) return;
    const boot = firmware.system_table.boot_services orelse return;
    const ticks = self.timeoutTicks(timeout) catch return;
    if (ticks == 0) return;
    // WaitForEvent requires application TPL. The single application thread
    // can have one waiter, which a firmware notification callback can signal.
    const event = if (ticks) |delay| createTimer(boot, delay) catch return else boot.createEvent(.{}, .{}) catch return;
    defer boot.closeEvent(event) catch {};
    const waiter: FutexWaiter = .{ .ptr = ptr, .event = event };
    @atomicStore(?*const FutexWaiter, &self.futex_waiter, &waiter, .release);
    defer @atomicStore(?*const FutexWaiter, &self.futex_waiter, null, .release);
    if (@atomicLoad(u32, ptr, .monotonic) != expected) return;
    _ = boot.waitForEvent(&.{event}) catch return;
}

fn futexWaitUncancelable(userdata: ?*anyopaque, ptr: *const u32, expected: u32) void {
    futexWait(userdata, ptr, expected, .none) catch unreachable;
}

fn futexWake(userdata: ?*anyopaque, ptr: *const u32, max_waiters: u32) void {
    if (max_waiters == 0) return;
    const self = from(userdata);
    const waiter = @atomicLoad(?*const FutexWaiter, &self.futex_waiter, .acquire) orelse return;
    if (waiter.ptr != ptr) return;
    const boot = firmware.system_table.boot_services orelse return;
    boot.signalEvent(waiter.event) catch {};
}
fn close(_: ?*anyopaque, _: []const File) void {}
fn sync(_: ?*anyopaque, _: File) File.SyncError!void {}

fn readPositional(_: ?*anyopaque, _: File, _: []const []u8, _: u64) File.ReadPositionalError!usize {
    return error.Unseekable;
}

fn writePositional(_: ?*anyopaque, _: File, _: []const u8, _: []const []const u8, _: usize, _: u64) File.WritePositionalError!usize {
    return error.Unseekable;
}

fn isTty(_: ?*anyopaque, _: File) StdIo.Cancelable!bool {
    return firmware.system_table.con_in != null or firmware.system_table.con_out != null;
}

fn supportsAnsiEscapeCodes(_: ?*anyopaque, _: File) StdIo.Cancelable!bool {
    return false;
}

fn enableAnsiEscapeCodes(_: ?*anyopaque, _: File) File.EnableAnsiEscapeCodesError!void {
    return error.NotTerminalDevice;
}

fn lockStderr(userdata: ?*anyopaque, mode: ?StdIo.Terminal.Mode) StdIo.Cancelable!StdIo.LockedStderr {
    const self = from(userdata);
    if (self.stderr_depth == 0) self.stderr_writer = console().writerStreaming(self.io(), &.{});
    self.stderr_depth += 1;
    return .{ .file_writer = &self.stderr_writer, .terminal_mode = mode orelse .no_color };
}

fn tryLockStderr(userdata: ?*anyopaque, mode: ?StdIo.Terminal.Mode) StdIo.Cancelable!?StdIo.LockedStderr {
    return try lockStderr(userdata, mode);
}

fn unlockStderr(userdata: ?*anyopaque) void {
    const self = from(userdata);
    const writer = &self.stderr_writer;
    if (writer.err == null) writer.interface.flush() catch {};
    writer.err = null;
    writer.interface.end = 0;
    writer.interface.buffer = &.{};
    self.stderr_depth -= 1;
}

fn randomSecure(_: ?*anyopaque, buffer: []u8) StdIo.RandomSecureError!void {
    if (buffer.len == 0) return;
    const boot = firmware.system_table.boot_services orelse return error.EntropyUnavailable;
    const rng = (boot.locateProtocol(firmware.protocol.Rng, null) catch return error.EntropyUnavailable) orelse
        return error.EntropyUnavailable;
    rng.getRNG(null, buffer) catch return error.EntropyUnavailable;
}

fn random(userdata: ?*anyopaque, buffer: []u8) void {
    randomSecure(userdata, buffer) catch StdIo.noRandom(userdata, buffer);
}

fn leapYearsBefore(year: i64) i64 {
    const last = year - 1;
    return @divFloor(last, 4) - @divFloor(last, 100) + @divFloor(last, 400);
}

fn wallTime(time: firmware.Time) StdIo.Timestamp {
    const year: i64 = time.year;
    var days = (year - 1970) * 365 + leapYearsBefore(year) - leapYearsBefore(1970);
    for (1..time.month) |month| {
        days += std.time.epoch.getDaysInMonth(time.year, @fromBackingInt(@intCast(month)));
    }
    days += @as(i64, time.day) - 1;
    const zone: i64 = if (time.timezone == firmware.Time.unspecified_timezone) 0 else time.timezone;
    // EFI defines LocalTime = UTC - TimeZone.
    const seconds = days * std.time.s_per_day + @as(i64, time.hour) * std.time.s_per_hour +
        (@as(i64, time.minute) + zone) * std.time.s_per_min + time.second;
    return .fromNanoseconds(@as(i96, seconds) * std.time.ns_per_s + time.nanosecond);
}

fn now(_: ?*anyopaque, clock: StdIo.Clock) StdIo.Timestamp {
    if (clock != .real) return .zero;
    const result = firmware.system_table.runtime_services.getTime() catch return .zero;
    return wallTime(result[0]);
}

fn clockResolution(_: ?*anyopaque, clock: StdIo.Clock) StdIo.Clock.ResolutionError!StdIo.Duration {
    if (clock != .real) return error.ClockUnavailable;
    const result = firmware.system_table.runtime_services.getTime() catch return error.ClockUnavailable;
    const capabilities = result[1];
    if (capabilities.resolution == 0) return error.ClockUnavailable;
    return .fromNanoseconds(std.math.divCeil(u64, std.time.ns_per_s, capabilities.resolution) catch unreachable);
}

fn timeoutTicks(self: *Io, timeout: StdIo.Timeout) error{ClockUnavailable}!?u64 {
    if (timeout == .deadline) {
        if (timeout.deadline.clock != .real) return error.ClockUnavailable;
        const rtc = firmware.system_table.runtime_services.getTime() catch return error.ClockUnavailable;
        const ns = wallTime(rtc[0]).durationTo(timeout.deadline.raw).nanoseconds;
        return ticksFromNs(ns);
    }
    const duration = timeout.toDurationFromNow(self.io()) orelse return null;
    return ticksFromNs(duration.raw.nanoseconds);
}

fn ticksFromNs(ns: i96) u64 {
    if (ns <= 0) return 0;
    return @intCast(@min(@divTrunc(ns - 1, 100) + 1, std.math.maxInt(u64)));
}

fn createTimer(boot: *firmware.tables.BootServices, ticks: u64) !firmware.Event {
    const event = try boot.createEvent(.{ .timer = true }, .{});
    errdefer boot.closeEvent(event) catch {};
    try boot.setTimer(event, .relative, ticks);
    return event;
}

fn sleep(userdata: ?*anyopaque, timeout: StdIo.Timeout) StdIo.Cancelable!void {
    const boot = firmware.system_table.boot_services orelse return;
    const ticks = from(userdata).timeoutTicks(timeout) catch return;
    if (ticks == 0) return;
    const event = if (ticks) |delay| createTimer(boot, delay) catch {
        const us = (delay - 1) / 10 + 1;
        boot.stall(@intCast(@min(us, std.math.maxInt(usize)))) catch {};
        return;
    } else boot.createEvent(.{}, .{}) catch return;
    defer boot.closeEvent(event) catch {};
    _ = boot.waitForEvent(&.{event}) catch return;
}

fn executablePath(_: ?*anyopaque, buffer: []u8) std.process.ExecutablePathError!usize {
    const boot = firmware.system_table.boot_services orelse return error.OperationUnsupported;
    const image = (boot.handleProtocol(firmware.protocol.LoadedImage, firmware.handle) catch
        return error.Unexpected) orelse return error.OperationUnsupported;
    // Firmware can omit FilePath for an image loaded from a memory buffer.
    const file_path: *const ?*const firmware.protocol.DevicePath = @ptrCast(&image.file_path);
    var current = file_path.*;
    var len: usize = 0;
    while (current) |node| : (current = node.next()) {
        const header_size = @sizeOf(firmware.protocol.DevicePath);
        if (node.length < header_size) return error.BadPathName;
        if (node.type == .end) break;
        if (node.type != .media or node.subtype != @backingInt(firmware.DevicePath.Media.Subtype.file_path)) continue;
        const bytes: [*]const u8 = @ptrCast(node);
        const payload = bytes[header_size..node.length];
        if (payload.len < 2 or payload.len % 2 != 0 or !std.mem.eql(u8, payload[payload.len - 2 ..], &.{ 0, 0 })) {
            return error.BadPathName;
        }
        var path: std.unicode.Utf16LeIterator = .{ .bytes = payload[0 .. payload.len - 2], .i = 0 };
        var first = true;
        while (path.nextCodepoint() catch return error.BadPathName) |cp| {
            if (cp == 0) return error.BadPathName;
            const separator = cp == '\\' or cp == '/';
            if (first and !separator and (len == 0 or buffer[len - 1] != '/')) {
                if (len == buffer.len) return error.NameTooLong;
                buffer[len] = '/';
                len += 1;
            }
            first = false;
            var utf8: [4]u8 = undefined;
            const count = std.unicode.utf8Encode(if (separator) '/' else cp, &utf8) catch unreachable;
            if (buffer.len - len < count) return error.NameTooLong;
            @memcpy(buffer[len..][0..count], utf8[0..count]);
            len += count;
        }
    }
    if (len == 0) return error.OperationUnsupported;
    return len;
}

const vtable: StdIo.VTable = blk: {
    var table = StdIo.failing.vtable.*;
    table.operate = operate;
    table.batchAwaitAsync = batchAwaitAsync;
    table.batchAwaitConcurrent = batchAwaitConcurrent;
    table.batchCancel = batchCancel;
    table.swapCancelProtection = swapCancelProtection;
    table.checkCancel = checkCancel;
    table.recancel = recancel;
    table.futexWait = futexWait;
    table.futexWaitUncancelable = futexWaitUncancelable;
    table.futexWake = futexWake;
    table.fileClose = close;
    table.fileReadPositional = readPositional;
    table.fileWritePositional = writePositional;
    table.fileSync = sync;
    table.fileIsTty = isTty;
    table.fileSupportsAnsiEscapeCodes = supportsAnsiEscapeCodes;
    table.fileEnableAnsiEscapeCodes = enableAnsiEscapeCodes;
    table.lockStderr = lockStderr;
    table.tryLockStderr = tryLockStderr;
    table.unlockStderr = unlockStderr;
    table.processExecutablePath = executablePath;
    table.random = random;
    table.randomSecure = randomSecure;
    table.now = now;
    table.clockResolution = clockResolution;
    table.sleep = sleep;
    break :blk table;
};
