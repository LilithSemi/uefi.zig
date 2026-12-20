//! UEFI Shell services for applications started from a Shell 2.x environment.
//! Call before ExitBootServices.
//!
//!     const allocator = std.os.uefi.pool_allocator;
//!     var args = try uefi.shell.argsAlloc(allocator);
//!     defer args.deinit(allocator);
//!     if (try uefi.shell.getEnvAlloc(allocator, "path")) |path| {
//!         defer allocator.free(path);
//!         try uefi.writer().print("path = {s}\n", .{path});
//!     }
//!     const status = try uefi.shell.execute(allocator, "fs0:\\child.efi \"two words\"");
const std = @import("std");
const builtin = @import("builtin");
const firmware = std.os.uefi;
const BootServices = firmware.tables.BootServices;
const Allocator = std.mem.Allocator;

pub const ShellError = error{ShellUnavailable} ||
    BootServices.HandleProtocolError || BootServices.LocateProtocolError;

const Utf8InputError = Allocator.Error || error{ InvalidUtf8, EmbeddedNul };
const Utf8OutputError = std.unicode.Utf16LeToUtf8AllocError;

// Only the first two entries of EFI_SHELL_PROTOCOL are needed here.
const Protocol = extern struct {
    execute: *const fn (
        parent: *firmware.Handle,
        command_line: [*:0]const u16,
        environment: ?[*:null]const ?[*:0]const u16,
        command_status: *usize,
    ) callconv(firmware.cc) firmware.Status,
    get_env: *const fn (name: [*:0]const u16) callconv(firmware.cc) ?[*:0]const u16,

    pub const guid align(8) = firmware.Guid{
        .time_low = 0x6302d008,
        .time_mid = 0x7f9b,
        .time_high_and_version = 0x4f30,
        .clock_seq_high_and_reserved = 0x87,
        .clock_seq_low = 0xac,
        .node = .{ 0x60, 0xc9, 0xfe, 0xf5, 0xda, 0x4e },
    };
};

fn bootServices() ShellError!*BootServices {
    if (builtin.os.tag != .uefi) return error.ShellUnavailable;
    return firmware.system_table.boot_services orelse error.ShellUnavailable;
}

fn shellProtocol() ShellError!*const Protocol {
    const boot = try bootServices();
    if (try boot.handleProtocol(Protocol, firmware.handle)) |protocol| return protocol;
    return (try boot.locateProtocol(Protocol, null)) orelse error.ShellUnavailable;
}

/// Shell-owned UTF-16 arguments for the current image. The first entry, when
/// present, is the command name. The Shell has already split the command line.
pub fn argsUtf16() ShellError![]const [*:0]const u16 {
    const boot = try bootServices();
    const parameters = (try boot.handleProtocol(firmware.protocol.ShellParameters, firmware.handle)) orelse
        return error.ShellUnavailable;
    if (parameters.argc == 0) return &.{};
    return parameters.argv[0..parameters.argc];
}

pub const Arguments = struct {
    values: []const []const u8,

    pub fn deinit(self: *Arguments, allocator: Allocator) void {
        for (self.values) |arg| allocator.free(arg);
        allocator.free(self.values);
        self.* = undefined;
    }
};

/// Copy all arguments to UTF-8. Release them with Arguments.deinit.
pub fn argsAlloc(allocator: Allocator) (ShellError || Utf8OutputError)!Arguments {
    const source = try argsUtf16();
    const values = try allocator.alloc([]const u8, source.len);
    errdefer allocator.free(values);
    var initialized: usize = 0;
    errdefer for (values[0..initialized]) |arg| allocator.free(arg);
    for (source, values) |arg, *value| {
        value.* = try std.unicode.utf16LeToUtf8Alloc(allocator, std.mem.span(arg));
        initialized += 1;
    }
    return .{ .values = values };
}

/// Read a Shell environment variable. Null means the variable is absent.
/// The returned UTF-16 value is Shell-owned and may be invalidated by later
/// Shell operations. Use getEnvAlloc to retain a copy.
pub fn getEnvUtf16(name: [:0]const u16) (ShellError || error{EmbeddedNul})!?[:0]const u16 {
    if (std.mem.indexOfScalar(u16, name, 0) != null) return error.EmbeddedNul;
    const protocol = try shellProtocol();
    const value = protocol.get_env(name.ptr) orelse return null;
    return std.mem.span(value);
}

/// Copy a Shell environment variable to UTF-8. Free a non-null result with
/// the allocator passed here.
pub fn getEnvAlloc(allocator: Allocator, name: []const u8) (ShellError || Utf8InputError || Utf8OutputError)!?[]u8 {
    const wide_name = try toUtf16(allocator, name);
    defer allocator.free(wide_name);
    const value = try getEnvUtf16(wide_name) orelse return null;
    return try std.unicode.utf16LeToUtf8Alloc(allocator, value);
}

pub const ExecuteError = ShellError || firmware.Error || error{EmbeddedNul};

/// Execute a command line using the Shell's current directory and environment.
/// This waits for the command to finish and returns the raw Shell status code,
/// which may include command-specific values. Zero indicates success. Errors
/// describe failure of the Shell's Execute call itself.
pub fn executeUtf16(command_line: [:0]const u16) ExecuteError!usize {
    if (std.mem.indexOfScalar(u16, command_line, 0) != null) return error.EmbeddedNul;
    const protocol = try shellProtocol();
    var parent = firmware.handle;
    var command_status: usize = 0;
    const status = protocol.execute(&parent, command_line.ptr, null, &command_status);
    try status.err();
    if (status != .success) return error.Unexpected;
    return command_status;
}

/// UTF-8 version of executeUtf16. The Shell interprets quoting, variable
/// expansion, and redirection according to its command-line syntax.
pub fn execute(allocator: Allocator, command_line: []const u8) (ExecuteError || Utf8InputError)!usize {
    const wide_command = try toUtf16(allocator, command_line);
    defer allocator.free(wide_command);
    return executeUtf16(wide_command);
}

fn toUtf16(allocator: Allocator, text: []const u8) Utf8InputError![:0]u16 {
    if (std.mem.indexOfScalar(u8, text, 0) != null) return error.EmbeddedNul;
    return std.unicode.utf8ToUtf16LeAllocZ(allocator, text);
}
