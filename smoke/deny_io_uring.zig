//! Runs a command with io_uring denied, as a container runtime's default
//! seccomp profile denies it (#536): install the filter, then become the
//! command. A filter outlives `execve` and cannot be taken off, which is
//! why this is a process of its own: installed in the harness, it would
//! hold for every proxy the harness starts afterwards.
//!
//! Linux only, as seccomp and io_uring are, so build.zig builds it for no
//! other target and the harness skips the leg without it.

const std = @import("std");

const linux = std.os.linux;
const assert = std.debug.assert;

/// One classic BPF instruction (`struct sock_filter`, linux/filter.h).
const Instruction = extern struct {
    code: u16,
    jump_true: u8 = 0,
    jump_false: u8 = 0,
    operand: u32,
};

/// `struct sock_fprog`.
const Program = extern struct {
    len: u16,
    filter: [*]const Instruction,
};

/// The three instructions the filter needs, spelled as linux/bpf_common.h
/// composes them.
const load_word_absolute: u16 = linux.BPF.LD | linux.BPF.W | linux.BPF.ABS;
const jump_if_equal: u16 = linux.BPF.JMP | linux.BPF.JEQ | linux.BPF.K;
const return_constant: u16 = linux.BPF.RET | linux.BPF.K;

/// What Docker and containerd answer a syscall their profile leaves out.
const denied: u32 = linux.SECCOMP.RET.ERRNO | @as(u32, @backingInt(linux.E.PERM));

/// The three io_uring syscalls answer `EPERM`, and every other runs. No
/// architecture check: the command is this program's own, not a hostile
/// one that would switch to another to evade it.
const filter = [_]Instruction{
    .{ .code = load_word_absolute, .operand = @offsetOf(linux.SECCOMP.data, "nr") },
    .{ .code = jump_if_equal, .operand = number(.io_uring_setup), .jump_true = 3 },
    .{ .code = jump_if_equal, .operand = number(.io_uring_enter), .jump_true = 2 },
    .{ .code = jump_if_equal, .operand = number(.io_uring_register), .jump_true = 1 },
    .{ .code = return_constant, .operand = linux.SECCOMP.RET.ALLOW },
    .{ .code = return_constant, .operand = denied },
};

/// A syscall's number as the filter compares it: `seccomp_data.nr` is 32
/// bits on every architecture.
fn number(comptime syscall: linux.SYS) u32 {
    return @intCast(@backingInt(syscall));
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 2) {
        std.debug.print("usage: zoxy-smoke-deny-io-uring command [arguments]\n", .{});
        return error.InvalidArguments;
    }
    try denyIoUring();
    const command = try init.arena.allocator().alloc([]const u8, args.len - 1);
    for (command, args[1..]) |*argument, given| argument.* = given;
    return std.process.replace(init.io, .{ .argv = command });
}

fn denyIoUring() !void {
    comptime assert(filter.len == 6);
    // What lets a process without CAP_SYS_ADMIN install a filter.
    const no_new_privileges: i32 = @backingInt(linux.PR.SET_NO_NEW_PRIVS);
    if (linux.errno(linux.prctl(no_new_privileges, 1, 0, 0, 0)) != .SUCCESS) return error.NoNewPrivilegesRefused;
    const program: Program = .{ .len = filter.len, .filter = &filter };
    const installed = linux.seccomp(linux.SECCOMP.SET_MODE_FILTER, 0, &program);
    if (linux.errno(installed) != .SUCCESS) return error.SeccompRefused;
    // The premise of the leg, asked of the kernel: a ring is refused now,
    // before its arguments are looked at. An error rather than an assert,
    // so it is asked in every build mode.
    const refused = linux.syscall2(.io_uring_setup, 1, 0);
    if (linux.errno(refused) != .PERM) return error.IoUringStillAllowed;
}
