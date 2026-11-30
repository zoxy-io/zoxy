//! CPU-affinity helpers shared by the bench harnesses (DESIGN.md §9):
//! dedicate one core to the process under test and pin the load
//! generator and origin to the other cores of its type, so the latency
//! bands and the hardware PMU measure the proxy — not contention with the
//! generator, nor which kind of core the generator landed on — and match
//! zoxy's one-loop-per-core deployment (§3). Pure Zig, Linux-only; every
//! entry point is a no-op on other targets so the harnesses still build
//! and run (unpinned) on a macOS dev box.

const builtin = @import("builtin");
const std = @import("std");
const Io = std.Io;
const linux = std.os.linux;

const assert = std.debug.assert;

pub const CpuSet = linux.cpu_set_t;
const cpu_bits = @bitSizeOf(usize);
const cpu_set_words = @typeInfo(CpuSet).array.len;
const cpu_count: u16 = cpu_set_words * cpu_bits;

/// The kernel's hybrid PMU lists: the P-cores and the E-cores. Absent on
/// a part that is not hybrid, and on older kernels.
const p_core_list = "/sys/devices/cpu_core/cpus";
const e_core_list = "/sys/devices/cpu_atom/cpus";

/// Choose the dedicated core (`override`, else the last P-core, else the
/// last cpu), pin the calling process to the other cores of that core's
/// type (every other core on a part that is not hybrid) so its threads
/// and any children it spawns inherit that mask, and return the
/// dedicated core. Null on non-Linux: the caller runs unpinned. Pin
/// children onto the returned core with `pinChildTo`.
///
/// One core type, not every other core: given both, the scheduler put
/// the load and origin on P-cores in one run and LP E-cores in the next,
/// and the same binary's bands came out two-level (zoxy-io/zev#2: zoxy
/// L4's p90 at 28 µs or at 55 µs, the direct control's p99 anywhere in
/// 34–992 µs).
pub fn dedicate(io: Io, override: ?u16) ?u16 {
    if (comptime builtin.os.tag != .linux) {
        return null;
    }
    var universe = cpuZero();
    _ = linux.sched_getaffinity(0, @sizeOf(CpuSet), &universe);
    const p_cores = readCpuList(io, p_core_list);
    const cpu = override orelse lastCpu(&p_cores) orelse lastCpu(&universe) orelse 0;
    assert(cpu < cpu_count);
    var others = universe;
    cpuClear(&others, cpu);
    const own_type = coreTypeOf(io, cpu, &p_cores);
    var same_type = others;
    for (&same_type, own_type) |*word, type_word| word.* &= type_word;
    assert(!cpuIsSet(&same_type, cpu));
    // A type with no other core in reach (one P-core, or a taskset that
    // leaves none) keeps every other core: a mixed placement is noisier,
    // the load on the dedicated core would measure the wrong thing.
    if (lastCpu(&same_type) != null) others = same_type;
    assert(!cpuIsSet(&others, cpu));
    // A failed pin only makes the bench less isolated (bands noisier), it
    // never stops it running — benchmarking is best-effort, not a gate.
    linux.sched_setaffinity(0, &others) catch {};
    return cpu;
}

/// Pin a spawned child (the proxy under test) to the dedicated core.
pub fn pinChildTo(pid: std.process.Child.Id, cpu: u16) void {
    if (comptime builtin.os.tag != .linux) {
        return;
    }
    assert(cpu < cpu_count);
    var only = cpuZero();
    cpuSet(&only, cpu);
    // Best-effort like `dedicate`: a failed pin degrades isolation, not
    // correctness.
    linux.sched_setaffinity(pid, &only) catch {};
}

/// The calling process's cpus as a sysfs-style list (`"0-2"`), for the
/// harness's placement line: a band means something only next to where
/// its load ran. Empty off Linux.
pub fn ownCpus(buffer: []u8) []const u8 {
    if (comptime builtin.os.tag != .linux) {
        return "";
    }
    assert(buffer.len > 0);
    var own = cpuZero();
    _ = linux.sched_getaffinity(0, @sizeOf(CpuSet), &own);
    var writer: Io.Writer = .fixed(buffer);
    var cpu: u16 = 0;
    while (cpu < cpu_count) : (cpu += 1) {
        if (!cpuIsSet(&own, cpu)) continue;
        var high = cpu;
        while (high + 1 < cpu_count and cpuIsSet(&own, high + 1)) high += 1;
        assert(high >= cpu);
        const separator = if (writer.end == 0) "" else ",";
        // A full buffer truncates the list; the line is informational.
        if (high == cpu) {
            writer.print("{s}{d}", .{ separator, cpu }) catch break;
        } else {
            writer.print("{s}{d}-{d}", .{ separator, cpu, high }) catch break;
        }
        cpu = high;
    }
    return writer.buffered();
}

/// The cores of `cpu`'s own type, as the kernel's hybrid PMU lists split
/// them; every cpu when neither list names it, so the caller's mask
/// stands as it is.
fn coreTypeOf(io: Io, cpu: u16, p_cores: *const CpuSet) CpuSet {
    assert(cpu < cpu_count);
    if (cpuIsSet(p_cores, cpu)) return p_cores.*;
    const e_cores = readCpuList(io, e_core_list);
    if (cpuIsSet(&e_cores, cpu)) return e_cores;
    return @splat(~@as(usize, 0));
}

/// The cpus a sysfs list (`"0-3"`, `"0,2-3"`) names; empty when the file
/// is absent. The content is kernel-owned but still parsed as untrusted:
/// a segment that does not parse, or whose bounds are reversed or past
/// the set, is skipped, which can only narrow a core type, never widen
/// one.
fn readCpuList(io: Io, path: []const u8) CpuSet {
    var set = cpuZero();
    const file = Io.Dir.cwd().openFile(io, path, .{}) catch return set;
    defer file.close(io);
    var read_buffer: [256]u8 = undefined;
    var file_reader = file.reader(io, &read_buffer);
    var content: [256]u8 = undefined;
    const len = file_reader.interface.readSliceShort(&content) catch return set;
    assert(len <= content.len);
    var ranges = std.mem.splitScalar(u8, content[0..len], ',');
    while (ranges.next()) |range_raw| {
        const range = std.mem.trim(u8, range_raw, " \n\t");
        const dash = std.mem.indexOfScalar(u8, range, '-');
        const low_text = if (dash) |at| range[0..at] else range;
        const high_text = if (dash) |at| range[at + 1 ..] else range;
        const low = std.fmt.parseUnsigned(u16, low_text, 10) catch continue;
        const high = std.fmt.parseUnsigned(u16, high_text, 10) catch continue;
        if (low > high or high >= cpu_count) continue;
        var cpu = low;
        while (cpu <= high) : (cpu += 1) cpuSet(&set, cpu);
    }
    return set;
}

fn cpuZero() CpuSet {
    return @splat(0);
}

fn cpuSet(set: *CpuSet, cpu: u16) void {
    set[cpu / cpu_bits] |= @as(usize, 1) << @intCast(cpu % cpu_bits);
}

fn cpuClear(set: *CpuSet, cpu: u16) void {
    set[cpu / cpu_bits] &= ~(@as(usize, 1) << @intCast(cpu % cpu_bits));
}

fn cpuIsSet(set: *const CpuSet, cpu: u16) bool {
    return set[cpu / cpu_bits] & (@as(usize, 1) << @intCast(cpu % cpu_bits)) != 0;
}

/// The highest cpu in `set`, or null when it is empty.
fn lastCpu(set: *const CpuSet) ?u16 {
    var cpu: u16 = cpu_count;
    while (cpu > 0) {
        cpu -= 1;
        if (cpuIsSet(set, cpu)) return cpu;
    }
    return null;
}
