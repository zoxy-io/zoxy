//! The backend zoxy's tests and its simulation harness run (DESIGN.md §9):
//! `ZevIo` over zev's deterministic simulator, the production adapter
//! itself, so what the sim exercises is what ships (#509). Build one with
//! `initSim`; the process is the simulated twin (`sim_process.zig`).

const zev = @import("zev");

pub const Io = @import("zev_io.zig").ZevIoOver(zev.Simulator);
/// The simulator's faults, for a test to name without importing zev,
/// which only `src/io/` may.
pub const Faults = zev.Simulator.Faults;

/// What a path holds over a run, for `simProcess().files` (#538).
pub const ScriptedFile = @import("sim_process.zig").ScriptedFile;

/// Transfers cut short half the time, at a uniform length: SimIo's
/// `partial_io`, which cut half of them short (a quarter to one byte).
pub const short_transfers: Faults = blk: {
    var faults = Faults.none;
    faults.partial_ppm = 500_000;
    break :blk faults;
};

/// `short_transfers`, with every completion delayed by up to `delay_ns_max`:
/// the retired SimIo's `connect_delay_ns_max`, though zev's delay is every op's, not
/// only a dial's.
pub fn shortAndDelayed(delay_ns_max: u64) Faults {
    var faults = short_transfers;
    faults.delay_ns_max = delay_ns_max;
    return faults;
}
