//! The wire both `Session` tests speak (`session_test.zig` as a server,
//! `client_session_test.zig` as a client): frames rendered by zoxy-io/h2's
//! own renderer, field blocks from a real HPACK encoder, and a reader that
//! parses what the session sent back with the same codec. One copy, so the
//! two roles are tested against the same reading of the wire.

const std = @import("std");
const h2 = @import("h2");

const Session = @import("Session.zig");

const frame = h2.frame;
const hpack = h2.hpack;
const testing = std.testing;
const assert = std.debug.assert;

/// What the session sent, read back a frame at a time.
pub const FrameReader = struct {
    bytes: []const u8,
    offset: usize = 0,

    pub const Frame = struct { header: frame.Header, payload: frame.Payload };

    pub fn next(reader: *FrameReader) ?Frame {
        if (reader.offset == reader.bytes.len) return null;
        const header = frame.Header.parse(reader.bytes[reader.offset..]) catch unreachable;
        const start = reader.offset + frame.Header.octets;
        const payload_bytes = reader.bytes[start..][0..header.length];
        reader.offset = start + header.length;
        return .{ .header = header, .payload = frame.payload.parse(header, payload_bytes) catch unreachable };
    }

    /// The next frame, skipping SETTINGS ACKs — which every test's opening
    /// earns and none is about.
    pub fn nextSkippingAcks(reader: *FrameReader) ?Frame {
        var passes: u32 = 0;
        while (reader.next()) |one| : (passes += 1) {
            assert(passes < 64);
            if (one.header.frame_type == .settings) continue;
            return one;
        }
        return null;
    }

    /// The last frame sent, of any type.
    pub fn last(reader: *FrameReader) ?Frame {
        var found: ?Frame = null;
        var passes: u32 = 0;
        while (reader.next()) |one| : (passes += 1) {
            assert(passes < 1024);
            found = one;
        }
        return found;
    }
};

/// The octets a test feeds the session.
pub const Wire = std.ArrayList(u8);

/// One rendered frame, appended to `out`.
pub fn put(out: *Wire, payload: frame.Payload, stream: u31, flags: u8) void {
    var buffer: [Session.frame_bytes_max]u8 = undefined;
    const written = frame.payload.render(&payload, stream, flags, &buffer) catch unreachable;
    out.appendSlice(testing.allocator, buffer[0..written]) catch unreachable;
}

/// A frame the renderer would refuse to write: what a malformed peer sends.
pub fn putRaw(out: *Wire, frame_type: u8, flags: u8, stream: u31, payload: []const u8) void {
    const length: u32 = @intCast(payload.len);
    var header: [frame.Header.octets]u8 = undefined;
    header[0] = @intCast(length >> 16);
    header[1] = @intCast((length >> 8) & 0xff);
    header[2] = @intCast(length & 0xff);
    header[3] = frame_type;
    header[4] = flags;
    std.mem.writeInt(u32, header[5..9], stream, .big);
    out.appendSlice(testing.allocator, &header) catch unreachable;
    out.appendSlice(testing.allocator, payload) catch unreachable;
}

pub fn putHeaders(out: *Wire, stream: u31, block: []const u8, end_stream: bool) void {
    const flags = frame.Flag.end_headers.bit() | if (end_stream) frame.Flag.end_stream.bit() else 0;
    put(out, .{ .headers = .{ .priority = null, .fragment = block, .padding = null } }, stream, flags);
}

pub fn putData(out: *Wire, stream: u31, bytes: []const u8, end_stream: bool) void {
    const flags: u8 = if (end_stream) frame.Flag.end_stream.bit() else 0;
    put(out, .{ .data = .{ .data = bytes, .padding = null } }, stream, flags);
}

/// Field blocks from a dynamic-table encoder the test keeps — so one test
/// can make blocks that lean on the ones before them.
pub const Blocks = struct {
    storage: hpack.Encoder.Storage(Session.header_table_size) = .{},
    encoder: hpack.Encoder = undefined,
    buffer: [1024]u8 = undefined,

    pub fn init(blocks: *Blocks) void {
        blocks.storage = .{};
        blocks.encoder = blocks.storage.encoder(.dynamic);
    }

    pub fn encode(blocks: *Blocks, fields: []const hpack.Field) []const u8 {
        const encoded = blocks.encoder.encode(&blocks.buffer, fields);
        assert(encoded.fields == fields.len);
        return blocks.buffer[0..encoded.written];
    }
};
