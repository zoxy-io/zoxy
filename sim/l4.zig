//! The L4 population of the deterministic-simulation gate (§9): a
//! scripted echo client with a seed-derived token, generic over the Io
//! backend and shaped like its L7 sibling (`prepare`, `begin`,
//! `cancelIfStuck`, `closeIfOpen`, an `on_ended` hook, a verify-time
//! oracle). Integrity invariant: every byte received must be a prefix of
//! the token sent — the proxy may cut a stream short, but it must never
//! corrupt or reorder it.
//!
//! A client may open with a scripted prefix ahead of the token — the
//! PROXY protocol header a `proxy_protocol` listener requires (#142).
//! The prefix is never part of the echo expectation: a proxy that
//! relayed header bytes to the origin fails the integrity oracle as an
//! overrun or corruption, with no #142-specific check needed.

const std = @import("std");

const zoxy = @import("zoxy");

const Io = zoxy.Io;

const assert = std.debug.assert;

/// Room for the longest token a client sends: random bytes, or a #298
/// ClientHello naming the longest of the harness's names.
pub const token_bytes_max: u8 = 128;
/// A random token's length at most: what every seed drew before hellos.
pub const random_token_bytes_max: u8 = 48;

comptime {
    assert(random_token_bytes_max <= token_bytes_max);
}
/// Fits every header shape the harness scripts (#142): the longest is a
/// v2 INET6 header at 52 bytes; a v1 line is at most 50 (TCP6), and v2 LOCAL
/// and INET are 16 and 28.
pub const prefix_bytes_max: u8 = 64;

/// A minimal ClientHello in one record (RFC 8446 §4.1.2), naming `name` in
/// `server_name` (RFC 6066 §3) or naming nothing: what a #298 listener
/// peeks at to choose a route. A hello naming nothing takes, by `salt`'s
/// parity, both shapes one does in the field: no extensions at all (TLS
/// 1.2's), or a block of them without `server_name` (a TLS 1.3 client's,
/// `supported_versions` in it). `salt` fills the random, so two clients'
/// hellos — and so their echoes — never coincide.
pub fn clientHello(out: *[token_bytes_max]u8, name: ?[]const u8, salt: u8) []const u8 {
    const record_header_bytes: usize = 5;
    const handshake_header_bytes: usize = 4;
    var len: usize = record_header_bytes + handshake_header_bytes;
    const body_start = len;
    // legacy_version, random, empty legacy_session_id, one cipher suite
    // (TLS_AES_128_GCM_SHA256), and the null compression method.
    append(out, &len, &.{ 0x03, 0x03 });
    @memset(out[len..][0..32], salt);
    len += 32;
    append(out, &len, &.{ 0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00 });
    if (name == null and salt % 2 == 0) {
        // supported_versions, offering TLS 1.3 alone.
        appendInt(out, &len, 7);
        append(out, &len, &.{ 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04 });
    }
    if (name) |host| {
        assert(host.len >= 1);
        assert(host.len <= 64);
        const entry_bytes: u16 = @intCast(3 + host.len);
        const list_bytes: u16 = entry_bytes;
        const extension_bytes: u16 = 2 + list_bytes;
        appendInt(out, &len, 4 + extension_bytes); // The extensions block.
        appendInt(out, &len, 0x0000); // server_name.
        appendInt(out, &len, extension_bytes);
        appendInt(out, &len, list_bytes);
        append(out, &len, &.{0x00}); // host_name.
        appendInt(out, &len, @intCast(host.len));
        append(out, &len, host);
    }
    const body_bytes = len - body_start;
    out[0..5].* = .{ 0x16, 0x03, 0x01, 0, 0 };
    std.mem.writeInt(u16, out[3..5], @intCast(len - record_header_bytes), .big);
    out[5] = 0x01; // client_hello.
    std.mem.writeInt(u24, out[6..9], @intCast(body_bytes), .big);
    assert(len <= token_bytes_max);
    return out[0..len];
}

fn append(out: *[token_bytes_max]u8, len: *usize, bytes: []const u8) void {
    assert(len.* + bytes.len <= token_bytes_max);
    @memcpy(out[len.*..][0..bytes.len], bytes);
    len.* += bytes.len;
}

fn appendInt(out: *[token_bytes_max]u8, len: *usize, value: u16) void {
    assert(len.* + 2 <= token_bytes_max);
    std.mem.writeInt(u16, out[len.*..][0..2], value, .big);
    len.* += 2;
}

/// A verify-time verdict over everything the client received.
pub const ClientError = error{
    /// A byte arrived after the full token had already been echoed.
    EchoOverrun,
    /// The echoed bytes diverged from the token's prefix.
    EchoCorrupted,
};

/// Sends the token, FINs after the full echo, and treats any terminal
/// recv as the end; silent clients connect and wait to be reaped.
pub fn Client(comptime IoType: type) type {
    return struct {
        io: *IoType = undefined,
        address: std.Io.net.IpAddress = undefined,
        on_ended: ?*const fn (?*anyopaque) void = null,
        context: ?*anyopaque = null,
        connect_completion: IoType.Completion = .{},
        connect_cancel_completion: IoType.Completion = .{},
        recv_completion: IoType.Completion = .{},
        send_completion: IoType.Completion = .{},
        token: [token_bytes_max]u8 = undefined,
        token_len: u8 = 0,
        /// Sent ahead of the token — a PROXY protocol header (#142) for
        /// `proxy_protocol` scenarios; empty for everyone else.
        prefix: [prefix_bytes_max]u8 = undefined,
        prefix_len: u8 = 0,
        prefix_sent: u8 = 0,
        receive_buffer: [token_bytes_max]u8 = undefined,
        /// Once the echo is complete, the recv waiting on the FIN lands
        /// here; any byte that arrives is an integrity violation.
        overrun_scratch: [1]u8 = undefined,
        overrun: bool = false,
        socket: IoType.Socket = undefined,
        silent: bool = false,
        connected: bool = false,
        /// This client's own address — the peer zoxy observes — captured
        /// at connect for the harness's #142 send-identity oracle.
        observed_address: ?std.Io.net.IpAddress = null,
        connect_settled: bool = false,
        cancel_requested: bool = false,
        fin_sent: bool = false,
        closed: bool = false,
        ended: bool = false,
        send_pending: bool = false,
        recv_terminal: bool = false,
        sent_len: u32 = 0,
        received_len: u32 = 0,

        const Self = @This();

        pub fn prepare(
            client: *Self,
            io: *IoType,
            address: std.Io.net.IpAddress,
            token: []const u8,
            prefix: []const u8,
            silent: bool,
        ) void {
            assert(token.len >= 1);
            assert(token.len <= token_bytes_max);
            assert(prefix.len <= prefix_bytes_max);
            client.io = io;
            client.address = address;
            client.silent = silent;
            @memcpy(client.token[0..token.len], token);
            client.token_len = @intCast(token.len);
            @memcpy(client.prefix[0..prefix.len], prefix);
            client.prefix_len = @intCast(prefix.len);
        }

        pub fn begin(client: *Self) void {
            assert(client.token_len >= 1);
            client.io.connect(
                &.{ .ip = client.address },
                &client.connect_completion,
                Self,
                client,
                onConnect,
            );
        }

        fn onConnect(client: *Self, result: Io.ConnectError!IoType.Socket) void {
            client.connect_settled = true;
            client.socket = result catch {
                client.end();
                return;
            };
            client.connected = true;
            client.observed_address = client.io.localAddress(client.socket);
            client.armRecv();
            if (!client.silent) {
                client.armSend();
            }
        }

        fn armSend(client: *Self) void {
            assert(!client.send_pending);
            client.send_pending = true;
            // The prefix goes first, then the token — two cursors, one
            // send in flight, resumed from whichever is still short.
            const bytes = if (client.prefix_sent < client.prefix_len)
                client.prefix[client.prefix_sent..client.prefix_len]
            else blk: {
                assert(client.sent_len < client.token_len);
                break :blk client.token[client.sent_len..client.token_len];
            };
            client.io.send(
                client.socket,
                bytes,
                &client.send_completion,
                Self,
                client,
                onSend,
            );
        }

        fn onSend(client: *Self, result: Io.SendError!u32) void {
            assert(client.send_pending);
            client.send_pending = false;
            const sent = result catch {
                client.settleIfTerminal();
                return;
            };
            if (client.prefix_sent < client.prefix_len) {
                // A send never spans the cursor seam: it was armed on the
                // prefix alone, so the credit is the prefix's.
                client.prefix_sent += @intCast(sent);
                assert(client.prefix_sent <= client.prefix_len);
            } else {
                client.sent_len += sent;
                assert(client.sent_len <= client.token_len);
            }
            if (client.recv_terminal) {
                client.settleIfTerminal();
            } else if (client.prefix_sent < client.prefix_len or
                client.sent_len < client.token_len)
            {
                client.armSend();
            }
        }

        fn armRecv(client: *Self) void {
            const buffer = if (client.received_len == client.token_len)
                &client.overrun_scratch
            else
                client.receive_buffer[client.received_len..client.token_len];
            client.io.recv(
                client.socket,
                buffer,
                &client.recv_completion,
                Self,
                client,
                onRecv,
            );
        }

        fn onRecv(client: *Self, result: Io.RecvError!u32) void {
            const received = result catch {
                // The §5 rule applies to the harness too: the socket may
                // only close once the concurrent send op has also settled.
                client.recv_terminal = true;
                client.settleIfTerminal();
                return;
            };
            assert(received >= 1);
            if (client.received_len == client.token_len) {
                client.overrun = true;
            } else {
                client.received_len += received;
                assert(client.received_len <= client.token_len);
                if (client.received_len == client.token_len) {
                    if (!client.fin_sent) {
                        client.fin_sent = true;
                        client.io.shutdown(client.socket, .write);
                    }
                }
            }
            client.armRecv();
        }

        /// Scenario end: a connect the adversary black-holed must still be
        /// reaped — the same seam op the proxy itself relies on (§5).
        pub fn cancelIfStuck(client: *Self) void {
            if (client.connect_settled or client.cancel_requested) return;
            client.cancel_requested = true;
            client.io.connectCancel(
                &client.connect_completion,
                &client.connect_cancel_completion,
                Self,
                client,
                onConnectCanceled,
            );
        }

        fn onConnectCanceled(client: *Self) void {
            if (!client.connect_settled) {
                client.connect_settled = true;
                client.end();
            }
        }

        fn settleIfTerminal(client: *Self) void {
            assert(client.recv_terminal or !client.send_pending);
            if (client.recv_terminal and !client.send_pending) {
                client.closeIfOpen();
                client.end();
            }
        }

        pub fn closeIfOpen(client: *Self) void {
            if (client.connected and !client.closed) {
                client.closed = true;
                client.io.closeAbandoning(client.socket);
            }
        }

        fn end(client: *Self) void {
            if (client.ended) return;
            client.ended = true;
            if (client.on_ended) |ended| {
                ended(client.context);
            }
        }

        pub fn verifyIntegrity(client: *const Self) ClientError!void {
            if (client.overrun) return ClientError.EchoOverrun;
            assert(client.received_len <= client.token_len);
            if (!std.mem.eql(
                u8,
                client.receive_buffer[0..client.received_len],
                client.token[0..client.received_len],
            )) {
                return ClientError.EchoCorrupted;
            }
        }
    };
}
