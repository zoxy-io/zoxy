//! The contract suite (§9): one generic set of scenarios, which
//! `zev_contract_test.zig` runs on `ZevIo` over a real backend (loopback
//! through zev's io_uring, kqueue on macOS) and over zev's simulator
//! (virtual sockets, adversarial scheduling) alike. A sim that is kinder
//! than the kernel proves nothing — this file is what keeps the two
//! semantically aligned. SimIo, which ran them once, is gone (#509).
//!
//! Seam-translation coverage (issue #106, kind D) lives beside the
//! production backend, in `zev_contract_test.zig`: every named arm of the
//! errno mapping is pinned there on a real socket or has a written
//! verdict, decided per arm, never by omission.

const std = @import("std");

const Io = @import("io.zig");

const assert = std.debug.assert;

/// What the old `listeners_max` used to supply implicitly: contract tests
/// bind a handful of sockets, so a small fixed reservation covers every
/// scenario here.
pub const listeners_reserved: u32 = 8;
/// Every test ring registers a small provided-buffer group, sized so the
/// group tests can exhaust it on purpose while the rest never notice it.
pub const buffer_group_count: u32 = 2;
pub const buffer_group_bytes: u32 = 512;

pub const echo_token = "echo-contract-token-0123456789abcdef";

/// Client sends the token, server echoes it back and FINs, client sees
/// EndOfStream and closes both ends plus the listener. Every send and
/// recv loops on partial completions, so 1-byte adversarial deliveries
/// and real short writes take the same paths.
pub fn EchoScenario(comptime IoType: type) type {
    Io.assertIoInterface(IoType);

    return struct {
        io: *IoType,
        listener: IoType.Listener = undefined,
        accept_completion: IoType.Completion = .{},
        connect_completion: IoType.Completion = .{},
        client: Peer = .{},
        server: Peer = .{},
        failed: bool = false,

        const Scenario = @This();

        const Peer = struct {
            socket: IoType.Socket = undefined,
            recv_completion: IoType.Completion = .{},
            send_completion: IoType.Completion = .{},
            received: [128]u8 = undefined,
            received_len: u32 = 0,
            sent_len: u32 = 0,
            eof: bool = false,
        };

        pub fn start(scenario: *Scenario, bind_address: std.Io.net.IpAddress) !void {
            scenario.listener = try scenario.io.listen(&.{ .ip = bind_address }, null);
            scenario.io.accept(
                scenario.listener,
                &scenario.accept_completion,
                Scenario,
                scenario,
                onAccept,
            );
            scenario.io.connect(
                &.{ .ip = scenario.io.listenerAddress(scenario.listener) },
                &scenario.connect_completion,
                Scenario,
                scenario,
                onConnect,
            );
        }

        pub fn verify(scenario: *const Scenario) !void {
            try std.testing.expect(!scenario.failed);
            try std.testing.expect(scenario.client.eof);
            try std.testing.expectEqualStrings(
                echo_token,
                scenario.server.received[0..scenario.server.received_len],
            );
            try std.testing.expectEqualStrings(
                echo_token,
                scenario.client.received[0..scenario.client.received_len],
            );
        }

        fn onAccept(scenario: *Scenario, result: Io.AcceptError!IoType.Socket) void {
            scenario.server.socket = result catch return scenario.fail();
            scenario.armServerRecv();
        }

        fn onConnect(scenario: *Scenario, result: Io.ConnectError!IoType.Socket) void {
            scenario.client.socket = result catch return scenario.fail();
            scenario.armClientSend();
        }

        fn armClientSend(scenario: *Scenario) void {
            assert(scenario.client.sent_len < echo_token.len);
            scenario.io.send(
                scenario.client.socket,
                echo_token[scenario.client.sent_len..],
                &scenario.client.send_completion,
                Scenario,
                scenario,
                onClientSend,
            );
        }

        fn onClientSend(scenario: *Scenario, result: Io.SendError!u32) void {
            const n = result catch return scenario.fail();
            scenario.client.sent_len += n;
            assert(scenario.client.sent_len <= echo_token.len);
            if (scenario.client.sent_len < echo_token.len) {
                scenario.armClientSend();
            } else {
                scenario.armClientRecv();
            }
        }

        fn armServerRecv(scenario: *Scenario) void {
            scenario.io.recv(
                scenario.server.socket,
                scenario.server.received[scenario.server.received_len..],
                &scenario.server.recv_completion,
                Scenario,
                scenario,
                onServerRecv,
            );
        }

        fn onServerRecv(scenario: *Scenario, result: Io.RecvError!u32) void {
            const n = result catch return scenario.fail();
            scenario.server.received_len += n;
            assert(scenario.server.received_len <= echo_token.len);
            if (scenario.server.received_len < echo_token.len) {
                scenario.armServerRecv();
            } else {
                scenario.armServerSend();
            }
        }

        fn armServerSend(scenario: *Scenario) void {
            assert(scenario.server.sent_len < scenario.server.received_len);
            scenario.io.send(
                scenario.server.socket,
                scenario.server.received[scenario.server.sent_len..scenario.server.received_len],
                &scenario.server.send_completion,
                Scenario,
                scenario,
                onServerSend,
            );
        }

        fn onServerSend(scenario: *Scenario, result: Io.SendError!u32) void {
            const n = result catch return scenario.fail();
            scenario.server.sent_len += n;
            assert(scenario.server.sent_len <= scenario.server.received_len);
            if (scenario.server.sent_len < scenario.server.received_len) {
                scenario.armServerSend();
            } else {
                // Echo done: announce the close with a FIN (§6 half-close).
                scenario.io.shutdown(scenario.server.socket, .write);
            }
        }

        fn armClientRecv(scenario: *Scenario) void {
            scenario.io.recv(
                scenario.client.socket,
                scenario.client.received[scenario.client.received_len..],
                &scenario.client.recv_completion,
                Scenario,
                scenario,
                onClientRecv,
            );
        }

        fn onClientRecv(scenario: *Scenario, result: Io.RecvError!u32) void {
            const n = result catch |err| {
                if (err != error.EndOfStream) return scenario.fail();
                scenario.client.eof = true;
                scenario.io.closeNow(scenario.client.socket);
                scenario.io.closeNow(scenario.server.socket);
                scenario.io.listenClose(scenario.listener);
                return;
            };
            scenario.client.received_len += n;
            assert(scenario.client.received_len <= echo_token.len);
            scenario.armClientRecv();
        }

        fn fail(scenario: *Scenario) void {
            scenario.failed = true;
            scenario.io.stop();
        }
    };
}

/// The provided-buffer group contract, one story over any backend: a
/// group-recv binds a buffer only when data arrives; a mid-message
/// continuation is a classic recv into the bound buffer; exhaustion is
/// `NoBuffers` delivered as a completion; a returned buffer is selectable
/// again; and EOF consumes nothing. Driven under the simulator's adversary
/// (splitting deliveries) and over ZevIo's real loopback alike.
pub fn GroupContract(comptime IoType: type) type {
    Io.assertIoInterface(IoType);
    return struct {
        io: *IoType,
        accept_completion: IoType.Completion = .{},
        connect_completion: IoType.Completion = .{},
        op_completion: IoType.Completion = .{},
        accepted: ?IoType.Socket = null,
        connected: ?IoType.Socket = null,
        sent: ?u32 = null,
        group: ?(Io.RecvGroupError!Io.GroupRecv) = null,
        classic: ?(Io.RecvError!u32) = null,

        const Contract = @This();
        const payload = "0123456789abcdefghijklmnopqrstuvwxyz-ok!";

        fn onAccept(c: *Contract, result: Io.AcceptError!IoType.Socket) void {
            c.accepted = result catch null;
        }
        fn onConnect(c: *Contract, result: Io.ConnectError!IoType.Socket) void {
            c.connected = result catch null;
        }
        fn onSend(c: *Contract, result: Io.SendError!u32) void {
            c.sent = result catch 0;
        }
        fn onGroup(c: *Contract, result: Io.RecvGroupError!Io.GroupRecv) void {
            c.group = result;
        }
        fn onClassic(c: *Contract, result: Io.RecvError!u32) void {
            c.classic = result;
        }

        /// A connected loopback pair over `listener`, client first: both
        /// completions have delivered when this returns.
        pub fn pair(c: *Contract, listener: IoType.Listener) !struct { IoType.Socket, IoType.Socket } {
            c.accepted = null;
            c.connected = null;
            c.accept_completion = .{};
            c.connect_completion = .{};
            c.io.accept(listener, &c.accept_completion, Contract, c, onAccept);
            c.io.connect(
                &.{ .ip = c.io.listenerAddress(listener) },
                &c.connect_completion,
                Contract,
                c,
                onConnect,
            );
            try c.io.run();
            return .{
                c.connected orelse return error.ConnectNeverCompleted,
                c.accepted orelse return error.AcceptNeverCompleted,
            };
        }

        /// Send the whole payload, looping on the short writes both the
        /// adversary and a real kernel may deal.
        fn sendAll(c: *Contract, socket: IoType.Socket) !void {
            var offset: u32 = 0;
            while (offset < payload.len) {
                c.sent = null;
                c.op_completion = .{};
                c.io.send(socket, payload[offset..], &c.op_completion, Contract, c, onSend);
                try c.io.run();
                const n = c.sent orelse return error.SendNeverCompleted;
                if (n == 0) return error.SendFailed;
                offset += n;
            }
        }

        /// Group-recv the payload's first bytes, then continue with
        /// classic recvs into the bound buffer — the §5 head-read shape.
        fn recvWholePayload(c: *Contract, socket: IoType.Socket) !u16 {
            c.group = null;
            c.op_completion = .{};
            c.io.recvGroup(socket, &c.op_completion, Contract, c, onGroup);
            try c.io.run();
            const first = try (c.group orelse return error.RecvNeverCompleted);
            try std.testing.expect(first.len >= 1);
            const buffer = c.io.bufferGroupSlice(first.buffer_id);
            var total: u32 = first.len;
            while (total < payload.len) {
                c.classic = null;
                c.op_completion = .{};
                c.io.recv(socket, buffer[total..], &c.op_completion, Contract, c, onClassic);
                try c.io.run();
                total += try (c.classic orelse return error.RecvNeverCompleted);
            }
            try std.testing.expectEqualSlices(u8, payload, buffer[0..payload.len]);
            return first.buffer_id;
        }

        /// One armed group-recv, one delivery, whatever it carries.
        fn recvOnce(c: *Contract, socket: IoType.Socket) !Io.RecvGroupError!Io.GroupRecv {
            c.group = null;
            c.op_completion = .{};
            c.io.recvGroup(socket, &c.op_completion, Contract, c, onGroup);
            try c.io.run();
            return c.group orelse return error.RecvNeverCompleted;
        }
    };
}

/// The story needs a group of exactly two 512-byte buffers — what the
/// ZevIo test harness registers, over either backend.
pub fn runGroupContract(comptime IoType: type, io: *IoType) !void {
    const Contract = GroupContract(IoType);
    var c: Contract = .{ .io = io };
    const listener = try io.listen(&.{ .ip = try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0") }, null);

    // Selection, and the classic-recv continuation into the bound buffer.
    const client_a, const server_a = try c.pair(listener);
    try c.sendAll(client_a);
    const id_a = try c.recvWholePayload(server_a);

    // Second delivery binds the other buffer; the group is now empty.
    const client_b, const server_b = try c.pair(listener);
    try c.sendAll(client_b);
    const id_b = try c.recvWholePayload(server_b);
    try std.testing.expect(id_a != id_b);

    // Exhaustion: data waiting, group empty — NoBuffers as a completion.
    const client_c, const server_c = try c.pair(listener);
    try c.sendAll(client_c);
    try std.testing.expectError(error.NoBuffers, try c.recvOnce(server_c));

    // Return one buffer and the same bytes deliver into it: with exactly
    // one buffer in the group, every backend must select it.
    io.bufferGroupReturn(id_a);
    const retry = try (try c.recvOnce(server_c));
    try std.testing.expectEqual(id_a, retry.buffer_id);
    try std.testing.expect(retry.len >= 1);
    io.bufferGroupReturn(retry.buffer_id);
    io.bufferGroupReturn(id_b);

    // EOF consumes nothing: after the peer closes, both buffers must
    // still be selectable — two concurrent data deliveries prove it.
    io.closeNow(client_a);
    const eof = try c.recvOnce(server_a);
    try std.testing.expectError(error.EndOfStream, eof);
    try c.sendAll(client_b);
    const after_b = try (try c.recvOnce(server_b));
    try c.sendAll(client_c);
    const after_c = try (try c.recvOnce(server_c));
    try std.testing.expect(after_b.buffer_id != after_c.buffer_id);
    io.bufferGroupReturn(after_b.buffer_id);
    io.bufferGroupReturn(after_c.buffer_id);

    io.closeNow(server_a);
    for ([_]IoType.Socket{ client_b, server_b, client_c, server_c }) |socket| {
        io.closeNow(socket);
    }
    io.listenClose(listener);
}

/// How many draws the fill contract takes. Every byte position must be
/// written by at least one of them; a backend that left a position alone
/// would have to draw the sentinel there `random_draws` times running,
/// which at 1/256 per draw is not a flake anyone will meet.
const random_draws: u8 = 8;
const random_sentinel: u8 = 0xAA;

/// What `fillRandom` owes its callers, whichever backend answers: every
/// byte of the request is written, and two draws do not repeat. Key
/// material is the one thing the data path cannot check for itself — a
/// stuck source produces a handshake that looks perfectly well-formed.
pub fn runRandomContract(comptime IoType: type, io: *IoType) !void {
    var draws: [random_draws][Io.random_bytes_max]u8 = @splat(@splat(random_sentinel));
    for (&draws) |*draw| {
        io.fillRandom(draw[0..]);
    }

    // Every position written by someone.
    for (0..Io.random_bytes_max) |index| {
        var untouched = true;
        for (&draws) |*draw| {
            if (draw[index] != random_sentinel) untouched = false;
        }
        try std.testing.expect(!untouched);
    }

    // No two draws alike: a source that answers once and then repeats
    // would satisfy the check above and still be useless.
    for (0..random_draws) |first| {
        for (first + 1..random_draws) |second| {
            try std.testing.expect(!std.mem.eql(u8, &draws[first], &draws[second]));
        }
    }

    // A short request writes exactly what was asked for and nothing past it.
    var bounded: [Io.random_bytes_max]u8 = @splat(random_sentinel);
    io.fillRandom(bounded[0..1]);
    try std.testing.expectEqualSlices(
        u8,
        &@as([Io.random_bytes_max - 1]u8, @splat(random_sentinel)),
        bounded[1..],
    );
}

/// The §4 contract a head-read verdict rests on (#247): a read-half
/// shutdown forces an armed recv to completion **and leaves the socket
/// writable**.
///
/// Both halves matter and neither is obvious. Answering `408` to a client
/// that stopped mid-head means writing on the very socket a recv is armed
/// on, and §5 never cancels a data op — it forces one. `.both` would
/// force it and take the write half with it, which is the one thing the
/// verdict cannot afford; `.write` leaves the recv armed forever. So the
/// whole feature turns on a variant that does exactly one of the two, and
/// on both backends agreeing about it.
///
/// Asked of the kernel rather than reasoned about: on io_uring the armed
/// recv completes `EndOfStream`, which is the shape zev's simulator
/// models for a FIN.
pub fn runReadShutdownContract(comptime IoType: type, io: *IoType) !void {
    const Contract = GroupContract(IoType);
    var c: Contract = .{ .io = io };
    const listener = try io.listen(&.{ .ip = try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0") }, null);
    defer io.listenClose(listener);
    const client, const server = try c.pair(listener);
    defer io.closeNow(client);
    defer io.closeNow(server);

    // Armed with the peer silent, so nothing but the shutdown can end it.
    var buffer: [64]u8 = undefined;
    var recv_outcome: ?Io.RecvError!u32 = null;
    var recv_completion: IoType.Completion = .{};
    io.recv(client, &buffer, &recv_completion, @TypeOf(recv_outcome), &recv_outcome, (struct {
        fn onRecv(state: *?Io.RecvError!u32, result: Io.RecvError!u32) void {
            state.* = result;
        }
    }).onRecv);

    io.shutdown(client, .read);
    try io.run();

    const recv_result = recv_outcome orelse return error.RecvNeverCompleted;
    try std.testing.expectError(error.EndOfStream, recv_result);

    // And the half the verdict answers through is still open. Without
    // this the first half would be satisfied by `.both`, which is the
    // variant #247 could not use.
    var send_outcome: ?Io.SendError!u32 = null;
    var send_completion: IoType.Completion = .{};
    const payload = "still-writable";
    io.send(client, payload, &send_completion, @TypeOf(send_outcome), &send_outcome, (struct {
        fn onSend(state: *?Io.SendError!u32, result: Io.SendError!u32) void {
            state.* = result;
        }
    }).onSend);
    try io.run();
    const sent = try (send_outcome orelse return error.SendNeverCompleted);
    try std.testing.expect(sent >= 1);
    try std.testing.expect(sent <= payload.len);
}

/// The datagram contract (#449), one story over any backend: a client
/// sends `datagram_count` distinct datagrams, the server echoes each to
/// whoever sent it, and the client counts what came back. The server's
/// last armed receive is then cancelled, which is how a drain closes a
/// datagram socket, and both sockets close. Without an adversary every
/// datagram must make the round trip whole.
pub fn DatagramScenario(comptime IoType: type) type {
    Io.assertIoInterface(IoType);
    return struct {
        io: *IoType,
        server: IoType.UdpSocket = undefined,
        client: IoType.UdpSocket = undefined,
        server_address: std.Io.net.IpAddress = undefined,
        server_recv: IoType.DatagramCompletion = .{},
        server_send: IoType.DatagramCompletion = .{},
        client_recv: IoType.DatagramCompletion = .{},
        client_send: IoType.DatagramCompletion = .{},
        cancel_completion: IoType.Completion = .{},
        server_buffer: [256]u8 = undefined,
        client_buffer: [256]u8 = undefined,
        echo: [256]u8 = undefined,
        echo_len: u32 = 0,
        echo_peer: std.Io.net.IpAddress = undefined,
        sent: u8 = 0,
        echoed: u8 = 0,
        received: u8 = 0,
        mismatched: u8 = 0,
        server_canceled: bool = false,
        cancel_issued: bool = false,
        cancel_done: bool = false,
        closed: bool = false,

        const Self = @This();
        const datagram_count: u8 = 8;

        fn payload(index: u8, out: *[16]u8) []const u8 {
            return std.fmt.bufPrint(out, "datagram-{d:0>2}", .{index}) catch unreachable;
        }

        pub fn start(scenario: *Self, address: std.Io.net.IpAddress) !void {
            scenario.server = try scenario.io.udpBind(address);
            scenario.server_address = scenario.io.udpAddress(scenario.server);
            assert(scenario.server_address.getPort() != 0);
            scenario.client = try scenario.io.udpBind(address);
            scenario.io.recvFrom(scenario.server, &scenario.server_buffer, &scenario.server_recv, Self, scenario, onServerRecv);
            scenario.io.recvFrom(scenario.client, &scenario.client_buffer, &scenario.client_recv, Self, scenario, onClientRecv);
            scenario.sendNext();
        }

        fn sendNext(scenario: *Self) void {
            assert(scenario.sent < datagram_count);
            var bytes: [16]u8 = undefined;
            const token = payload(scenario.sent, &bytes);
            @memcpy(scenario.echo[0..token.len], token);
            scenario.io.sendTo(scenario.client, scenario.echo[0..token.len], 0, &scenario.server_address, &scenario.client_send, Self, scenario, onClientSent);
        }

        fn onClientSent(scenario: *Self, result: Io.SendToError!u32) void {
            const sent = result catch unreachable;
            assert(sent == "datagram-00".len);
            scenario.sent += 1;
            scenario.maybeSendNext();
            scenario.maybeCancelServer();
        }

        /// The next datagram is owed once the last one has both finished
        /// sending and come back: its send's completion and its echo are
        /// not ordered, so both callbacks ask, and the second sends. Until
        /// then the send cell may still be armed.
        fn maybeSendNext(scenario: *Self) void {
            // Neither event runs more than one datagram ahead of the other.
            assert(scenario.sent <= scenario.received + 1);
            assert(scenario.received <= scenario.sent + 1);
            if (scenario.sent == datagram_count) return;
            if (scenario.received != scenario.sent) return;
            scenario.sendNext();
        }

        fn onServerRecv(scenario: *Self, result: Io.RecvFromError!Io.Datagram) void {
            const datagram = result catch |err| {
                assert(err == error.Canceled);
                scenario.server_canceled = true;
                return scenario.maybeClose();
            };
            assert(datagram.len < scenario.server_buffer.len);
            scenario.echo_len = datagram.len;
            scenario.echo_peer = datagram.peer;
            scenario.io.sendTo(scenario.server, scenario.server_buffer[0..datagram.len], 0, &scenario.echo_peer, &scenario.server_send, Self, scenario, onEchoed);
        }

        fn onEchoed(scenario: *Self, result: Io.SendToError!u32) void {
            const sent = result catch unreachable;
            assert(sent == scenario.echo_len);
            scenario.echoed += 1;
            scenario.io.recvFrom(scenario.server, &scenario.server_buffer, &scenario.server_recv, Self, scenario, onServerRecv);
            scenario.maybeCancelServer();
        }

        fn onClientRecv(scenario: *Self, result: Io.RecvFromError!Io.Datagram) void {
            const datagram = result catch unreachable;
            var bytes: [16]u8 = undefined;
            const expected = payload(scenario.received, &bytes);
            if (!std.mem.eql(u8, scenario.client_buffer[0..datagram.len], expected)) scenario.mismatched += 1;
            scenario.received += 1;
            if (scenario.received < datagram_count) {
                scenario.maybeSendNext();
                scenario.io.recvFrom(scenario.client, &scenario.client_buffer, &scenario.client_recv, Self, scenario, onClientRecv);
                return;
            }
            scenario.maybeCancelServer();
        }

        /// Once every echo is back, the server's last echo has been sent,
        /// and the client's last send has completed: then the server's
        /// re-armed receive is the one op left, and a cancel is what ends
        /// it. They can come in any order — a send's completion and its
        /// datagram's arrival at the peer are not ordered — so all three
        /// callbacks ask, and the last issues the cancel.
        fn maybeCancelServer(scenario: *Self) void {
            if (scenario.received < datagram_count) return;
            if (scenario.echoed < datagram_count) return;
            if (scenario.sent < datagram_count) return;
            assert(!scenario.cancel_issued);
            scenario.cancel_issued = true;
            scenario.io.datagramCancel(&scenario.server_recv, &scenario.cancel_completion, Self, scenario, onCancelDone);
        }

        fn onCancelDone(scenario: *Self) void {
            scenario.cancel_done = true;
            scenario.maybeClose();
        }

        /// Once both the forced receive and its cancel have delivered:
        /// only then is nothing armed on either socket.
        fn maybeClose(scenario: *Self) void {
            if (!scenario.server_canceled or !scenario.cancel_done) return;
            assert(!scenario.closed);
            scenario.closed = true;
            scenario.io.udpClose(scenario.server);
            scenario.io.udpClose(scenario.client);
        }

        pub fn verify(scenario: *const Self) !void {
            try std.testing.expectEqual(datagram_count, scenario.sent);
            try std.testing.expectEqual(datagram_count, scenario.echoed);
            try std.testing.expectEqual(datagram_count, scenario.received);
            try std.testing.expectEqual(@as(u8, 0), scenario.mismatched);
            try std.testing.expect(scenario.server_canceled);
            try std.testing.expect(scenario.closed);
        }
    };
}

/// One segmented send (UDP GSO) of three datagrams, two of `segment`
/// octets and a shorter last one: the receiver must see three datagrams,
/// in order, each its own slice of what was sent.
pub fn SegmentScenario(comptime IoType: type) type {
    Io.assertIoInterface(IoType);
    return struct {
        io: *IoType,
        server: IoType.UdpSocket = undefined,
        client: IoType.UdpSocket = undefined,
        server_address: std.Io.net.IpAddress = undefined,
        server_recv: IoType.DatagramCompletion = .{},
        client_send: IoType.DatagramCompletion = .{},
        server_buffer: [256]u8 = undefined,
        burst: [2 * segment + tail]u8 = undefined,
        sent: u32 = 0,
        send_done: bool = false,
        received: u8 = 0,
        mismatched: u8 = 0,
        closed: bool = false,

        const Self = @This();
        const segment: u16 = 100;
        const tail: usize = 37;
        const datagram_count: u8 = 3;

        /// False when the backend cannot segment on this socket: nothing
        /// is sent, and the caller skips.
        pub fn start(scenario: *Self, address: std.Io.net.IpAddress) !bool {
            scenario.server = try scenario.io.udpBind(address);
            scenario.server_address = scenario.io.udpAddress(scenario.server);
            scenario.client = try scenario.io.udpBind(address);
            if (scenario.io.udpSegmentsMax(scenario.client) < datagram_count) {
                scenario.io.udpClose(scenario.server);
                scenario.io.udpClose(scenario.client);
                return false;
            }
            for (&scenario.burst, 0..) |*octet, index| octet.* = @intCast(index % 251);
            scenario.io.recvFrom(scenario.server, &scenario.server_buffer, &scenario.server_recv, Self, scenario, onServerRecv);
            scenario.io.sendTo(scenario.client, &scenario.burst, segment, &scenario.server_address, &scenario.client_send, Self, scenario, onSent);
            return true;
        }

        fn onSent(scenario: *Self, result: Io.SendToError!u32) void {
            scenario.sent = result catch unreachable;
            scenario.send_done = true;
            scenario.maybeClose();
        }

        fn onServerRecv(scenario: *Self, result: Io.RecvFromError!Io.Datagram) void {
            const datagram = result catch unreachable;
            const from = @as(usize, scenario.received) * segment;
            const expected = scenario.burst[from..@min(from + segment, scenario.burst.len)];
            if (!std.mem.eql(u8, scenario.server_buffer[0..datagram.len], expected)) scenario.mismatched += 1;
            scenario.received += 1;
            if (scenario.received < datagram_count) {
                scenario.io.recvFrom(scenario.server, &scenario.server_buffer, &scenario.server_recv, Self, scenario, onServerRecv);
                return;
            }
            scenario.maybeClose();
        }

        /// Once the send has delivered and all three datagrams are in:
        /// nothing is armed on either socket.
        fn maybeClose(scenario: *Self) void {
            if (!scenario.send_done or scenario.received < datagram_count) return;
            assert(!scenario.closed);
            scenario.closed = true;
            scenario.io.udpClose(scenario.server);
            scenario.io.udpClose(scenario.client);
        }

        pub fn verify(scenario: *const Self) !void {
            try std.testing.expectEqual(@as(u32, scenario.burst.len), scenario.sent);
            try std.testing.expectEqual(datagram_count, scenario.received);
            try std.testing.expectEqual(@as(u8, 0), scenario.mismatched);
            try std.testing.expect(scenario.closed);
        }
    };
}

// The generic scenarios on ZevIo, and the arms only a real kernel can pin.
test {
    _ = @import("zev_contract_test.zig");
}
