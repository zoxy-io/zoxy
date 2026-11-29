//! zoxy-edge on real sockets (#417): the binary this package builds,
//! started against live origins on loopback, asked what its simulator
//! test asks (`src/edge_test.zig`), checked with `--check`, and drained
//! by SIGTERM. The proxy runs on `ZevIo` — zev's io_uring on Linux — so this is
//! the one place this package's extensions meet a real kernel.
//!
//! Its own origins, in this process: three, each answering every request
//! with `200` and its own address, which is how a response says which
//! endpoint a pick chose, and with the `x-edge-tenant` lines it was sent,
//! which is how a response says what the edge forwarded. Each also names
//! its software in `X-Powered-By`, which the edge must drop. The auth
//! service is one more, answering `403` for the one tenant it refuses;
//! and each origin counts the health probes it was sent. Usage:
//! `zoxy-edge-smoke <zoxy-edge> <log>`.
//!
//! Bounded in wall-clock time by a watchdog: a proxy that stops answering
//! or never drains ends the run with its log printed, not as a CI timeout
//! with nothing to read.

const std = @import("std");

const Io = std.Io;

const assert = std.debug.assert;

/// Requests one origin serves before its task gives up: a bound, not a
/// policy — this run sends a handful.
const origin_requests_max: u32 = 1024;
/// Head bytes one request may spend at an origin.
const head_bytes_max = 2048;
/// The widest response this run reads back.
const response_bytes_max = 4096;
/// The `x-edge-tenant` values one request's head may carry to an origin,
/// comma-joined: room for the one the edge sets, and for the forgery a
/// broken edge would have let through beside it.
const tenant_lines_bytes_max = 128;
/// The most of the proxy's log a failing run prints.
const log_bytes_max = 64 * 1024;
/// The widest scrape this run reads back: zoxy's counters and the
/// build's series, a few hundred lines.
const scrape_bytes_max = 1024 * 1024;
/// How long the run waits for the first health probe: the stock sweep
/// interval, two seconds, holds the first sweep anywhere inside it.
const probe_wait_ms = 4000;
/// The whole run's wall-clock bound, generous beside the seconds it
/// takes.
const deadline_s = 120;

/// The proxy the watchdog kills if the deadline passes; zero until spawned.
var watched_pid: std.atomic.Value(i32) = .init(0);

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 3) {
        std.debug.print("usage: zoxy-edge-smoke <zoxy-edge> <log>\n", .{});
        return 2;
    }
    const log_path = args[2];
    var watchdog: Io.Group = .init;
    try watchdog.concurrent(io, watch, .{io});
    defer watchdog.cancel(io);
    var app: Origin = undefined;
    // The application's next endpoint: in no list the edge starts with,
    // joined by the control plane while it serves.
    var app_next: Origin = undefined;
    var static_a: Origin = undefined;
    var static_b: Origin = undefined;
    var auth: Origin = undefined;
    try app.start(io, null);
    defer app.stop();
    try app_next.start(io, null);
    defer app_next.stop();
    try static_a.start(io, null);
    defer static_a.stop();
    try static_b.start(io, null);
    defer static_b.stop();
    try auth.start(io, "tenant=blocked ");
    defer auth.stop();

    const listen_port, const control_port, const metrics_port = try freePorts(io);
    const listen = try std.fmt.allocPrint(arena, "127.0.0.1:{d}", .{listen_port});
    const control = try std.fmt.allocPrint(arena, "127.0.0.1:{d}", .{control_port});
    const metrics = try std.fmt.allocPrint(arena, "127.0.0.1:{d}", .{metrics_port});
    const static_list = try std.fmt.allocPrint(arena, "{s},{s}", .{ static_a.label(), static_b.label() });
    // The pre-flight first: it resolves the options and asks the box for
    // what a start would, and binds nothing.
    try expectCheckPasses(io, &.{ args[1], "--check", listen, control, metrics, app.label(), static_list, auth.label() });
    // The pre-flight's own process was waited for; it never gets a pid
    // the watchdog would have to know.

    // The banner and the drain's counter dump (§8) go to a log, read
    // back only when the run fails.
    const log_file = try Io.Dir.cwd().createFile(io, log_path, .{ .read = true });
    defer log_file.close(io);
    var child = try std.process.spawn(io, .{
        .argv = &.{ args[1], listen, control, metrics, app.label(), static_list, auth.label() },
        .stdout = .{ .file = log_file },
        .stderr = .{ .file = log_file },
    });
    var running = true;
    defer if (running) child.kill(io);
    watched_pid.store(child.id.?, .release);
    awaitListening(io, listen_port) catch |err| {
        printLog(io, arena, log_path);
        return err;
    };

    var passed = exercise(io, listen_port, &app, &static_a, &static_b);
    // Last, since it moves the application to `app_next` for good.
    passed = exerciseControl(io, listen_port, control_port, &app_next) and passed;
    passed = awaitProbe(io, &static_a, &static_b) and passed;
    passed = expectSeries(io, arena, metrics_port, listen) and passed;
    try std.posix.kill(child.id.?, .TERM);
    const term = try child.wait(io);
    running = false;
    passed = expectTagLogged(io, arena, log_path) and passed;
    if (!passed or !term.success()) {
        if (!term.success()) std.debug.print("FAIL: zoxy-edge did not drain cleanly on SIGTERM: {any}\n", .{term});
        printLog(io, arena, log_path);
        return 1;
    }
    std.debug.print("zoxy-edge smoke: routes, pickers, both policy phases, the tenant's challenge, " ++
        "header and tag, the response headers under a connection cap, a consult, a live endpoint update " ++
        "and a probe of the build's own kind over ZevIo, its own series scraped, clean drain\n", .{});
    return 0;
}

/// What the simulator test asks, asked of the real binary.
fn exercise(io: Io, port: u16, app: *const Origin, static_a: *const Origin, static_b: *const Origin) bool {
    const tenant = "Host: edge\r\nx-tenant: acme\r\nConnection: close\r\n\r\n";
    var passed = true;
    var buffer: [response_bytes_max]u8 = undefined;
    // `api` and `search` pick through the one shared `LeastInFlight`, over
    // the one application endpoint.
    passed = expectBody(io, port, "GET /orders HTTP/1.1\r\n" ++ tenant, &buffer, app.label()) and passed;
    // Every origin response leaves with the edge's headers (#424), and
    // without the one naming the origin's software.
    passed = expectHeader(io, port, "GET /orders HTTP/1.1\r\n" ++ tenant, &buffer, "x-frame-options: DENY\r\n") and passed;
    passed = expectNoHeader(io, port, "GET /orders HTTP/1.1\r\n" ++ tenant, &buffer, "X-Powered-By") and passed;
    // The tenant reaches the origin in the header the edge sets (#424),
    // and a copy the client forged does not.
    passed = expectHeader(
        io,
        port,
        "GET /orders HTTP/1.1\r\nx-edge-tenant: forged\r\n" ++ tenant,
        &buffer,
        "X-Saw-Tenant: acme\r\n",
    ) and passed;
    passed = expectBody(io, port, "GET /search?q=zig HTTP/1.1\r\n" ++ tenant, &buffer, app.label()) and passed;
    // The account route asks the auth service first (#437): `acme` is let
    // on, and the tenant it refuses is answered `403`.
    passed = expectBody(io, port, "GET /account HTTP/1.1\r\n" ++ tenant, &buffer, app.label()) and passed;
    const blocked = "GET /account HTTP/1.1\r\nHost: edge\r\nx-tenant: blocked\r\nConnection: close\r\n\r\n";
    passed = expectStatus(io, port, blocked, &buffer, "403") and passed;
    // One path, one endpoint, twice.
    var first: [64]u8 = undefined;
    const first_body = bodyOf(exchange(io, port, "GET /static/app.js HTTP/1.1\r\n" ++ tenant, &buffer));
    const first_len = @min(first_body.len, first.len);
    @memcpy(first[0..first_len], first_body[0..first_len]);
    const is_static = std.mem.eql(u8, first[0..first_len], static_a.label()) or
        std.mem.eql(u8, first[0..first_len], static_b.label());
    if (!is_static) {
        std.debug.print("FAIL: /static/app.js answered by '{s}'\n", .{first[0..first_len]});
        passed = false;
    }
    passed = expectBody(io, port, "GET /static/app.js HTTP/1.1\r\n" ++ tenant, &buffer, first[0..first_len]) and passed;
    // A refusal at each phase: the route's `403`, and the listener's own
    // challenge (#431), to a request that names no tenant or one that is
    // not a tenant name.
    passed = expectStatus(io, port, "POST /static/app.js HTTP/1.1\r\nContent-Length: 0\r\n" ++ tenant, &buffer, "403") and passed;
    const anonymous = "GET /orders HTTP/1.1\r\nHost: edge\r\nConnection: close\r\n\r\n";
    passed = expectHeader(io, port, anonymous, &buffer, "WWW-Authenticate: Tenant realm=\"edge\"\r\n") and passed;
    passed = expectStatus(io, port, anonymous, &buffer, "401") and passed;
    const unnamed = "GET /orders HTTP/1.1\r\nHost: edge\r\nx-tenant: a b\r\nConnection: close\r\n\r\n";
    passed = expectStatus(io, port, unnamed, &buffer, "401") and passed;
    return passed;
}

/// The control plane (#434), on its own listener: the application moved
/// to `next` while the edge serves (#428), the next request answered
/// there, and a list that is not one refused without a change.
fn exerciseControl(io: Io, port: u16, control_port: u16, next: *const Origin) bool {
    var request_buffer: [256]u8 = undefined;
    const update = std.fmt.bufPrint(
        &request_buffer,
        "PUT /endpoints HTTP/1.1\r\nHost: edge\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ next.label().len, next.label() },
    ) catch unreachable; // A label is at most 21 octets: `255.255.255.255:65535`.
    var buffer: [response_bytes_max]u8 = undefined;
    var passed = expectStatus(io, control_port, update, &buffer, "200");
    const tenant = "Host: edge\r\nx-tenant: acme\r\nConnection: close\r\n\r\n";
    passed = expectBody(io, port, "GET /orders HTTP/1.1\r\n" ++ tenant, &buffer, next.label()) and passed;
    passed = expectBody(io, port, "GET /search?q=zig HTTP/1.1\r\n" ++ tenant, &buffer, next.label()) and passed;
    const garbled = "PUT /endpoints HTTP/1.1\r\nHost: edge\r\nContent-Length: 7\r\nConnection: close\r\n\r\nnowhere";
    passed = expectStatus(io, control_port, garbled, &buffer, "400") and passed;
    passed = expectBody(io, port, "GET /orders HTTP/1.1\r\n" ++ tenant, &buffer, next.label()) and passed;
    return passed;
}

/// The static cluster's check kind (#436) probed its endpoints: within
/// one sweep interval and its offset, or the prober never ran it.
fn awaitProbe(io: Io, static_a: *const Origin, static_b: *const Origin) bool {
    const poll_ms = 25;
    var waited_ms: u32 = 0;
    while (waited_ms < probe_wait_ms) : (waited_ms += poll_ms) {
        const probes = static_a.probes.load(.acquire) + static_b.probes.load(.acquire);
        if (probes >= 1) return true;
        io.sleep(Io.Duration.fromNanoseconds(poll_ms * std.time.ns_per_ms), .awake) catch return false;
    }
    std.debug.print("FAIL: no health probe reached a static origin in {d} ms\n", .{probe_wait_ms});
    return false;
}

/// The build's own series on the metrics listener (#435), each at the
/// site that selected its type, after what `exercise` asked: a picker's
/// per cluster, a listener policy's per listener, a route policy's per
/// route — each moved, and so rendered with a value past zero.
fn expectSeries(io: Io, arena: std.mem.Allocator, metrics_port: u16, listen: []const u8) bool {
    assert(metrics_port != 0);
    const buffer = arena.alloc(u8, scrape_bytes_max) catch return false;
    const scrape = exchange(io, metrics_port, "GET /metrics HTTP/1.1\r\nHost: edge\r\nConnection: close\r\n\r\n", buffer);
    assert(scrape.len <= buffer.len);
    if (scrape.len == 0) {
        std.debug.print("FAIL: the metrics listener answered nothing\n", .{});
        return false;
    }
    // A route is labelled by what it matches (#435).
    const account_denied = std.fmt.allocPrint(
        arena,
        "zoxy_ext_account_guard_denied{{listener=\"{s}\",route=\"/account\"}} ",
        .{listen},
    ) catch return false;
    const prefixes = [_][]const u8{
        "zoxy_ext_least_in_flight_picks{cluster=\"api\"} ",
        "zoxy_ext_least_in_flight_completed{cluster=\"search\"} ",
        "zoxy_ext_tenant_guard_refused{listener=\"",
        "zoxy_ext_connection_cap_open{listener=\"",
        account_denied,
    };
    var passed = true;
    for (prefixes) |prefix| {
        const at = std.mem.indexOf(u8, scrape, prefix) orelse {
            std.debug.print("FAIL: no '{s}' series in the scrape\n", .{prefix});
            passed = false;
            continue;
        };
        const line_end = std.mem.indexOfScalarPos(u8, scrape, at, '\n') orelse scrape.len;
        const line = scrape[at..line_end];
        // The gauge reads zero once every connection is released; every
        // counter here moved.
        const is_gauge = std.mem.indexOf(u8, prefix, "_open{") != null;
        if (!is_gauge and std.mem.endsWith(u8, line, " 0")) {
            std.debug.print("FAIL: '{s}' never moved\n", .{line});
            passed = false;
        }
    }
    if (!passed) std.debug.print("--- the scrape ---\n{s}\n", .{scrape});
    return passed;
}

/// `line`, CRLF and all, somewhere in the response's head.
fn expectHeader(io: Io, port: u16, request: []const u8, buffer: []u8, line: []const u8) bool {
    const response = exchange(io, port, request, buffer);
    const head_end = std.mem.indexOf(u8, response, "\r\n\r\n") orelse response.len;
    if (std.mem.indexOf(u8, response[0..@min(head_end + 2, response.len)], line) != null) return true;
    std.debug.print("FAIL: {s}expected the line '{s}', got:\n{s}\n", .{ request, line, response });
    return false;
}

/// No `name:` line in the response's head. `line` is that line's start,
/// CRLF first, so a value that merely mentions the name does not match.
fn expectNoHeader(io: Io, port: u16, request: []const u8, buffer: []u8, comptime name: []const u8) bool {
    const response = exchange(io, port, request, buffer);
    const head_end = std.mem.indexOf(u8, response, "\r\n\r\n") orelse 0;
    const line = "\r\n" ++ name ++ ":";
    if (head_end != 0 and std.ascii.findIgnoreCase(response[0 .. head_end + 2], line) == null) return true;
    std.debug.print("FAIL: {s}expected no '{s}' line, got:\n{s}\n", .{ request, name, response });
    return false;
}

/// The access log (#433): `acme`'s requests carry its tag, the FNV-1a
/// hash `TenantGuard` tags them with, as the number `tag`.
fn expectTagLogged(io: Io, arena: std.mem.Allocator, log_path: []const u8) bool {
    const bytes = Io.Dir.cwd().readFileAlloc(io, log_path, arena, .limited(log_bytes_max)) catch |err| {
        std.debug.print("FAIL: the proxy's log could not be read: {s}\n", .{@errorName(err)});
        return false;
    };
    // `"tag":` and a u64's twenty digits.
    var expected: [32]u8 = undefined;
    const tag = @max(std.hash.Fnv1a_64.hash("acme"), 1);
    const field = std.fmt.bufPrint(&expected, "\"tag\":{d}", .{tag}) catch unreachable;
    if (std.mem.indexOf(u8, bytes, field) != null) return true;
    std.debug.print("FAIL: no access-log line carries {s}\n", .{field});
    return false;
}

fn expectBody(io: Io, port: u16, request: []const u8, buffer: []u8, body: []const u8) bool {
    const response = exchange(io, port, request, buffer);
    if (std.mem.startsWith(u8, response, "HTTP/1.1 200 ") and std.mem.eql(u8, bodyOf(response), body)) return true;
    std.debug.print("FAIL: {s}expected 200 '{s}', got:\n{s}\n", .{ request, body, response });
    return false;
}

fn expectStatus(io: Io, port: u16, request: []const u8, buffer: []u8, status: []const u8) bool {
    const response = exchange(io, port, request, buffer);
    if (response.len > 12 and std.mem.eql(u8, response[9..12], status)) return true;
    std.debug.print("FAIL: {s}expected {s}, got:\n{s}\n", .{ request, status, response });
    return false;
}

fn bodyOf(response: []const u8) []const u8 {
    const end = std.mem.indexOf(u8, response, "\r\n\r\n") orelse return "";
    return response[end + 4 ..];
}

/// One request on a connection of its own, read to the close it asks for.
fn exchange(io: Io, port: u16, request: []const u8, buffer: []u8) []const u8 {
    var address: Io.net.IpAddress = .{ .ip4 = .loopback(port) };
    const stream = address.connect(io, .{ .mode = .stream }) catch return "";
    defer stream.close(io);
    var write_buffer: [512]u8 = undefined;
    var writer = stream.writer(io, &write_buffer);
    writer.interface.writeAll(request) catch return "";
    writer.interface.flush() catch return "";
    var read_buffer: [1024]u8 = undefined;
    var reader = stream.reader(io, &read_buffer);
    var received: usize = 0;
    // Bounded by the buffer: each read adds at least an octet, or ends.
    while (received < buffer.len) {
        const got = reader.interface.readSliceShort(buffer[received..]) catch break;
        if (got == 0) break;
        received += got;
    }
    assert(received <= buffer.len);
    return buffer[0..received];
}

fn printLog(io: Io, arena: std.mem.Allocator, log_path: []const u8) void {
    const bytes = Io.Dir.cwd().readFileAlloc(io, log_path, arena, .limited(log_bytes_max)) catch return;
    std.debug.print("--- zoxy-edge's output ---\n{s}\n", .{bytes});
}

/// The run's wall-clock bound: past the deadline, kill the proxy if one
/// was spawned and end the process. Cancelled on every ordinary exit.
fn watch(io: Io) void {
    io.sleep(Io.Duration.fromSeconds(deadline_s), .awake) catch return;
    std.debug.print("FAIL: the zoxy-edge smoke ran past {d} s\n", .{deadline_s});
    const pid = watched_pid.load(.acquire);
    if (pid != 0) std.posix.kill(pid, .KILL) catch {};
    std.process.exit(1);
}

fn expectCheckPasses(io: Io, argv: []const []const u8) !void {
    assert(argv.len >= 2);
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .stdout = .ignore,
    });
    const term = try child.wait(io);
    if (!term.success()) {
        std.debug.print("FAIL: zoxy-edge --check refused its own options: {any}\n", .{term});
        return error.CheckRefused;
    }
}

/// Three loopback ports nothing listens on, as the kernel picks them —
/// held open together, so it cannot pick one twice.
fn freePorts(io: Io) !struct { u16, u16, u16 } {
    var address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var first = try address.listen(io, .{ .mode = .stream });
    defer first.deinit(io);
    var second = try address.listen(io, .{ .mode = .stream });
    defer second.deinit(io);
    var third = try address.listen(io, .{ .mode = .stream });
    defer third.deinit(io);
    const ports = .{
        first.socket.address.getPort(),
        second.socket.address.getPort(),
        third.socket.address.getPort(),
    };
    assert(ports[0] != 0);
    assert(ports[1] != ports[0]);
    assert(ports[2] != ports[0]);
    assert(ports[2] != ports[1]);
    return ports;
}

fn awaitListening(io: Io, port: u16) !void {
    const attempts_max: u16 = 400;
    var attempt: u16 = 0;
    while (attempt < attempts_max) : (attempt += 1) {
        var address: Io.net.IpAddress = .{ .ip4 = .loopback(port) };
        const stream = address.connect(io, .{ .mode = .stream }) catch {
            io.sleep(Io.Duration.fromNanoseconds(25 * std.time.ns_per_ms), .awake) catch {};
            continue;
        };
        stream.close(io);
        return;
    }
    std.debug.print("FAIL: zoxy-edge never listened on port {d}\n", .{port});
    return error.NeverListened;
}

/// One live origin: a task that accepts, answers one request with `200`
/// and its own address — or `403`, to a request line naming `deny` — and
/// closes.
const Origin = struct {
    io: Io,
    listener: Io.net.Server,
    port: u16,
    label_buffer: [32]u8,
    label_len: u8,
    /// What a request line names for this origin to refuse it, or null.
    deny: ?[]const u8,
    /// `GET /healthz` requests it answered: the health probes.
    probes: std.atomic.Value(u32),
    group: Io.Group,
    stopping: std.atomic.Value(bool),

    fn start(origin: *Origin, io: Io, deny: ?[]const u8) !void {
        origin.io = io;
        origin.deny = deny;
        origin.probes = .init(0);
        origin.group = .init;
        origin.stopping = .init(false);
        var address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
        origin.listener = try address.listen(io, .{ .mode = .stream });
        errdefer origin.listener.deinit(io);
        origin.port = origin.listener.socket.address.getPort();
        assert(origin.port != 0);
        const text = try std.fmt.bufPrint(&origin.label_buffer, "127.0.0.1:{d}", .{origin.port});
        origin.label_len = @intCast(text.len);
        try origin.group.concurrent(io, serve, .{origin});
    }

    fn label(origin: *const Origin) []const u8 {
        return origin.label_buffer[0..origin.label_len];
    }

    /// Stop accepting and join the task: the flag, then a connection of
    /// this process's own to wake the accept it is blocked in.
    fn stop(origin: *Origin) void {
        origin.stopping.store(true, .release);
        var address: Io.net.IpAddress = .{ .ip4 = .loopback(origin.port) };
        if (address.connect(origin.io, .{ .mode = .stream })) |stream| {
            stream.close(origin.io);
        } else |_| {}
        origin.group.await(origin.io) catch {};
        origin.listener.deinit(origin.io);
    }

    fn serve(origin: *Origin) void {
        var served: u32 = 0;
        while (served < origin_requests_max) : (served += 1) {
            const stream = origin.listener.accept(origin.io) catch return;
            defer stream.close(origin.io);
            if (origin.stopping.load(.acquire)) return;
            origin.answer(stream);
        }
    }

    fn answer(origin: *Origin, stream: Io.net.Stream) void {
        var read_buffer: [head_bytes_max]u8 = undefined;
        var reader = stream.reader(origin.io, &read_buffer);
        // Every `x-edge-tenant` line's value, comma-joined: one is what
        // the edge set, and two would be a forgery it let through.
        var tenants: [tenant_lines_bytes_max]u8 = undefined;
        var tenants_len: usize = 0;
        var denied = false;
        var lines: u32 = 0;
        // Read to the blank line that ends the head; no body is read.
        while (lines < head_bytes_max / 2) : (lines += 1) {
            const line = (reader.interface.takeDelimiter('\n') catch return) orelse return;
            if (line.len == 0 or (line.len == 1 and line[0] == '\r')) break;
            if (lines == 0) {
                if (std.mem.startsWith(u8, line, "GET /healthz ")) _ = origin.probes.fetchAdd(1, .acq_rel);
                if (origin.deny) |deny| denied = std.mem.indexOf(u8, line, deny) != null;
                continue;
            }
            const name = "x-edge-tenant:";
            if (line.len < name.len or !std.ascii.eqlIgnoreCase(line[0..name.len], name)) continue;
            const value = std.mem.trim(u8, line[name.len..], " \t\r");
            const separator: usize = @intFromBool(tenants_len != 0);
            if (tenants_len + separator + value.len > tenants.len) return;
            if (separator == 1) tenants[tenants_len] = ',';
            @memcpy(tenants[tenants_len + separator ..][0..value.len], value);
            tenants_len += separator + value.len;
        }
        assert(tenants_len <= tenants.len);
        var write_buffer: [512]u8 = undefined;
        var writer = stream.writer(origin.io, &write_buffer);
        if (denied) {
            writer.interface.writeAll("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") catch return;
            writer.interface.flush() catch return;
            return;
        }
        writer.interface.print(
            "HTTP/1.1 200 OK\r\nX-Powered-By: zoxy-edge-smoke\r\nX-Saw-Tenant: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ tenants[0..tenants_len], origin.label_len, origin.label() },
        ) catch return;
        writer.interface.flush() catch return;
    }
};
