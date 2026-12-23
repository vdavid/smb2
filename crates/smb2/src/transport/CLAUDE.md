# Transport -- send/receive abstraction

Split transport traits for SMB2 message I/O. Two implementations: TCP and mock.

## Key files

| File | Purpose |
|---|---|
| `mod.rs` | `TransportSend`, `TransportReceive`, `Transport` traits |
| `tcp.rs` | `TcpTransport` -- direct TCP to port 445, handles framing |
| `progress.rs` | `ReceiveProgress` / `SendProgress` -- live byte counts for a frame still arriving or going out |
| `mock.rs` | `MockTransport` -- FIFO response queue for testing |

## Split traits

`TransportSend` and `TransportReceive` are separate traits. This avoids deadlock in the pipeline's `select!` loop where one task sends requests while another concurrently reads responses on the same connection. A single `Transport` trait would require `&mut self` for both directions, making concurrent send+receive impossible without `Arc<Mutex>`.

The blanket impl `Transport` combines both halves. `Connection` stores `Box<dyn TransportSend>` and `Box<dyn TransportReceive>` separately.

## TCP framing

```
[0x00] [length: 3 bytes, big-endian] [SMB2 message(s)]
```

- First byte must be `0x00`
- Next 3 bytes: message length in big-endian (network byte order)
- Maximum frame size: 16 MB
- This is the ONLY big-endian value in SMB2

`TcpTransport::send` prepends the 4-byte header. `TcpTransport::receive` reads the header with `read_exact`, then the
payload with a counted read loop (below).

The socket, the resolver, and every timer here come from `crate::rt` (`rt::net::TcpStream` halves, `rt::sleep`,
`rt::timeout_at`), so `TcpTransport` runs on tokio or smol, whichever the connect was made on. ❌ Don't reach for
`tokio::net` or `tokio::time` here; see `src/rt/CLAUDE.md`. The tests drive the far end with tokio's own sockets and
wrap one for the transport with `.into()`.

## Receive progress: bytes inside a frame are signs of life

`TcpTransport::receive` publishes every socket read to a `ReceiveProgress` (one relaxed add, one clock read, one
relaxed store) and hands it out once through `TransportReceive::receive_progress`. The connection folds its last-byte
time into its liveness clock; see `client/CLAUDE.md` § Liveness for why that is load-bearing.

- **The body loop is `read_exact` with a counter in it, and must keep its semantics exactly**: every byte or an error,
  EOF partway is `Error::Disconnected`, other I/O errors are `Error::Io`, frame-size validation before anything is
  read. `FrameInProgress` ends the frame on drop, so a failed or cancelled receive never leaves one reported as
  permanently half in.
- **Counts only, never data.** A partial frame is unverified (a signature or AEAD tag covers the whole message).
  `bytes` counts payload, not the 4-byte prefix, so it agrees with `wire_bytes_received` between frames.
- ❌ **The `Arc<T>` blanket impl in `client/connection.rs` must forward `receive_progress`.** The default answers `None`
  silently, and `Connection::connect` wraps `TcpTransport` in an `Arc`, so a missing forward quietly puts every TCP
  connection back to calling a trickling frame silence. The tcp tests caught exactly that.
- A transport that answers `None` (custom ones, the fault-injection `ScriptedServer`) still works: the receiver task
  counts whole frames into a counter of its own. `MockTransport` publishes, one whole frame per response.

## Send progress: bytes leaving are a sign the socket works

`TcpTransport::send` publishes every socket write to a `SendProgress`, handed out through
`TransportSend::send_progress`. The connection reads it to tell a slow link from a stuck one, for the send timeout and
the liveness verdict (`client/LIVENESS.md`).

- **It counts what the operating system accepted**, not what the server received. ❌ And a pause doesn't prove a stuck
  socket: macOS took 4 MiB of an upload at once, then nothing for 40 s while a 100 KB/s link delivered it (2026-12-23).
- **A write is offered at most 256 KiB** (`WRITE_CHUNK`): Windows takes a non-blocking write whole while its buffer has
  any room, so one big write would be followed by a long nothing on a link that's working.
- ❌ **The `Arc<T>` blanket impl must forward it**, for the same reason as `receive_progress`.
- A transport that answers `None` still works: the writer task counts whole frames, and the send timeout is per frame.

## The connect budget is per address, not per name

`TcpTransport::connect` resolves the name itself and dials the addresses with a stagger (RFC 8305's shape, not the full
algorithm): next address after `attempt_delay` (250 ms), earlier attempts left running, first connected socket wins,
all under one deadline. `connect_with` takes a `ConnectOptions` to tune it. Every failure reports
`Error::ConnectFailed` with one `ConnectAttempt` per address.

- **A name that doesn't resolve is `Error::HostLookupFailed { host, source }`** (`ErrorKind::HostLookupFailed`), told
  apart by being the resolve step's error, since `getaddrinfo`'s failures have no stable `io::ErrorKind` (verified on
  macOS 27 and std's `ToSocketAddrs`, 2026-12-09). The one exception: `InvalidInput` (std can't split host and port,
  before any lookup) stays `Error::Io`. ❌ Don't fold resolve back into the dial, or the variant loses its proof.

- **Gotcha:** `TcpStream::connect("name:port")` (tokio's, smol's, and `rt::net::TcpStream::connect_host` alike) walks
  every resolved address *serially*, so under a single timeout one address that blackholes SYNs spends the entire budget and the live ones are never
  dialled. Every AD domain name and plenty of NASes are multi-homed, and a DFS namespace root makes it worse by
  construction: the name being dialled *is* a domain name. ❌ Don't "simplify" this back to one timeout around
  `TcpStream::connect`.
- **Families alternate** (`interleave_families`), keeping the resolver's own preference for which goes first. Without
  it, a name whose IPv6 addresses all come first and all blackhole pushes every IPv4 address past
  `max_addresses × attempt_delay` — the same failure, just later.
- **`error_kind: None` on an attempt means "ran out of budget", not "failed".** Nothing is known about that address.
- **Known limit, documented rather than solved:** `rt::net::resolve` runs `getaddrinfo` on a blocking pool thread (on
  both runtimes). A timeout abandons the future; the thread stays until the resolver returns. A pure-Rust resolver
  would fix it and is a dependency this crate has no other reason to take.
- `connect` and `connect_with` take `impl Display` and resolve its display form (`host:port` or `ip:port`), so an
  error can always name what it tried to reach. `&str`, `String`, and `SocketAddr` all work; a `(&str, u16)` tuple
  doesn't compile, which is the point: it has no display form. ❌ Don't bring back tokio's `ToSocketAddrs` bound: it
  puts a tokio type in the public API, and a smol-only build doesn't have one.

## Who reads the transport

`TransportReceive::receive()` is called by exactly one owner: the background receiver task spawned by `Connection::from_transport`. No other code path calls `receive()` in production. This is the invariant that makes per-`MessageId` routing sound — there's a single serialized read of the wire, then demux to per-request `oneshot::Sender`s. See `src/client/CLAUDE.md` § "Connection internals: receiver task + `oneshot` routing".

`TransportSend::send()` has one owner too: the connection's writer task, which takes whole frames off a queue (`src/client/CLAUDE.md` § The send path). `TcpTransport`'s internal Mutex on the write half is a second line of defence, not what orders frames.

## MockTransport

Used by all unit tests. Stores sent messages for inspection and returns queued responses in FIFO order. Thread-safe via `std::sync::Mutex`.

`receive()` blocks on a `Notify` until data is queued or `close()` is called, and doesn't return `Err(Disconnected)` for an empty queue. Required because the Connection's receiver task calls `receive()` in a loop — a premature `Disconnected` would kill the task while a test was still setting up responses.

- `queue_response(data)` / `queue_responses(vec)` push to the queue and call `notify_one()`. `notify_one` stores a permit if no receiver is parked, so the next `.notified().await` returns immediately.
- `close()` sets an atomic `closed` flag and calls BOTH `notify_one()` (covers the wake-loss race where `receive()` is between `closed.load()` and `.notified().await`) and `notify_waiters()` (wakes already-parked waiters).
- External consumers using `MockTransport` in their own tests must call `close()` to get an explicit end-of-stream; the implicit "empty queue = disconnected" behavior is gone.

## Gotchas

- **Partial TCP reads**: TCP can deliver partial data in any `read()` call, so the body loop runs until the frame is
  whole. The header still uses `read_exact`.
- **16 MB max frame**: Reject frames larger than 16 MB to prevent OOM from malicious servers.
- **Frame may contain multiple messages**: Compound responses arrive in a single frame. The Connection's receiver task splits them by `NextCommand` offsets and routes each sub-response by `MessageId` independently.
- **`MockTransport::close()` wake-loss**: `notify_waiters()` alone only wakes already-parked waiters; if `close()` fires between `receive()`'s `closed.load()` check and its `notified().await`, the signal is lost. `close()` therefore also calls `notify_one()` to store a permit — next `.notified().await` returns immediately and the loop re-observes `closed=true`. Noticed via code review after Phase 2.

## One writer, above this layer

`TcpTransport::send` holds an internal mutex across `write_all` + `flush`, but nothing above it relies on that for
serialization any more: `client::connection`'s writer task is the only caller, and it sends one frame at a time. Two
consequences worth knowing before changing either side:

- **`send` is not cancel-safe and must not be cancelled.** It writes a 4-byte length header and then the body; dropping
  the future between them leaves a header with no body on the wire and permanently desynchronizes the stream. The
  writer task is what guarantees no caller can cancel it — it does cancel on its own send deadline, and tears the
  connection down when it does, for exactly this reason.
- ❌ **Don't call `TransportSend::send` from anywhere else in the client.** Go through `Inner::send_and_count`.
