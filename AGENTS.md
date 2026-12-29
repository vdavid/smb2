# smb2

Pure-Rust SMB2/3 client with pipelined I/O. No C dependencies, no FFI. Async, on tokio (default) or smol.

This repo is a Cargo workspace holding two published crates:

- `crates/smb2/` — the library, published as `smb2`. Most of this document is about it.
- `crates/smb2-cli/` — a command-line client built on it, published as `smb2-cli` (the installed binary is named
  `smb2`). Its own doc is `crates/smb2-cli/CLAUDE.md`; read that before touching the CLI.

The CLI depends on the library by `version` + `path`, so a library change and the CLI change that goes with it land in
one commit and get checked together.

## Quick commands

Run these from the repo root.

- `just`: Fast checks: format, lint, test, doc (~2s)
- `just check-live`: The release gate: fast checks + every Docker-backed suite (`test-docker`, `test-consumer`, `test-cli-e2e`). Needs Docker, no real server (~1.5 min)
- `just check-live-nas`: `check-live` + the real NAS and Pi tests (opt-in; NAS writes go only to the `SMB2_TEST_NAS_SHARE` scratch share, see `crates/smb2/tests/CLAUDE.md`)
- `just fix`: Auto-fix formatting and clippy warnings
- `just check-all`: Include MSRV check, security audit, and license check
- `just test-consumer`: Consumer integration tests (needs Docker, ~30s)
- `just test-cli-e2e`: CLI end-to-end tests against a live Samba fixture (needs Docker, ~2s)
- `just release-dry`: `cargo publish --dry-run` for the library, plus the CLI's file list
- `just release-dry-cli` / `just release-publish-cli`: The CLI's dry run and publish, once the library is on crates.io (see `docs/releasing.md`)
- `cargo test`: Run unit tests across the workspace (mock transport, no server needed)
- `cargo run -p smb2-cli -- --help`: Run the CLI
- `just fuzz <target> [duration]`: Fuzz a single parse entry point (nightly, cargo-fuzz)
- `just fuzz-seeds`: Regenerate the committed `crates/smb2/fuzz/corpus/` seeds

## Project structure

Everything shared sits at the repo root: `docs/`, `benchmarks/`, `justfile`, `rustfmt.toml`, `clippy.toml`,
`deny.toml`, `renovate.json`, `.cargo/config.toml` (cargo's three-day release-age window), the license files, `CHANGELOG.md`, `CONTRIBUTING.md`, `.github/`, and `.env`.

**Paths below, and everywhere else in this document, are relative to `crates/smb2/` unless they start with `crates/`.**

```
crates/smb2/
src/
  lib.rs                  # Public API exports
  error.rs                # Error types, NTSTATUS mapping

  pack/                   # Binary serialization (cursor-based)
    mod.rs                # ReadCursor, WriteCursor, primitives
    guid.rs               # GUID pack/unpack (mixed-endian)
    filetime.rs           # Windows FILETIME <-> SystemTime

  name.rs                 # Filename mapping for characters SMB2 forbids (private-use area)

  types/                  # Newtypes and common data structures
    mod.rs                # SessionId, TreeId, FileId, MessageId, CreditCharge
    flags.rs              # Bitflag types (Capabilities, SecurityMode, etc.)
    status.rs             # NtStatus enum (from MS-ERREF)
    reparse.rs            # ReparseTag: junction, symlink, cloud placeholder, ...

  msg/                    # Wire format message structs
    mod.rs                # Command enum, Header, ErrorResponse
    header.rs             # SMB2 packet header (sync + async variants)
    negotiate.rs          # NegotiateRequest/Response, negotiate contexts
    session_setup.rs      # SessionSetupRequest/Response
    logoff.rs             # LogoffRequest/Response
    tree_connect.rs       # TreeConnectRequest/Response
    tree_disconnect.rs    # TreeDisconnectRequest/Response
    create.rs             # CreateRequest/Response, create contexts
    create_context.rs     # Create-context codec + DH2Q/DH2C (durable handles v2) + QFid
    close.rs              # CloseRequest/Response
    copychunk.rs          # Server-side copy structures (SRV_COPYCHUNK_COPY/RESPONSE, RESUME_KEY)
    flush.rs              # FlushRequest/Response
    read.rs               # ReadRequest/Response
    write.rs              # WriteRequest/Response
    lock.rs               # LockRequest/Response
    ioctl.rs              # IoctlRequest/Response
    query_directory.rs    # QueryDirectoryRequest/Response
    change_notify.rs      # ChangeNotifyRequest/Response
    query_info.rs         # QueryInfoRequest/Response
    set_info.rs           # SetInfoRequest/Response
    echo.rs               # EchoRequest/Response
    cancel.rs             # CancelRequest
    oplock_break.rs       # OplockBreakNotification/Acknowledgment
    transform.rs          # TransformHeader (encryption), CompressionTransformHeader
    dfs.rs                # DFS referral request/response wire format
    directory_info.rs     # QUERY_DIRECTORY entries: FileBothDirectoryInformation, FileIdBothDirectoryInformation

  transport/              # Transport abstraction
    mod.rs                # Transport trait (split send/receive)
    tcp.rs                # Direct TCP (port 445)
    progress.rs           # ReceiveProgress / SendProgress: live byte counts for a frame still arriving or going out
    mock.rs               # Mock transport for testing

  crypto/                 # Signing, encryption, key derivation
    mod.rs
    signing.rs            # HMAC-SHA256, AES-CMAC, AES-GMAC
    encryption.rs         # AES-128/256-CCM, AES-128/256-GCM
    kdf.rs                # SP800-108 key derivation

  auth/                   # Authentication
    mod.rs                # Auth trait
    ntlm.rs              # NTLM authentication (from MS-NLMP)

  rpc/                    # Named pipe RPC (MS-RPCE / NDR)
    mod.rs                # RPC PDU types, NDR encoding/decoding
    srvsvc.rs             # NetShareEnumAll (list shares on a server)

  rt/                     # The async runtime (tokio or smol): spawn, timers, sockets. Crate-private
    mod.rs                # backend(), TaskHandle, Sleep, timeout, Instant
    net.rs                # TcpStream halves, UdpSocket, resolve
    CLAUDE.md

  testing/                # Consumer test harness (feature-gated: `testing`)
    mod.rs                # TestServers API, embedded Docker infrastructure
    fixtures/consumer/    # Consumer Docker fixtures, embedded via include_str! (shipped in the crate)
    CLAUDE.md

  fuzzing.rs              # Parse entry points exposed under the `fuzzing` feature (used by `fuzz/`)

  client/                 # High-level client API
    mod.rs                # SmbClient (entry point)
    connection.rs         # Connection state, response demux, response deadline
    credits.rs            # Connection-wide credit budget, send-side gate
    session.rs            # Session (authenticated context)
    tree.rs               # TreeConnect (share access)
    file.rs               # Single-file convenience methods
    pipeline.rs           # Unified operation pipeline
    stream.rs             # FileDownload / FileReader / FileUpload / FileWriter
    read_ahead.rs         # ReadAhead + the adaptive pacing controller (`Window`) behind downloads AND uploads, its learned headroom
    tuning.rs             # The controller's tunables; `smb2::__bench` under the unstable `__bench-tuning` feature
    write_behind.rs       # WriteBehind (the upload knob), UPLOAD_CHUNK_SIZE, the one-frame write cut-off
    observer.rs           # Connection::on_request: one sample per finished request (sizes, times, outcome)
    observer_tests.rs     # What a sample says and when one comes, and what the observer costs
    write_pipe.rs         # WritePipe: the one engine every pipelined upload runs on
    streams.rs            # Named streams on Tree, and fs_attributes
    security.rs           # A file's permissions: read its security descriptor, put the DACL on another file
    xattr.rs              # macOS xattrs on Tree, stored the way smbfs stores them, and the bulk calls
    batch.rs              # The pipelined per-path engine: BatchOptions, BatchResults
    download_tests.rs     # FileDownload against the mock (order, cancel safety, closing, adaptive timing, rate hint)
    reopen.rs             # Reader opens and reopens, and a download's checkpoint + resume: one FileVersion check for both
    download_resume_tests.rs # Download checkpoints and resumes against the mock
    upload_tests.rs       # Uploads against the mock (chunk size, adaptive timing, fixed windows, rate hint, cancel safety)
    small_write.rs        # Small files in one frame: replacing, exclusive, and written under a temporary name, then renamed
    small_write_tests.rs  # The ones that keep the handle after their first frame, against the mock
    directory.rs          # DirectoryReader: a listing one server batch at a time, cancel-safe; list_directory collects through it
    shares.rs             # Share enumeration (IPC$ + srvsvc RPC)
    dfs.rs                # DFS referral IOCTL, DfsResolver with TTL cache
    copy.rs               # Server-side copy API (FSCTL_SRV_COPYCHUNK): resume-key + copychunk, batched convenience
    durable.rs            # Durable handles: open, reclaim, and the two proofs that make a resume safe
    reopen.rs             # Every FileReader open (ReaderOptions, FileVersion), and the reopen after a reconnect that refuses a changed file
    reopen_tests.rs       # Read-only readers against the mock: access asked for, reclaim, path fallback, every refusal
    resolve.rs            # Tree::resolve: which file the server opened, and its stored name (classes 48 + 18)
    times.rs              # FileTimes + Tree::set_times / set_handle_times (SET_INFO class 4); dates a read's CREATE already got
    busy_server_tests.rs  # Busy or dead: every case in LIVENESS.md, at the default timings on a paused clock
    LIVENESS.md           # When a silent server is declared dead, case by case, with times
    silence_limit_tests.rs # Waiting longer for a silent server (`set_silence_limit`), and asking whether it's there
    probe.rs              # probe_server: one NEGOTIATE on a connection of its own, to tell a busy server from a dead one
    fault_injection_tests.rs # Hostile-but-plausible servers: one that goes silent, one that goes away and comes back
    socket_lifecycle_tests.rs # The socket closes when the connection is finished with, over real loopback sockets
    stale_handle_tests.rs # A handle opened before a reconnect sends nothing into the new session
    smol_runtime_tests.rs # The same connection on smol with no tokio runtime: round trip, deadline, socket teardown

tests/
  wire_format_captures.rs # Messages against known byte sequences from real captures
  concurrent_writes.rs    # Many writers over one connection
  diagnostics_snapshot.rs # The diagnostics tree's shape and consistency model
  fuzz_seeds.rs           # Generates the committed fuzz corpus (#[ignore])
  integration.rs          # Tests against real NAS/Pi (#[ignore])
  docker_integration.rs   # Tests against Docker Samba containers (#[ignore])
  smol_integration.rs     # The client on smol against Docker Samba, run on a smol-only build (#[ignore])
  consumer_integration.rs # Tests against consumer Docker containers (#[ignore])
  docker/                 # Docker infrastructure for smb2's own integration tests
    internal/             # Internal-suite containers (consumer fixtures live in src/testing/fixtures/)

examples/
  list_shares.rs          # Connect and enumerate shares
  smol_list_shares.rs     # The same on smol (needs `--features smol`)
  list_directory.rs       # List files in a directory
  read_file.rs            # Read a file from a share
  write_file.rs           # Write a file to a share
  write_storm.rs          # Concurrent bulk-copy stress/diagnostic driver (see its header for the knobs)

fuzz/
  CLAUDE.md               # The rules a target follows (single-threaded, input-only, for OSS Verify)
  Cargo.toml              # Separate crate (nightly + libfuzzer-sys); cargo-fuzz wants it beside its crate
  fuzz_targets/*.rs       # One fuzz target per parse entry point
  corpus/<target>/seed_*.bin  # Committed seeds, generated by `tests/fuzz_seeds.rs`

crates/smb2-cli/          # The CLI crate -- see its CLAUDE.md
  src/main.rs             # clap definitions and dispatch
  src/commands/           # meta (read-only), mutate, transfer
  tests/dry_run.rs        # Proves --dry-run opens no connection
  tests/e2e.rs            # The built binary against a live Samba fixture (#[ignore])

benchmarks/               # Excluded from the workspace; each has its own lockfile
  smb/                    # Throughput vs the `smb` crate
  smb-listing/            # Directory-listing comparison
  cli-bulk-ops/           # Mount vs SSH vs `smb2-cli -j N` on bulk metadata ops
docs/                     # Design decisions, release process, migration notes, benchmarks, evidence notes (notes/)
```

Mock-transport protocol flows (negotiate -> session -> tree -> file, DFS resolution, reconnection) live beside the code
they exercise, in each module's own `#[cfg(test)] mod tests`, not in `tests/`.

## Kerberos status

Tested end-to-end against Windows Server 2022 with AD DS (2026-04-09). Full flow works: AS exchange, TGS exchange,
AP-REQ in SPNEGO, SMB SESSION_SETUP, file read/write. See `tests/CLAUDE.md` for AWS access details and
`src/auth/CLAUDE.md` for design decisions discovered during testing.

## Quality bar

Each change must be solid AND elegant. Safe for family photos and company docs. No races, no code smells, no missing
docs. Agents must update CLAUDE.md files when modifying modules.

## Architecture

```
client:: (SmbClient, Tree, Pipeline)   <-- What users interact with
  |
msg:: (wire format pack/unpack)        <-- Protocol messages
  |
transport:: (Transport trait)
  |
tcp::TcpTransport  or  mock::MockTransport
```

**Entry points:** `SmbClient::connect()` for high-level use (handles negotiate + session setup + reconnection), or
`Connection::connect()` + `Session::setup()` for low-level control

**Key types:** `SessionId(u64)`, `TreeId(u32)`, `FileId { persistent: u64, volatile: u64 }`, `MessageId(u64)`,
`CreditCharge(u16)`

**Layers:**

1. **Client API** (`client/`): High-level operations (connect, read file, list directory). Wraps the pipeline.
2. **Protocol logic** (`client/connection.rs`, `client/pipeline.rs`): Credit management, message sequencing, response
   demux, compounding. The pipeline is the core feature.
3. **Wire format** (`msg/`, `pack/`): Serialize/deserialize SMB2 messages. Hand-rolled, no proc macros.
4. **Transport** (`transport/`): Send/receive raw bytes over TCP. Split into send/receive halves to avoid deadlocks in
   the pipeline's `select!` loop.

## Pipeline design

The pipeline is the reason this library exists. Without pipelining, SMB downloads are ~10x slower than native OS
implementations.

**How it works:**

- Caller pushes `Op` requests into a channel (`tx`)
- A driver task expands ops into SMB2 messages, sends as many as credits allow
- Responses arrive asynchronously, get matched by `MessageId`, results stream back via `rx`
- Large files get chunked at `MaxReadSize`/`MaxWriteSize` and reassembled
- Credits flow back from responses, sliding the window forward

**Key constraint:** Only ONE task reads from the transport. Every `Connection` spawns a single receiver task on
construction that owns the read half, demultiplexes each incoming frame to the matching request's
`oneshot::Sender<Frame>` (keyed by `MessageId`), and handles decrypt/decompress/sign-verify/credits/PENDING-loop/
oplock-break/session-expiry centrally. Dropping a caller's future drops its `oneshot::Receiver`; the receiver task
discards the late-arriving response silently. See `docs/connection-actor.md` for the decisions behind it and
`src/client/CLAUDE.md` § "Connection internals: receiver task + `oneshot` routing" for how it works.

## Key design decisions

| Decision             | Choice                                     | Why                                                                  |
|----------------------|--------------------------------------------|----------------------------------------------------------------------|
| Fork vs. rewrite     | Rewritten from scratch, not forked from smb-rs | smb-rs had almost no tests, a different architecture, and an MIT-only license |
| Binary serialization | Hand-rolled `ReadCursor`/`WriteCursor`     | Full control, debuggable, no proc-macro dep                          |
| Async strategy       | `dyn Transport` + `async_trait`            | Simpler public API than generics                                     |
| Async runtime        | tokio (default) or smol, picked per call   | Every reactor call goes through crate-private `rt/`; see its CLAUDE.md |
| ID types             | Newtypes (`SessionId(u64)`, etc.)          | Zero-cost compile-time safety                                        |
| Error handling       | Rich context + `is_retryable()` + NTSTATUS | mtp-rs style                                                         |
| Transport trait      | Split send/receive                         | The writer task and the receiver task each own one half, so a send never waits on a receive |
| Workspace            | Library + CLI crates                       | A library change and the CLI change it needs land in one commit      |
| I/O performance      | Pipelined reads/writes as core feature     | Not an optimization, the reason the lib exists                       |
| Batch operations     | Loops over the single-item calls, except the xattr calls on `client/batch.rs` | Convenience, not throughput; see `client/CLAUDE.md` § Batch operations and § The pipelined engine |
| Compression          | Unchained LZ4 only (`lz4rip`, pure Rust)   | LZNT1 is legacy, and chained compression is rarely used              |
| Scope                | Client only, SMB 2.0.2 and up, TCP only    | No server, no SMB1, no QUIC or RDMA; see `crates/smb2/README.md` § Limitations |
| Testing              | TDD with mock transport                    | Spec-driven tests first                                              |
| Primary reference    | MS-SMB2 spec (~80%)                        | smb-rs as sanity check (~15%), mtp-rs as architecture template (~5%) |

## Protocol pitfalls (all handled)

Cross-module protocol concerns that span multiple files. Each is handled, but documented here so you understand
non-obvious code patterns. Module-specific gotchas go in the relevant `CLAUDE.md`; cross-cutting ones go here. If you
discover a new pitfall that involves 2+ modules, add it to this list.

1. **Preauth hash excludes success response** ✅ -- The final SESSION_SETUP response (STATUS_SUCCESS) is NOT included in
   the preauth hash. Including it produces wrong keys. See `session.rs`.
2. **Compound partial failure** ✅ -- Standalone CLOSE issued when CREATE succeeds but a later op fails. See `tree.rs`
   compound methods.
3. **Consecutive MessageIds** ✅ -- `execute_with_credits()` advances MessageId by CreditCharge. See
   `connection.rs`.
4. **Signing/encryption mutual exclusion** ✅ -- When encrypting, Signature is zeroed, AEAD provides auth. See
   `connection.rs` send/receive paths.
5. **TCP framing is big-endian** ✅ -- 0x00 + 3-byte BE length. Only big-endian thing in SMB. See `transport/tcp.rs`.
6. **STATUS_PENDING loop** ✅ -- The receiver task keeps the waiter past interim responses, banking their credits.
   See `connection.rs`.
7. **CANCEL two modes, and a nonce bit that makes or breaks both** ✅ -- `send_cancel()` handles sync (MessageId) and async (AsyncId + flag); a request the server has answered with an interim STATUS_PENDING has an AsyncId and can ONLY be cancelled by it (MS-SMB2 § 3.2.4.24), which is why `Waiter` records it and `OutstandingRequest` exposes it. Under AES-GMAC the signature nonce carries a "this is a CANCEL" bit (§ 3.1.4.1) on both the sign and the verify path; without it a GMAC-negotiating server refuses the cancel, and since a cancel has no success response the client sees nothing and believes it let go of a request the server still holds. Spans `client/connection.rs` + `crypto/signing.rs`; see `crypto/CLAUDE.md`.
8. **Session expiry** ✅ -- The receiver task routes STATUS_NETWORK_SESSION_EXPIRED to its waiter as `Error::SessionExpired`.
   Caller reconnects. See `connection.rs`.
9. **Compound encryption wraps entire chain** ✅ -- One TRANSFORM_HEADER for concatenated compound. See `connection.rs`
   `execute_compound()`.
10. **STATUS_BUFFER_OVERFLOW** ✅ -- Accepted as partial success in QueryInfo responses via `is_success_or_partial()`.
    See `tree.rs`.
11. **Oplock break notifications** ✅ -- Detected by MessageId 0xFFFF..., logged, skipped. See `connection.rs` receive
    loop.
12. **NTLM MIC** ✅ -- Computed when MsvAvTimestamp present, using retained raw bytes. See `auth/ntlm.rs`.
13. **Server may split compound responses** ✅ -- MS-SMB2 3.3.4.1.3: the server SHOULD compound responses but MAY send them as separate frames (Samba/QNAP do this in some cases). The receiver task routes each sub-response by its `MessageId`, so `Connection::execute_compound` reassembles a split chain in submission order without noticing. Nothing counts or logs a split. See `connection.rs` + `tree.rs`.
14. **Credits are spent on send, not on receipt** ✅ -- `client/credits.rs` reserves a request's `CreditCharge` before its bytes reach the wire; only a `CreditResponse` grant puts credits back. Charging on the response instead leaves every in-flight request invisible, so concurrent pipelined streams over one connection each spend the same budget and blow past the server's window. MS-SMB2 § 3.3.1.1 lets a server drop such a client; a QNAP TS-464 instead stopped answering while TCP stayed `ESTABLISHED` (2026-07-31, reproduced twice). A short send parks on a bounded wait and surfaces `Error::CreditStarvation` rather than hanging. Spans `client/credits.rs` + `client/connection.rs` + the pipelined reads in `client/tree.rs` and `client/stream.rs` + `client/write_pipe.rs`.
15. **A silent server must not hang a caller** ✅ -- `Connection::await_response` gives up after 30 s without a sign of life. The clock measures silence, not elapsed time: it starts when the frame reaches the wire (`mark_sent`) and interim `STATUS_PENDING` frames refresh `Waiter.last_activity` (MS-SMB2 § 3.2.5.1.5), so an acknowledged operation is never cut short however long it runs — that refresh is the whole reason the deadline can be this short. Long-poll CHANGE_NOTIFY is exempt. See `client/CLAUDE.md` § Response deadline.
16. **Getting ONTO the wire is bounded, not just getting a reply** ✅ -- A dedicated writer task (`client/connection.rs`
    `writer_loop`) owns the transport's write half; callers hand over whole frames through an `mpsc` queue and never
    touch the socket. Every other deadline in this crate starts once the server has been asked, so a socket that stopped
    accepting writes while TCP stayed `ESTABLISHED` was invisible to all of them: a 2026-08-01 Cmdr wedge sat frozen 40
    minutes with ~700 requests registered as in-flight and zero bytes sent, and neither the response deadline nor the
    credit bound could fire because both live downstream of the send. The writer task times each frame out
    (`Error::SendTimeout`, 20 s default, longer only while the socket still takes bytes or the server still answers) and tears the connection down, because a write abandoned partway leaves half a
    frame on the wire. Handing over whole frames also removes a second hazard: a caller cancelled between
    `TcpTransport::send`'s length-header write and its body write used to desynchronize the stream permanently, and
    consumers cancel routinely. The wait for the writer's ack ends when the writer does, not only when it answers: a queue
    slot reserved before the connection died still takes a frame afterwards, and that request used to wait forever
    (issue #76). A write that fails outright tears the connection down the same way, so the caller whose
    frame it was gets `Error::SendFailed` (`ErrorKind::ConnectionLost`, the OS error as its source), never the raw
    `Error::Io`, which reads as "the connection may be fine". Spans `client/connection.rs` + `transport/tcp.rs`.
17. **Waiters deregister on drop** ✅ -- registering a request returns a `WaiterGuard` whose `Drop` removes the map entry, so
    an aborted caller (the common `tokio::spawn` + `abort()` shape) leaves nothing behind. Previously only the response
    deadline ever removed a waiter, which inflated `outstanding_requests()` with long-dead requests and made
    `reserve_credits`' "is anything outstanding that could bring a grant back?" check permanently true, so real
    starvation waited out the full deadline instead of failing fast. A bounded ring of abandoned MessageIds keeps
    `responses_late_after_drop` distinguishable from `responses_stray`. A guard deregisters only the waiter it
    registered, matched by a serial as well as the MessageId, because MessageIds restart after a revival and a
    guard can outlive its session. See `client/connection.rs`.
18. **Share-enum responses split two ways** ✅ -- A srvsvc `NetShareEnum` reply can arrive as multiple DCE/RPC fragments (MS-RPCE 2.2.2.6, `PFC_LAST_FRAG` only on the last) and/or as `STATUS_BUFFER_OVERFLOW` pipe reads (MS-SMB2 3.3.5.10) when it exceeds one read buffer. `client::shares::read_pipe_message` follows the overflow chain; `rpc_bind_and_request` loops `rpc::parse_response_fragment` until the last fragment, then NDR-decodes the joined stub. Treating either as a hard error (the old behavior) truncated or failed listings on servers that chunk large replies. Spans `rpc/` + `client/shares.rs`.
19. **A deadline cannot tell slow from dead; ECHO can** ✅ -- A response deadline has to be sized for the slowest thing a healthy server does without a word, which makes it a poor detector of a dead one: too short and a large write to a loaded spinning-disk NAS is killed, too long and a dead session freezes a transfer. SMB2 ECHO (MS-SMB2 § 2.2.28) touches no share, handle, or disk, so an answer means the server is processing requests, full stop. **The keepalive tells the response deadline whether the server is alive; an alive server gets more time.** That is all of it: `client/connection.rs` `keepalive_loop` probes a connection that has gone quiet with work outstanding (5 s, on by default, `Connection::set_keepalive`), and a request on a connection it has just proven alive gets 6× the deadline before being abandoned. ❌ A missed probe is never a verdict -- it withholds the extension and nothing more -- because a real NAS drops probes precisely when it is busy writing, which is exactly when a transfer is running (QNAP TS-464 under write load, 2026-08-02). It measures *silence*, so a busy connection never probes and an idle one is not probed either. Two more traps it is designed around: a probe that cannot get a credit is skipped and never counted against the server, and getting the probe onto the wire stays the send deadline's problem. What still declares a session dead is `Connection::await_response`, and only when BOTH hold: a request ran out of its full deadline AND the connection put nothing at all on the wire meanwhile though it had its chance (a probe still behind our own draining backlog has asked nothing, issue #67; every case with its time: `client/LIVENESS.md`) (`Error::ServerUnresponsive`, every waiter told at once so `reconnect_if_needed` has something to revive). CHANGE_NOTIFY is exempt from the *request's* deadline but bounded by the connection's silence the same way, since nothing else can tell a `Watcher` its session died -- which means `Watcher::next_events` has to finish through `await_response` like everything else; a bare `WaiterGuard::recv()` is unbounded and skipped the whole mechanism (measured 2026-08-02: 90.3 s of silence, 17 consecutive unanswered probes, watcher none the wiser). Spans `client/connection.rs` + `client/credits.rs`; see `client/CLAUDE.md` § Liveness.
20. **A dead connection comes back under the handles that outlived it** ✅ -- `FileWriter`, `FileReader`, `Watcher`, and every pipelined task own a `Connection` clone, so a reconnect that minted a *new* `Connection` would leave all of them permanently dead and make the consumer rebuild the world. `Connection::reconnect_if_needed` swaps the transport in place under the shared `Arc<Inner>` and erases every scrap of the dead session (credits, message ids, signing keys, negotiated sizes, tree ids), then rebuilds all four background tasks -- three of which exit for good on `disconnected`, so a revival that only replaced the socket would come back with no keepalive and no stale-request warning, silently. One dial serves a whole pipeline's worth of callers. Every bound lives in `ReconnectPolicy`: the wall-clock budget wraps the ENTIRE revival (a per-attempt timeout multiplies by the attempt count, and an attempt that parks forever never reaches the second one), and a failed revival's verdict stands for a cooldown so 32 callers don't each pay the budget. ❌ `execute` never reconnects on your behalf: re-issuing an arbitrary request against a new session is a data-safety call only the layer that knows the operation's semantics can make. Spans `client/connection.rs` + `client/mod.rs` + `client/credits.rs`; see `client/CLAUDE.md` § Reconnection.
21. **A reclaimed durable handle is proven, never assumed** ✅ -- Writing into the wrong file is far worse than a failed transfer, so `Tree::reclaim_durable_handle` needs two independent proofs: the `CreateGuid` the server matched (MS-SMB2 § 3.3.5.9.12), and a compounded `QUERY_INFO` saying which file the handle points at, read at open and again after the reclaim. Either one missing means the handle is closed and the transfer restarts. SMB 2.1's v1 durable handles are deliberately unimplemented (server-allocated `FileId` only, nothing the client contributed). Two findings a mock could never have surfaced, both verified against Samba 4.20.6 on 2026-08-02: a reclaim carrying any other create context is rejected outright (so the identity check cannot ride on the `QFid` context), and `FileIdInformation` (class 59) is answered `STATUS_INVALID_INFO_CLASS` (so it uses class 6 plus `FileFsVolumeInformation`). The batch oplock durability requires bills other clients ~35 s per unanswered break, so breaks are acknowledged, which ends the durability: a durable reader survives a reconnect only until another client opens the file, then `reopen_file_reader` falls back to a path open plus its version check (no leases here). Spans `msg/create_context.rs` + `client/durable.rs` + `client/connection.rs`; see `client/CLAUDE.md` § Durable handles.

22. **A long poll can die on its own, and only a cycle can heal it** ✅ -- Every liveness verdict in this crate is about the CONNECTION (`quiet_for`, the ECHO probes, `unresponsive_for`, and the long-poll bound built on them), so a server that keeps answering everything while it has quietly forgotten one CHANGE_NOTIFY reads as perfectly healthy by all of them. A QNAP TS-464 held two subscriptions for 6,186 s that way while `fs_info` on the same connection round-tripped in 4 ms (2026-08-03). ❌ There is nothing here to detect: a forgotten subscription and an untouched directory are the same observation, so any heuristic that "notices" one also kills healthy watches. What fixes it is refusing to trust a single subscription indefinitely — `Connection::set_long_poll_refresh` (10 min, on by default) retires each one and issues a replacement, first so the wire is never unarmed, then CANCELling the retired ones with the `AsyncId` the server assigned (MS-SMB2 § 3.2.4.24; a cancel without it matches nothing and the server keeps the subscription). Counted as `long_poll_refreshes`, which is a handover count and never a fault count. Spans `client/connection.rs` + `client/watcher.rs`; see `client/CLAUDE.md` § The long-poll refresh cycle.

23. **A filename SMB2 refuses is mapped, not rejected -- and the table is an interop contract, not a choice** ✅ -- Eight ASCII characters (`"`, `*`, `:`, `<`, `>`, `?`, `\`, `|`), the control characters, and a trailing space or period are illegal in an SMB2 name, so a share simply cannot hold `"how are you?".json` verbatim; the server answers `STATUS_OBJECT_NAME_INVALID` and nothing can retry it. `src/name.rs` substitutes each into the Unicode private-use area at U+F000 on the way out and back on the way in, which is what every SMB client carrying POSIX names has done since Services for Macintosh. ❌ **Don't "improve" the table.** Its whole value is that a file written here and the same file written by macOS Finder land on the same on-disk name; a different-but-reasonable mapping makes two clients disagree about what a share contains. It was derived by creating probe files through a macOS `/Volumes` mount and reading the on-disk bytes over SSH on a QNAP TS-464 (2026-08-05), and `src/name.rs` pins those bytes in both UTF-16LE and UTF-8 so it cannot drift. Three constraints that are easy to get wrong: the trailing rule takes the **last character of each component only** (`"a.. "` maps one character); `/` is the only separator a caller can write, because a `\` has to be available as a name character to map to U+F026; and **encode and decode must stay symmetric across every site** -- an asymmetry is worse than no mapping, since a listing would hand back a name the next CREATE cannot open. Spans `src/name.rs` + `client/tree.rs` (`format_path`, directory-listing parse) + `client/watcher.rs` + `client/mod.rs` (the DFS referral path); the fixture that proves Finder parity in CI is `tests/docker/internal/smb-weirdnames`. Below the table sits a second, independent codec for names that aren't valid UTF-16 at all (an unpaired surrogate, which NTFS will store and no `String` can hold): `name::from_utf16` spells each such unit as a NUL plus U+10E800 + (unit − 0xD800), and `name::to_utf16` turns it back. It lives in `pack`'s `read_utf16_le` / `write_utf16_le` and every hand-rolled UTF-16 decode (`watcher.rs` `decode_utf16le`, `msg/dfs.rs`), so it covers every path method with no signature change. ❌ A new UTF-16 decode or a length computed with `encode_utf16()` beside a `write_utf16_le` must go through them, or the escape goes out as two code points and the length lies. ❌ Never decode a name with `String::from_utf16` (one odd name fails a whole listing) or `from_utf16_lossy` (U+FFFD can name a sibling). NUL is the marker because no real file name holds one, which is why the scheme doesn't reserve U+10E800–U+10EFFF on its own: a real one, not behind a NUL, still travels as itself.

24. **Silence you weren't listening to is not evidence** ✅ -- Every liveness clock here measures wall time, which quietly assumes the process was running to hear the silence it is measuring. It isn't always: a system sleep, an App Nap, or a machine starved by a parallel build stops the loops while `Instant` keeps advancing, and the wire then reads as silent for minutes because nobody was listening. Cmdr hit this three times in twelve minutes on 2026-08-08 (62 s, 175 s, 355 s of a fully frozen process, each ending in a declared-dead session against a NAS that had been answering the whole time); a closed laptop lid is the same shape, so it is a user-facing case rather than a dev-box one. `Inner::forgive_scheduling_stall` catches it with the one witness available for free: cadence. Every loop on a connection wakes on a `keepalive_tick` or faster, so a gap since the last one that exceeds the probe threshold on top of the tick is us, not the server -- and forgiving it shifts `last_frame_at` and every waiter's timestamps forward by the gap, which is exactly the statement "nothing aged while we were gone". ❌ Don't leave the check to the keepalive task alone: every wait loop wakes from the same stall at the same instant, so `await_response` and `await_long_poll` each call it before reading any clock (it is idempotent; whoever arrives first corrects). ⚠️ It forgives, it never exonerates -- the probes restart with the clocks and a genuinely dead server is declared dead one budget later, because suppressing the verdict would trade a false death for a permanent hang. Counted as `scheduling_stalls`, logged at `info`. Spans `client/connection.rs`; see `client/CLAUDE.md` § Liveness.

25. **A DFS namespace root is not a share, and `STATUS_BAD_NETWORK_NAME` means three different things** ✅ -- `\\<domain>\<namespace>` is MS-DFSC § 2.2.1.4's *preferred* form for a domain-based namespace, and it cannot be tree-connected: it is not a share on the server answering that name, so the server refuses it with `STATUS_BAD_NETWORK_NAME` (MS-SMB2 § 3.3.5.7 requires exactly that, so it is a contract, not a Windows quirk). The reactive DFS path keys off `STATUS_PATH_NOT_COVERED`, which a server can only send once a share has tree-connected, so the whole resolver was unreachable for this shape and a consumer read it as "the server exists, the share does not" — the one thing that isn't true. `SmbClient::connect_share` now answers that refusal with a ROOT referral over IPC$. Three traps, all of them load-bearing: ❌ **nothing may gate on `ServerType`** — Samba answers a root referral with `0` and header flags `0x02` where Windows answers `1` and `0x03` (verified against Samba 4.20.6, 2026-09-16), so a client requiring the Windows values works against Windows and silently refuses every Samba namespace; ❌ **a failed referral must never replace the original error**, because the overwhelmingly common cause of `STATUS_BAD_NETWORK_NAME` is a mistyped share name and telling that person about DFS is worse than telling them nothing (only `Error::DfsNoReachableTarget` — the namespace is real, its storage is not reachable — reports differently); and the same status *also* carries an `SMB2_ERROR_ID_SHARE_REDIRECT` error context for scale-out cluster redirection (MS-SMB2 § 2.2.2.2.2), an unrelated mechanism this crate doesn't implement, which `Tree::connect` separates out as `Error::ShareRedirected` so the DFS trigger can't fire on it. Spans `client/mod.rs` + `client/dfs.rs` + `client/tree.rs` + `msg/dfs.rs`; see `client/CLAUDE.md` § DFS.

26. **A response still arriving is the server talking** ✅ -- A transport hands over a frame only once it is whole, and TCP delivers in order, so a large response trickling in over a slow link holds the whole inbound stream: an 8 MB READ at 200 KB/s is 40 s during which nothing else can arrive, ECHO replies included. With only whole frames feeding the liveness clock, that looked like 40 s of total silence with every probe unanswered, and the read ended in `Error::ServerUnresponsive` with the connection torn down under every other caller. `TcpTransport` now publishes each socket read to a `ReceiveProgress` (counts and a timestamp, never the unverified bytes), and `Inner::last_heard` folds it into the liveness clock. The same counts are what `Connection::inbound()` and `Connection::liveness()` expose to consumers. ❌ The `Arc<T>` blanket impl must forward `receive_progress`, or every `Connection::connect` quietly loses it. Spans `transport/progress.rs` + `transport/tcp.rs` + `client/connection.rs`; see `client/CLAUDE.md` § Liveness, including the known limit it leaves.

27. **A download's queue is latency for everything else on its connection** ✅ -- READs answer in order on one TCP stream, so a `stat` sent during a download waits behind every byte already queued: 23 s behind one 8 MB READ at 375 KB/s, 11.7 s behind eight 512 KiB READs. No fixed chunk or window is right on both a fast and a slow link, so `Tree::download` sizes its window to the link (`client/read_ahead.rs`), and `next_chunk` is cancel-safe because consumers drop it in `select!`. The window's margin (its headroom) is learned per connection from how late answers come, scored in arrival order so Samba's reordering doesn't read as jitter. A consumer choosing "one compound READ or stream?" asks `Connection::quick_read_limit`, which applies a fixed 250 ms frame budget, deliberately not the learned headroom. Uploads have the same problem the other way round (a `stat` waited 23 s behind an 8 MiB upload at 375 KB/s) and the same fix: every pipelined upload runs on `client/write_pipe.rs`, paced by the same `Window`, with `Connection::quick_write_limit` as the one-frame cut-off. See `client/CLAUDE.md` § Streaming download entry points and § Uploads.

28. **A socket closes when the connection is finished with, not when the server says so** ✅ -- Two tasks hold the transport (the writer and the receiver), and neither may outlive the connection or the other. Every background task holds a `Weak<Inner>`, because only `Inner::drop` stops them and a strong one is a cycle: a dropped connection used to keep its socket until the server hung up, which a server with no idle reaping never does (78 open sockets in a consumer after ~60 mount/unmount cycles, 2026-09-23). And a per-generation `SocketLife` makes either task's exit end the other, and `fan_error_to_waiters` end both, so a dead connection holds no socket (a server hang-up used to leave it in `CLOSE_WAIT`). Spans `client/connection.rs` + `transport/tcp.rs`; see `client/CLAUDE.md` § Socket lifetime.

29. **Whether a response is signed is not the server's to say** ✅ -- On a signed session every response is verified except the two MS-SMB2 § 3.2.5.1.3 exempts: an interim `STATUS_PENDING` and an unsolicited oplock break (MessageId `0xFFFF_FFFF_FFFF_FFFF`). ❌ Never gate verification on the header's `SMB2_FLAGS_SIGNED`: that bit travels in the same untrusted bytes as the payload, so an on-path attacker clears it and rewrites the response, and a client that believes the flag never checks. That is exactly what issue #5 demonstrated with a proxy rewriting a READ against Samba. ❌ Nor does a good signature make it a response: HMAC-SHA256 and AES-CMAC use one key for both directions, so our own request sent back verifies and reads as success. `inspect_sub_frame` refuses anything without `SMB2_FLAGS_SERVER_TO_REDIR` first, unsolicited notifications aside. The comparison is constant-time (`ctutils`), since `!=` stops at the first wrong byte. A refused response fails its request with `Error::SignatureInvalid` (its own `ErrorKind`), and the connection stays up. Mock tests follow from it: a mock session that isn't guest has signing on, so its canned unsigned responses are refused; `make_mock_client` declares a guest session for that reason. Spans `client/connection.rs` (`inspect_sub_frame`) + `crypto/signing.rs`.

30. **The response that turns signing on has to prove itself first** ✅ -- Pitfall 29 only protects a session that signs, and whether it signs (`IS_GUEST`, `IS_NULL`) or encrypts (`ENCRYPT_DATA`) is decided by the final SESSION_SETUP response, which arrives before any key is active, so `inspect_sub_frame` never checks it. An on-path attacker setting `IS_GUEST` there switches signing off for the whole session. `session.rs` `authenticate_final_response` runs after key derivation and before anything reads the flags: a login naming an account refuses a guest or anonymous session outright (MS-SMB2 § 3.2.5.3.1), then on SMB 3.x requires the response signed and verifies it with the new signing key (on 3.1.1 that key comes from the preauth hash, so it vouches for the negotiation too); on 2.x it verifies only a response flagged signed, since with guest refused there is nothing left there to downgrade. An empty username is a guest login the caller asked for and skips all of it; a login named `Guest` (any ASCII case, exactly) may be answered with a guest or anonymous session too, since that's what it asks for, and is verified like any account if the server grants a full one instead. Two things that are easy to get wrong: the success response is NOT in the preauth hash (pitfall 1), yet it IS what gets verified, with its own MessageId in the GMAC nonce; and a genuine guest response is never signed, so the guest check has to come first or a wrong password on a `map to guest = bad user` Samba reads as tampering. The refusals are typed: `Error::GuestSessionRefused` for the guest stand-in, `Error::SignatureInvalid` for an unsigned or wrong final response. That Samba case is a login error rather than a silent guest session (pinned against Docker Samba by `a_named_login_mapped_to_guest_is_refused`). Mock tests follow: `make_mock_client` logs in without a username because its mock grants a guest session, and `session.rs` tests derive the key as a server would (`auth::ntlm::exported_session_key_as_server`) to sign the final response for real. Spans `client/session.rs` + `crypto/signing.rs` + `auth/ntlm.rs` (test support).

31. **A name the server hands back is only as good as the class that carried it** ✅ -- `Tree::resolve` and the `FileReader` / `FileWriter` opens ask for the stored name of what the server opened, and a policy check trusts that answer, so a wrong one is a security bug, not a cosmetic one. Class 48 (`FileNormalizedNameInformation`) is share-relative by spec and is trusted as sent. Class 18's name (`FileAllInformation`) is the fallback, and ❌ an EMPTY class 18 name means "not answered" (MS-SMB2 § 3.3.5.20.1: a server SHOULD send it empty, and current Windows does), never the share root; a filled one has an unspecified root, so only as many trailing components as the caller asked for are kept. A `STATUS_BUFFER_OVERFLOW` name is truncated and never used. The compound order also matters, because a server MAY fail every related op after a failed one (MS-SMB2 § 3.3.5.2.7.2): class 48 goes last so a refusal can't take the metadata or the fallback down, and the CLOSE it drags along gets a standalone one. The reader and writer opens put the two identity queries (class 6, `FileFsVolumeInformation`) BEFORE the names, because a reader's version check and a durable reclaim stand on them; a server refusing either and cascading takes the name down with it, which is an accepted tradeoff (`resolved_path` is then `None`, never wrong). Spans `client/resolve.rs` + `client/stream.rs` + `client/tree.rs`; see `client/CLAUDE.md` § Resolving names.

32. **A runtime call outside `rt/` compiles everywhere and works only on tokio** ✅ -- `tokio::spawn`, `tokio::time::sleep` / `timeout`, `tokio::net`, and `tokio::io` all build fine in a default build and panic on a smol consumer with "there is no reactor running" (issue #1, which the README's "runtime-agnostic" claim had invited). ❌ So nothing outside `src/rt/` calls them; `tokio::sync` is the exception and stays everywhere, because it works on any executor. The guard is the smol-only build in `just clippy` and CI, which leaves tokio's `time`, `net`, `io-util`, and `rt` features off so a stray call fails to compile. Two semantics the rest of the crate leans on and `rt` preserves on smol: ❌ a dropped `TaskHandle` detaches and only `abort()` stops the task (smol's own `Task` cancels on drop, which would silently stop a connection's writer or receiver), and a dropped TCP write half shuts the write side down (pitfall 28's socket lifetime assumes it). Spans `rt/` + `client/connection.rs` + `transport/tcp.rs` + `auth/kerberos/kdc.rs`; see `src/rt/CLAUDE.md`.

33. **An op that can go async ends its compound, and a FLUSH always can** ✅ -- MS-SMB2 § 3.3.5.2.7 lets a server fail a compounded operation that needs asynchronous processing, and both families do unless it's last in the chain: Windows (Vista / Server 2008 and later) answers `STATUS_INTERNAL_ERROR` (product behavior note 266), and so does Samba from 4.4 (when SMB2 FLUSH started fsyncing in a thread pool) through 4.15 and early 4.16.x / 4.17.x (Samba bug 15172, fixed by running a mid-chain FLUSH synchronously). On those Samba builds the refusal is fatal: it frees the FLUSH request while its fsync is still running, smbd panics when the fsync finishes (`Bad talloc magic value - access after free`), and the client sees a TCP reset 10–100 ms later. That is what killed small-file copies to an older-firmware NAS (a Cmdr user, 2026-10-19) and the Pi's Samba 4.9.5 (`docs/notes/samba-4.9-compound-write-crash.md`), and no client-side reaction can save the connection once the refusal is sent. So `write_file_compound` sends CREATE + WRITE + FLUSH with the FLUSH last, then a standalone CLOSE (two round trips), on every server, with nothing to learn per connection. `write_file_then_rename` sends the same first frame and puts its rename in the second, with the CLOSE. The one exception is a caller's explicit opt-in for a server it knows, `ClientConfig::one_frame_small_writes` (or `Connection::set_one_frame_small_writes`), which adds the CLOSE to the chain. ❌ Never turn it on from a guess (a dialect, a server string, one write that worked): on the wrong Samba the first refusal kills the connection. ❌ Never put a FLUSH, or anything else that can go async, anywhere but last in a new compound; a compounded WRITE, READ, or CLOSE didn't go async on Windows Server 2022 (2026-09-23), and Samba forces a compounded READ or WRITE synchronous. The `smb-samba415` Docker fixture pins it against a real Samba 4.15.13. Spans `client/small_write.rs` + `client/tree.rs` + `client/connection.rs` (`compound_write_limit`); see `client/CLAUDE.md` § Compound requests.

34. **A transfer's rate is the link's only when the pipe was full, and only when timed at the wire** ✅ -- The rate a download or upload leaves on the connection feeds `quick_read_limit` / `quick_write_limit`, so reading it low streams files one frame would move twice as fast, and reading it high compounds files the link can't move quickly (the head-of-line blocking pitfall 27 is about). Two traps, both measured in the `read_ahead.rs` simulator: a gap between answers measures the link only if the later request was already queued at the server (sent at least one RTT before the earlier answer arrived), or a 4 MiB download at +60 ms on ~1 GB/s shares ~24 MB/s; and an answer has to be timed when the receiver task read it, not when the consumer took it, or a consumer catching up after a stall shares 365 MB/s on a 50 MB/s link. The stamp travels crate-privately (`Routed.arrived_at` → `WaiterGuard::arrived_at`); ❌ never on the public `Frame`. An error in the RTT only lowers the estimate, by construction. Spans `client/connection.rs` + `client/read_ahead.rs` + `client/stream.rs` + `client/write_pipe.rs`; see `client/CLAUDE.md` § Streaming download entry points.

35. **A handle outlives its session, and its ids don't** ✅ -- Pitfall 20's in-place revival is why every `FileReader`, `FileWriter`, `FileDownload`, `FileUpload`, and `Watcher` still has a working connection after a reconnect, and it's also the hazard: their tree id and file id belong to the dead session, the new one numbers its own from scratch, and the same file id can name a different file there. So each sends through `Connection::pinned_to_session`, a clone pinned to the generation AND session id it had before the CREATE (the generation ticks only after a whole revival, so it still matches mid-handshake; a second `Session::setup` changes only the session id). Once either moves, every request fails with `Error::HandleInvalidated` before it spends a credit, and `Connection::enter_session` takes the session id, the `MessageId`, and the writer's queue in one step, so a request a revival overtakes while it's being built goes nowhere near the new socket. ❌ Pin before the CREATE, never after: a revival between the two would pin the dead file id onto the new session. Closing such a handle sends nothing, touches no connection-wide bookkeeping (a reclaim can register the same file id for the new session's open, and a stale close forgetting its oplock left the live open's breaks unanswered), and succeeds. A `Tree` is the same kind of handle: `Tree::connect` pins it (connection identity included, so a DFS target's tree sent on the primary is refused too), every `Tree` method sends through `Tree::pinned_conn`, handles inherit the tree's pin, and `SmbClient`'s replaying calls heal a stale tree through `recover_tree`. The IPC$ tree behind share listing and DFS referrals is pinned likewise. Durable handles keep their own reclaim flow (pitfall 21). Spans `client/connection.rs` + `client/tree.rs` + `client/stream.rs` + `client/watcher.rs` + `client/mod.rs` + `client/shares.rs` + `client/dfs.rs`; see `client/CLAUDE.md` § Reconnection.

36. **A resumed upload is proven, never assumed** ✅ -- Pitfall 21 for the case with no durable handle: a crash or a dead session, then `resume_file_writer` from a `WriteCheckpoint`. Opening the path at an offset and writing (what `create_file_writer_at` does) turns a file replaced, truncated, or deleted meanwhile into a corrupt one, silently. So the checkpoint carries the file's `FileIdentity` (class 6 + `FileFsVolumeInformation`, compounded onto the writer's own CREATE, which Samba and the QNAP answer on a write-only handle), and the resume opens with `FileOpen` (never creating), compounds the same pair, and refuses before any WRITE unless the identity matches in full (`FileIdentity::is_proof`: no zero half, since nothing else vouches for it here) and the file is at least the checkpoint long. A longer file is the crash's unflushed tail, trimmed at `finish`. The checkpoint's offset is only as good as the confirmations under it, which is why `WritePipe` refuses a short WRITE outright. Spans `client/stream.rs` + `client/resolve.rs` + `client/durable.rs` + `client/write_pipe.rs` + `error.rs`; see `client/CLAUDE.md` § Resuming an upload.

37. **A dropped handle closes, in order, and only once** ✅ -- Every type owning an open handle (`FileWriter`, `FileReader`, `FileUpload`, `FileDownload`, `DirectoryReader`, `Watcher`) closes it when dropped still open, because consumers drop them routinely (a copy driver stopping on its first failure) and a handle left open locks the file against the consumer's own cleanup for the rest of the session (`STATUS_SHARING_VIOLATION` on the temp file it just wrote, Cmdr 2026-10-19). `Drop` can't await and a spawned CLOSE races the owner's next request, so `Tree::close_dropped_handle` builds the CLOSE synchronously (`Connection::dispatch_without_waiting`: a credit and a queue slot taken without waiting, then the signed frame queued for the writer task) and it reaches the server after the handle's own requests and before anything sent after the drop. With no credit or queue slot on hand (a writer dropped with its WRITEs in flight), `Connection::defer_close` holds its place in line instead, and every path that takes credits sends the deferred CLOSEs first (`send_deferred_closes`, via `reserve_credits_in_turn`); a spawned task only covers the case where nothing else is sent (issue #63: a spawned CLOSE alone lost the race to the next delete now and then). ❌ Never a second CLOSE: each type marks its CLOSE started before sending it, and `Drop` respects that even when the CLOSE's future died before its frame got out, because the server may have handed the same file id to a new open (Windows reuses volatile ids) and a stray CLOSE would close it. An `async fn` dropped between its CREATE and CLOSE closes too (issue #24): before the CREATE's answer is claimed the connection closes it (`OrphanedOpen`), and after it an `OpenHandle` armed at the answer does, for every method that awaits before its own CLOSE. Spans `client/stream.rs` + `client/tree.rs` + `client/connection.rs` + `client/directory.rs` + `client/watcher.rs` + `rt/`; see `client/CLAUDE.md` § Dropping a handle.

38. **A path names the link, never what it points to** ✅ -- A Windows junction lists as an ordinary directory, and a CREATE without `FILE_OPEN_REPARSE_POINT` opens its *target* (MS-SMB2 § 2.2.13), so a consumer recursing a delete walked into a junction and deleted the target's files, and the crate's own `delete_directory` on a junction to an empty folder deleted the folder. Two halves, both load-bearing: a listing says what it is (`DirectoryEntry::reparse_tag`, read from the `EaSize` slot MS-FSCC § 2.4.8 reuses for the tag; `is_link` tests the Name Surrogate bit, so dedup and cloud-files placeholders, which carry the reparse bit too, stay ordinary files), and every call that describes or changes the entry a path names (`stat`, `delete_*`, `rename`, `set_times`) opens the reparse point itself, as Windows' own `DeleteFile` and `MoveFileEx` do. `delete_link` deletes one with no file-or-directory condition, since Samba reports a symlink as a file. Reads, writes, and listings still follow. The Windows side is spec-derived (no Windows server in the test matrix); on Samba the flag is what stops a symlink delete taking the target's file on 4.23, and 4.20 ignores it (`docs/notes/samba-symlinks-and-reparse-points.md`). Spans `msg/directory_info.rs` + `client/tree.rs` + `client/times.rs` + `types/reparse.rs`; see `client/CLAUDE.md` § Reparse points.

39. **A referral is the server telling this client where to send its password** ✅ -- Following a DFS referral dials the host it names and signs in there, and the referral comes from the server, so a malicious share can name a machine of its own and collect the credentials. `ClientConfig::dfs_target_policy` stands in between, defaulting to `SameServerOnly`: a different host gets nothing, not even a TCP connect, and the call answers `Error::DfsTargetNotAllowed`. ❌ Nothing but `ensure_connection` may dial a target, and a target's reviver asks too. ❌ "The same server" takes proof (ASCII case, one trailing dot, an IP's spelling, same port), since a wrong "same" hands a password to a stranger. Spans `client/dfs_policy.rs` + `client/mod.rs`; see `client/CLAUDE.md` § DFS.

40. **A stream name travels apart from its path, and a stream CREATE can create the file** ✅ -- `encode_path` maps every `:` to U+F022 because a `:` in a file name is legitimate (pitfall 23), so `f.txt:stream` in a path is one ordinary name. ❌ Never let `:` through it: `Tree::stream_wire_name` joins `format_path(path)` and `encode_name(stream)`, which also gets DFS right and is exactly what macOS `smbfs` sends for `com.apple.metadata:_kMDItemUserTags`. Mapping the stream's own `:` also means no stream name can reach `::$DATA`, so `delete_stream` can't delete a file; an empty name is refused because `f.txt:` would name the file. And `FILE_OVERWRITE_IF` on a stream of a missing file creates the file, so `write_stream` probes first; only `set_xattrs_on_new_file` skips the probe, and it's documented as for a path the caller just made. Spans `name.rs` + `client/streams.rs` + `client/xattr.rs` + `client/batch.rs`; see `client/CLAUDE.md` § Named streams and xattrs and `docs/notes/named-streams-and-xattrs.md`.

41. **Encryption takes a capability bit, a cipher the server picked, and keys of two different lengths from two different keys** ✅ -- Each one failed silently or loudly for months (#32). NEGOTIATE must send `SMB2_GLOBAL_CAP_ENCRYPTION` on every dialect: Samba reads the 3.1.1 cipher context only when it's set, so without it no cipher was picked, `required` refused the session, and `desired` served every encryption fixture in plaintext while its tests passed. The connection's cipher (`negotiated_cipher`) is AES-128-CCM on 3.0 / 3.0.2 when the server granted the bit, and the server's pick on 3.1.1; ❌ never a cipher we chose (the old AES-128-CCM fallback is what hid the missing bit), so a session or share demanding encryption without one fails with `Error::EncryptionUnavailable`. Then the keys: ❌ the signing key is ALWAYS 128 bits, from the first 16 bytes of the authentication's key (`Session.SessionKey`), whatever the cipher; deriving it at 256 bits failed every login to a server that picked AES-256, encrypting or not. And AES-256 encryption keys come from the FULL key (`Session.FullSessionKey`, MS-SMB2 § 3.2.5.3.1), which only differs from the first 16 bytes under Kerberos, so NTLM tests can't catch that one. Every encryption test asserts the connection actually encrypts. Spans `client/connection.rs` + `client/session.rs` + `client/mod.rs` + `crypto/kdf.rs`; see `crypto/CLAUDE.md` § Key derivation and `client/CLAUDE.md` § Encryption.

42. **Below SMB 3.1.1 the negotiation is proven at the first tree connect, or the connection goes** ✅ -- 3.1.1's preauth hash proves the NEGOTIATE exchange; nothing proves an older one, so an on-path attacker taking 3.1.1 and `SMB2_GLOBAL_CAP_ENCRYPTION` out of the request moved a session to 3.0.2 or 2.1, signed but in the clear, against any server accepting an older dialect (Samba's defaults do). `Connection::validate_negotiate` sends the signed `FSCTL_VALIDATE_NEGOTIATE_INFO` (MS-SMB2 § 3.2.5.5) after every successful TREE_CONNECT until one validates, repeating what NEGOTIATE sent from the same constants, and compares the answer with `NegotiatedParams`; anything but a matching signed answer or a signed "not implemented" tears the connection down with `Error::NegotiateValidationFailed`. Samba answers a mismatch by hanging up, so a disconnect during the check is a failure, unless we ended that socket ourselves first (`EndedBy` in `client/connection.rs`). ❌ A new TREE_CONNECT site must call it; ❌ a guest session can't (it doesn't sign), so the check waits for a session that does. `ClientConfig::require_encryption` is the caller-side guard for the same gap: the session encrypts whatever the server asked, or the login fails with `Error::EncryptionRequired`. Spans `client/connection.rs` + `client/tree.rs` + `client/shares.rs` + `client/dfs.rs` + `client/session.rs` + `msg/ioctl.rs`; see `client/CLAUDE.md` § Secure negotiate.

43. **A resumed download vouches only for bytes the caller got, from the version it first opened** ✅ -- Pitfall 36 for the read side: `FileDownload::checkpoint` and `resume_file_download` carry a download across a dropped connection, and a wrong offset or an unchecked file splices two versions into one local copy, silently. So every download opens like a reader (`open_and_name`, `OpenFor::Reading`, the identity in the same compound), the resume runs the reader's own `FileVersion::change_to` and refuses with `Error::FileChanged` before any READ, and the checkpoint keeps the first open's version through every resume. ❌ The offset counts what `next_chunk` returned, never what arrived: a chunk off the wire waits in `ready` (cancel safety), and READs answered out of order wait in their guards. And ❌ a chunk already in hand when the download fails is handed out before the error, never dropped: a revival fails the NEXT READ's send, and dropping the chunk then left a checkpoint 512 KiB ahead of the caller. Spans `client/stream.rs` + `client/reopen.rs` + `client/resolve.rs` + `client/mod.rs`; see `client/CLAUDE.md` § Resuming a download.

44. **Whether a session is anonymous is the client's to know, not the server's to say** ✅ -- An empty username and password log in with the anonymous NTLM AUTHENTICATE (MS-NLMP § 3.1.5.1.2), whose key is no secret (its base key is all zeros), and Samba grants it with no `IS_NULL` flag, which MS-SMB2 § 3.3.5.5.3 makes a MAY. Reading the flags alone, the client took it for a keyed session: it signed, and under `server smb encrypt = desired` (`ENCRYPT_DATA`) it encrypted, and Samba hangs up at the first encrypted request from an anonymous session (§ 3.3.5.2.9). So `NtlmAuthenticator::is_anonymous` goes to `session.rs` `establish`, which neither signs nor encrypts nor keeps a key for it (§ 3.2.5.3.1). Neither a guest nor an anonymous session signs, even for a server that requires signing (§ 3.2.5.3.1: their signing is never required); signing a guest one got its tree connect refused on a signing-mandatory Samba. The same goes for encryption on a guest session, which the client MUST NOT encrypt (§ 3.2.4.1.8). ❌ Don't let `ENCRYPT_DATA` turn on encryption for a session that shares no key with the server. Two Samba limits remain, server-side (Samba 4.20.6): under `desired` it encrypts its own replies to an anonymous session (`smbclient -N` can't read them either), and it exits on an async reply to a guest session. Spans `auth/ntlm.rs` + `client/session.rs`; see `client/CLAUDE.md` § Session setup flow and § Encryption.

45. **A DACL that landed isn't the DACL that was sent, and success doesn't say so** ✅ -- `Tree::set_dacl` puts one file's DACL on another, for a consumer that must not make a private file public by replacing it. Three traps: ❌ `DI` (auto-inherited) never goes out alone, since a server drops it unless `DC` comes along (MS-DTYP § 2.4.6), and the file would stop following its folder. ❌ A descriptor without a DACL must never be set, because it means "everyone may do everything"; `SecurityDescriptor::dacl` is an `Option` so that it can't be. And a server answers success for what it didn't keep (Samba with `nt acl support = no`), or repeats entries it did (a Samba with Unix modes only, so most NAS devices), so `grants_same_access_as` skips a repeat of an earlier entry and the caller reads back. The SET_INFO ends its compound, because it can break a handle lease and wait (pitfall 33). Spans `client/security.rs` + `client/streams.rs` (`query_compound`); see `docs/notes/security-descriptors.md`.

46. **A failed write's file is removed through its handle, or not at all** ✅ -- A delete by name after a failed write can take a file somebody else put there in between, so only smb2 can clean up safely, while the handle is open, and only when the CREATE was `FileCreate`, the one disposition that proves the file is this call's own (a `CreateAction` that contradicts it vetoes the delete), and only when no CLOSE has gone out on the handle, since the file id may be another open's after one. `write_file_compound_exclusive` and `write_file_then_rename` do; `write_file_compound` never deletes, and returns the plain error. `Error::CompoundWriteFailed` carries the `Leftover`. ❌ A caller told `Removed` must not delete by name, so ❌ never report it without the server's yes to both the SET_INFO and the CLOSE; a yes to the first alone, or no answer, is `Unknown`, ❌ never `Kept`. And a new `Error` variant for a WRITE's failure has to go into `FileUpload::failed` and `FileWriter::failed`, or the handle stays open until the writer is dropped. Spans `client/small_write.rs` + `client/stream.rs` + `client/write_pipe.rs` + `error.rs`; see `client/CLAUDE.md` § Compound requests.

47. **An entry in a chain off the wire ends where the next one starts** ✅ -- Directory listings (`msg/directory_info.rs`), change notifications (`client/watcher.rs`), stream lists (`client/streams.rs`), and create contexts (`msg/create_context.rs`) all take their entries off with `pack::take_entry` and read each one from its own slice. ❌ Never read a name from the rest of the buffer: every entry could then claim all of it, and the copies grow with the square of the reply. An offset past the end is an error rather than the end of the chain, as in Samba's client, since whatever it skipped would go missing without a word. DFS referrals (`msg/dfs.rs`) are the exception, because their entries share strings by design, so a cap on the total bounds them. A new list parser needs one or the other.

## Testing

See `tests/CLAUDE.md` for the full testing guide. Quick reference:

- `cargo test` — unit tests (~1,000), no server needed
- `just check` — fmt + clippy + tests + doc
- `cargo test -p smb2 --test integration -- --ignored` — real NAS/Pi tests, opt-in (needs `.env` and the NAS scratch share)
- `just test-docker` — Docker container tests, then the smol suite on a smol-only build (needs Docker, ~28s locally)
- `just test-consumer` — Consumer integration tests (needs Docker, ~30s locally)
- `just test-cli-e2e` — the CLI binary against the `smb-auth` fixture (needs Docker, ~2s locally)

`tests/docker/start.sh <profile> [service ...]` brings up only the named services, which is how the CLI suite
starts one container rather than 16.

### Docker test containers

31 Samba containers in `tests/docker/internal/`, exercising the full protocol stack:

| Container             | Port  | What it tests                                 |
|-----------------------|-------|-----------------------------------------------|
| smb-guest             | 10445 | Guest access, basic operations                |
| smb-auth              | 10446 | NTLM authentication; also a hidden `archive$` share for `list_shares_with` |
| smb-auth-smb302       | 10470 | smb-auth capped at SMB 3.0.2 (compose `--option`): an honest negotiation below 3.1.1 validates |
| smb-auth-smb21        | 10471 | smb-auth capped at SMB 2.1: the same, and `require_encryption` refuses it |
| smb-anonymous         | 10472 | `map to guest = never`: only an anonymous login reaches the guest share, and it never signs or encrypts |
| smb-guest-desired     | 10473 | `map to guest = bad user` + `server smb encrypt = desired`: a guest session flagged `ENCRYPT_DATA` stays in the clear |
| smb-guest-signing     | 10474 | `map to guest = bad user` + `server signing = mandatory`: guest and anonymous sessions work unsigned |
| smb-encryption-desired | 10469 | Default dialects, `server smb encrypt = desired`: a rewritten NEGOTIATE (through an in-test proxy) fails the negotiation check, and `require_encryption` refuses it |
| smb-signing           | 10447 | Mandatory signing (server rejects unsigned)   |
| smb-signing-hmac      | 10468 | SMB 3.1.1 signed with HMAC-SHA256 only: the client signs with the server's pick from `SMB2_SIGNING_CAPABILITIES` |
| smb-readonly          | 10448 | Write/delete return clean NTSTATUS errors     |
| smb-ancient           | 10449 | SMB1 only, clean protocol rejection           |
| smb-flaky             | 10450 | 5s up / 5s down, reconnect behavior           |
| smb-slow              | 10451 | 200ms latency, pipelining under delay         |
| smb-encryption        | 10452 | Mandatory encryption (AES-128-GCM, SMB 3.1.1) |
| smb-50shares          | 10453 | 50 shares, RPC enumeration at scale           |
| smb-manyshares        | 10458 | 200 long-comment shares, multi-fragment srvsvc reassembly |
| smb-maxreadsize       | 10454 | 64 KB max read/write, chunking edge cases     |
| smb-encryption-aes128 | 10455 | Mandatory encryption (AES-128-CCM, SMB 3.0.2) |
| smb-encryption-required | 10465 | Global `server smb encrypt = required`: refused at setup unless NEGOTIATE carries the ENCRYPTION capability |
| smb-encryption-aes256 | 10466 | AES-256-GCM only, not required: an AES-256 session signs (128-bit key), and an encrypting share round-trips |
| smb-encryption-aes256-ccm | 10467 | AES-256-CCM only, required for the session |
| smb-weirdnames        | 10459 | Names carrying SMB2-illegal characters, seeded as the exact private-use bytes macOS writes |
| smb-dfs-root          | 10456 | DFS *link* inside a real, tree-connectable share (the `STATUS_PATH_NOT_COVERED` path) |
| smb-dfs-target        | 10457 | DFS target server with actual files            |
| smb-dfs-namespace     | 10460 | DFS *namespace root*: `msdfs proxy` makes TreeConnect refuse with `STATUS_BAD_NETWORK_NAME`, and only a V3 root referral over IPC$ says where the storage is. Plus a plain share, so a test can prove an ordinary connect still costs nothing |
| smb-dfs-failover      | 10461 | Two root targets, the first unreachable: multi-target failover and the `TargetHint` that remembers which one worked |
| smb-smallcredits      | 10462 | `smb2 max credits = 64`: the credit ceiling, fail-fast on unfundable charges, chunks sized to the window |
| smb-fruit             | 10464 | `catia fruit streams_xattr`: named streams, macOS xattrs, FinderInfo in `AFP_AfpInfo` |
| smb-acl               | 10475 | Permissions three ways, one share each: whole Windows ACLs (`acl_xattr`), Unix modes only (Samba's default), and none; two accounts. Plus `tiny`, a 1 MiB disk that a test can fill |
| smb-samba415          | 10463 | Samba 4.15.13, whose smbd crashes on a FLUSH anywhere but last in a compound (pitfall 33): small-file writes keep the connection |

### Consumer test containers

16 Samba containers embedded in the crate under `src/testing/fixtures/consumer/`, used by apps that depend on smb2 to test their SMB integration. Exposed via the `smb2::testing` module (requires `testing` feature flag). They live in `src/` (not `tests/`) because the published crate embeds them via `include_str!`.

| Container              | Port  | What it tests                                 |
|------------------------|-------|-----------------------------------------------|
| smb-consumer-guest     | 10480 | Guest access, basic operations                |
| smb-consumer-auth      | 10481 | Login flow                                    |
| smb-consumer-both      | 10482 | Mixed auth: guest + authenticated shares      |
| smb-consumer-50shares  | 10483 | Share list UI, scrolling, search              |
| smb-consumer-unicode   | 10484 | CJK, emoji, accented chars                    |
| smb-consumer-longnames | 10485 | 200+ char filenames                           |
| smb-consumer-deepnest  | 10486 | 50-level deep tree                            |
| smb-consumer-manyfiles | 10487 | 10k+ files in one dir                         |
| smb-consumer-readonly  | 10488 | Read-only share, write errors                 |
| smb-consumer-windows   | 10489 | Windows-like server string                    |
| smb-consumer-synology  | 10490 | Synology-like server string + TimeMachine     |
| smb-consumer-linux     | 10491 | Default Linux Samba server                    |
| smb-consumer-flaky     | 10492 | Error recovery UI, reconnect handling         |
| smb-consumer-slow      | 10493 | Loading spinners, progress bars, timeouts     |
| smb-consumer-maxreadsize | 10494 | Streaming-fallback chunking (64 KB max read/write) |
| smb-consumer-fruit     | 10495 | Named streams and macOS's `vfs_fruit`: Finder tags and other xattrs |

### Tested hardware

Integration tests (`tests/integration.rs`) run against real hardware:

- QNAP TS-464 NAS (SMB 3.1.1, NTLM auth, AES-GMAC signing)
- Raspberry Pi 4 Model B (SMB 3.1.1, guest access), Samba 4.22.10 on Debian 13. It ran 4.9.5 until it was rebuilt on
  2026-08-08, and 4.9.5 crashed on the compound write while it still put the FLUSH mid-chain: a Samba bug that every
  release up to 4.15 shares, which the write now steers clear of (pitfall 33). See
  `docs/notes/samba-4.9-compound-write-crash.md`.

How much silence a real one of each tolerates before a watch is given up on, and the `SIGSTOP` recipe that
measures it deterministically: `docs/notes/watcher-silence-tolerance.md`.

**Every connection carries its own `ClientGuid`**, and that is load-bearing in both directions. Share one
across connections and Samba passes each new socket to the smbd process owning the first, losing the NEGOTIATE
credit grant when connects overlap: roughly 5% of them hang 30 s and end in `ServerUnresponsive`. Mint a fresh
one per NEGOTIATE and durable-handle reclaim stops working, because the server matches on it. So it lives on
`Inner`, which is per connection and survives a revival. See `docs/notes/samba-client-guid-connection-pass.md`.

## Module docs (CLAUDE.md files)

Each module has a colocated `CLAUDE.md` with architecture, decisions, and gotchas. These are auto-discovered by Claude
Code.

**Before modifying a module:** Read its CLAUDE.md.
**After modifying a module:** Update its CLAUDE.md if you changed architecture, added decisions, or discovered new
gotchas. Keep them current.

```
crates/smb2/src/testing/CLAUDE.md   # Consumer test harness, TestServers API, embedded Docker infra
crates/smb2/src/client/CLAUDE.md    # SmbClient, Connection, compound, pipelining
crates/smb2/src/crypto/CLAUDE.md    # Signing, encryption, KDF, preauth hash
crates/smb2/src/msg/CLAUDE.md       # Wire format, Pack/Unpack, offsets, compounds
crates/smb2/src/transport/CLAUDE.md # Split send/receive, TCP framing, MockTransport
crates/smb2/src/auth/CLAUDE.md      # NTLM, MIC, session key derivation
crates/smb2/src/rpc/CLAUDE.md       # RPC-over-pipes, NDR, share enumeration
crates/smb2/src/rt/CLAUDE.md        # Tokio or smol: how the backend is picked, the task-handle and socket traps
crates/smb2/src/pack/CLAUDE.md      # Cursors, GUID, FileTime, MAX_UNPACK_BUFFER
crates/smb2/src/types/CLAUDE.md     # Newtypes, enums, bitflags, NtStatus
crates/smb2/tests/CLAUDE.md         # Test categories, how to run, writing new tests, AWS access for Kerberos testing
crates/smb2-cli/CLAUDE.md           # The CLI: layout, the `-j` concurrency pool, destination rules, how bytes stream, its dep on the library
```

## Code style

Run `just check` before committing. This first updates the stable toolchain (`rustup update stable`, soft-failing
offline) so local clippy matches CI's always-latest stable, then runs `cargo fmt --all --check`,
`cargo clippy -- -D warnings`, `cargo test`, and `cargo doc --no-deps`.

- `#![forbid(unsafe_code)]`: no unsafe
- `#![warn(missing_docs)]`: doc comments for public APIs
- Hand-rolled pack/unpack, no proc macros for wire format
- Newtypes for all protocol IDs
- `thiserror` for error types

## Diagnostics

`SmbClient::diagnostics()` and `Connection::diagnostics()` return an in-process snapshot of the client's state plus 30
`AtomicU64` counters per connection (`requests_sent`, `wire_bytes_*`, the disjoint routing partition `responses_*`,
`status_pending_loops`, `signature_failures`, `credit_waits` / `credit_starvations` / `response_timeouts`,
`keepalive_probes_sent` / `keepalive_probes_skipped` / `keepalive_failures` / `response_deadline_extensions`,
`long_poll_refreshes`, `scheduling_stalls` (the only one about THIS PROCESS rather than the server: read it before
blaming a burst of `response_timeouts` on the network), `reconnect_attempts` / `reconnects_succeeded` /
`reconnects_failed`, etc.) and three client-level counters (`reconnects`,
`dfs_referrals_resolved`, `dfs_cache_hits`). Eventually consistent, survives connection teardown, and now survives a
reconnect too (which revives the connection in place rather than replacing it), so the numbers describe the whole life
of the link. `OutstandingRequest::sent_age` says which side of the wire a request is on: `None` means
it is still queued for the transport, so the server has not been asked and nothing about the server follows from it. `OutstandingRequest::async_id` is what a `Connection::send_cancel` for that request has to carry. `Display` impl for terminal output; optional `serde` feature for JSON.

For how each request went as it ends (size, wait to go out, time to the answer, outcome), `Connection::on_request` takes a callback; see `client/CLAUDE.md` § The request observer.

Design rationale (why a snapshot and no event stream, what it leaves out): the `src/client/diagnostics.rs` module docs.
Quick smoke test:

```sh
SMB2_PASS=secret cargo run -p smb2 --example diagnostics
SMB2_PASS=secret cargo run -p smb2 --example diagnostics --features serde -- --json
```

## Logging

The crate uses `log` (a facade) for structured logging. The application picks the backend (for example, `env_logger`,
`tracing`).

**The volume rule (read this before adding any log line):** no site at `debug` or above may fire at a rate
proportional to the number of frames on the wire. A consumer runs its own code at `debug`, and a library that spends
that budget on protocol plumbing makes `debug` useless for the person who owns the application. If a line's rate
tracks request volume, it belongs at `trace`, where anyone who wants a packet-by-packet trace can turn it on.

Two follow-on rules fall out of it:

- **One `debug` line per consumer-visible operation, not two.** Where a code path logs both "starting X" and "X done",
  the "starting" line is `trace` and the "done" line (the one carrying the result: bytes, count, throughput) is
  `debug`. Reaching for both at `debug` doubles the volume and adds nothing.
- **`info` gets one line per protocol milestone, and nothing else.** Never announce an intent that the very next line
  confirms, and never log a per-file operation at `info`: a consumer deleting 5,000 files would get 5,000 `info` lines.

**Log levels:**

- `info`: connection and session milestones only. Connected, negotiated dialect, session established, tree
  connected/disconnected, reconnect succeeded, durable handle reclaimed. The one exception is the scheduling-stall
  notice, which is here because it is the only line that can explain a burst of timeouts nobody could otherwise account
  for, and it fires only when the process genuinely stopped running. There are 12 `info` sites in the whole crate, and
  four of them fire per connect. Keep it that way.
- `debug`: what changed the connection's capabilities (negotiate params, signing/encryption activation, credit
  starvation and recovery), the mutations a consumer asked for (write, rename, delete, mkdir), one summary per
  multi-round-trip transfer (bytes and MB/s), and anomalies (orphan frames, non-fatal compound sub-request failures,
  handles that may leak, long-poll refreshes).
- `trace`: everything that happens once per request or per response. Dispatch, interim `STATUS_PENDING` responses,
  cancels, per-message signing, success routing, TCP framing. Also the read path (`stat`, `fs_info`, single-round-trip
  reads, opening a handle), because reads change nothing and are what a polling consumer does constantly, plus
  byte-level detail: raw message sizes, signature bytes (first four), nonce values, preauth hash updates, individual
  directory entries, Kerberos and NTLM key and ciphertext lengths.
- `warn`: unexpected but recoverable, AND the reader has somewhere to look. Signature verification skipped, credit
  starvation, retryable errors, a session declared dead because the server stopped answering (the crate reconnects
  itself, but a server that accepts a session and then serves nothing is a real fault with a real place to check).
  Say what to check in the line itself.
- `error`: no recovery path from here. Protocol violations, decryption and signature failures, malformed frames, a
  reclaimed handle pointing at the wrong file, a partly-written frame that leaves the stream out of sync, a revival
  that gave up.
  ❌ Not for anything the crate heals on its own: a self-healing `error` teaches consumers to filter the level out,
  and a file manager watching two panes across a laptop sleep can emit a lot of them.

An idle connection is the test case that matters: keepalive `ECHO`s and long-polling `CHANGE_NOTIFY`s must produce
nothing at `debug` when they're working.

**The field rule:** every path, file name, share, DFS namespace, host, or user in a log line is a keyed, Debug-quoted
field at the end of the line: `tree: exclusive delete refused (..), deleting shared path="a/b c.txt"`, never
`deleted {}` or `{path} reclaimed` in the prose. A bare value has no end anyone can find (`Summer (Lake House)/a.jpg`
swallows the rest of the line), and a hostile name could forge what follows it; `{:?}` escapes `"`, `\`, and
newlines, so a consumer's parser, filter, or redactor finds the value exactly. Details that go with it:

- Log the path as the caller passed it (`path`), not the wire form (`normalized`, `format_path`): the caller's form is
  what a consumer can match, and the wire form's backslashes come out doubled under `{:?}`.
- Split a UNC target into `server={:?} share={:?}` rather than quoting `\\server\share`, for the same reason.
- Numbers, flags, ids, statuses, and an error's `{e}` stay as they are. Error `Display` text is prose a consumer may
  show a person, so it's out of scope; a consumer wanting the path matches on the variant's `path` field.
- `tests/log_fields.rs` enforces it by key (`path=`, `share=`, ..) and by variable name (`path`, `share_name`,
  `server`, ..), so name a variable after what it holds. Its `SENSITIVE` list is the vocabulary; extend it when you
  log a new kind of name.

**How to enable:**

```sh
RUST_LOG=smb2=debug cargo test -p smb2 --test integration -- --ignored
```

**Security rule:** Never log passwords, session keys, signing keys, or full signatures. At most log key lengths and the
first four bytes of signatures for correlation. A consumer's `{:?}` counts as logging: every struct holding a password or
key (`ClientConfig`, `Session`, `DerivedKeys`, `KerberosCredentials`, `EncryptionKey`, `CcacheCredential`, the CLI's
`Credentials` / `AuthArgs`) implements `Debug` by hand and prints `crypto::Redacted` (`***`) in its place. ❌ Don't
`derive(Debug)` on one. Memory isn't zeroized; redaction is the chosen line.

**Backend note:** `log` is a facade. This crate does NOT depend on any specific backend. Applications using smb2 pick
their own (for example, `env_logger`). The `env_logger` dev-dependency is only used in integration tests.

## Spec files

Agents MUST read the actual spec files, not work from memory. Protocol specs are dense and full of edge cases that are
easy to get wrong.

**The corpus is a local checkout under `related-repos/`, which is gitignored, so a fresh clone does not have it.** The
markdown lives on the **`publish`** branch of `awakecoding/openspecs`, not on the `main` branch that a plain `git clone`
gives you — clone `main` and the `skills/windows-protocols/` tree below is empty, which is exactly what it looked like
on 2026-09-16. Fetch just what you need instead:

```sh
S=MS-DFSC  # or MS-SMB2, MS-ERREF, MS-DTYP, MS-FSCC, MS-NLMP
mkdir -p related-repos/openspecs/skills/windows-protocols/$S
curl -sfL "https://raw.githubusercontent.com/awakecoding/openspecs/publish/$S/$S.md" \
  -o "related-repos/openspecs/skills/windows-protocols/$S/$S.md"
```

- MS-SMB2 spec: `related-repos/openspecs/skills/windows-protocols/MS-SMB2/MS-SMB2.md`
- MS-ERREF (NTSTATUS codes): `related-repos/openspecs/skills/windows-protocols/MS-ERREF/MS-ERREF.md`
- MS-DTYP (data types): `related-repos/openspecs/skills/windows-protocols/MS-DTYP/MS-DTYP.md`
- MS-FSCC (file system codes): `related-repos/openspecs/skills/windows-protocols/MS-FSCC/MS-FSCC.md`
- MS-NLMP (NTLM auth): `related-repos/openspecs/skills/windows-protocols/MS-NLMP/MS-NLMP.md`
- smb-rs reference impl: `related-repos/smb-rs/`
- mtp-rs architecture template: `../mtp-rs/`

## References

- [MS-SMB2 spec](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/): primary reference
- [mtp-rs](https://github.com/vdavid/mtp-rs): architecture template
- [smb-rs](https://github.com/oll3/smb-rs): reference implementation, sanity check only
- [docs/releasing.md](docs/releasing.md) — how to publish a new version to crates.io, and how `smb2-cli-v*` tags build prebuilt CLI binaries and the Homebrew formula via dist
- [docs/dependency-updates.md](docs/dependency-updates.md) — the MSRV policy, why `Cargo.toml` never caps a dependency for the MSRV, how Renovate is set up (lock file maintenance included), cargo's three-day release-age window, and everything an MSRV raise touches. Read before merging a Renovate PR or touching `rust-version`.
