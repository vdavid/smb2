# Tests

Four test categories, each serving a different purpose.

## Unit tests (in `src/`)

Inline `#[cfg(test)]` modules, colocated with the code they test. Use `MockTransport` to simulate server responses without a network connection. Run with `cargo test`.

~920 tests covering: pack/unpack roundtrips, wire format encoding, signing/encryption, NTLM auth (with MS-NLMP spec test vectors), compound construction, pipelined I/O, credit tracking, oplock break handling, session expiry, CANCEL requests, and fault injection (see below).

Property-based tests (proptest) cover pack/unpack for all primitive types and UTF-16LE strings.

**Key pattern:** Most unit tests queue canned responses on `MockTransport`, call the method under test, and verify the result + the sent messages. For compound operations, queue one compound response frame (not separate responses).

### Fault injection (`src/client/fault_injection_tests.rs`)

The resilience bugs (a server that goes quiet on a live socket, a link that
black-holes with no RST) are unreachable from a mock that replays a canned
conversation, which is how they survived a year of testing. `ScriptedServer`
is the tool for them: its send half always succeeds and its receive half
never errors or EOFs, and a test switches its answering policy mid-flight.

Two rules when adding one, both learned the hard way:

- **Every wait is bounded and panics on expiry.** A test that can hang turns a
  red build into a wedged one, and hangs are what this module is about.
- **Assert one-sidedly.** A loaded machine can only make things take longer,
  so `wait_until(cond)` is stable where `sleep(n); assert!(cond)` is a coin
  flip. Prefer a counter that can only be explained by the behavior under test
  (`response_deadline_extensions == 1`) over a wall-clock window.

## Integration tests (`tests/integration.rs`)

Real-server tests against David's NAS and Pi. Marked `#[ignore]` — skipped by `cargo test`. **Opt-in, never part of
the release gate:** `just check-live` runs the Docker suites only, and `just check-live-nas` adds these. Or directly:

```sh
cargo test -p smb2 --test integration -- --ignored --nocapture
```

**Requirements:**
- QNAP NAS at 192.168.1.111 (NTLM auth, SMB 3.1.1, AES-GMAC signing), with a **scratch share** named by
  `SMB2_TEST_NAS_SHARE` (default `smb2-scratch`). Every NAS test connects there and nowhere else; it writes, renames,
  and deletes at its root. ❌ Never `naspi`, the NAS's main share (`nas_share()` refuses it): the suite used to write
  `smb2_test_*` files there on every release (getcmdr/cmdr#1512).
  - **One-time manual step, not yet done (2026-12-04):** create the share in QTS (Control Panel → Privilege → Shared
    Folders → Create → Shared Folder), name `smb2-scratch`, on an **unencrypted** volume (the `naspi` share boots
    locked, see `infra/nas/CLAUDE.md`), `david` read/write. QTS generates `smb.conf` and rewrites it, so a hand-added
    section doesn't stick, and creating a share through `qcli` or the web API needs a TOTP login, so agents can't do
    it unattended. Until it exists, every NAS test fails at tree connect with `STATUS_BAD_NETWORK_NAME`.
  - The macOS interop tests and `micro_benchmark_smb2_vs_native` want that share mounted too:
    `SMB2_TEST_NAS_MOUNT=/Volumes/smb2-scratch`.
- Raspberry Pi at 192.168.1.150, share `PiHDD`, user `david`, SMB 3.1.1 signed (verified 2026-08-08). It took guest
  sessions on Debian buster and takes a real account on Debian 13 trixie / Samba 4.22.10, so a test here needs a
  password. `docs/notes/samba-4.9-compound-write-crash.md` records the compound-write panic the old Samba 4.9.5 had
  (a mid-chain FLUSH, AGENTS.md pitfall 33); 4.22.10 does not share it (re-checked on this box 2026-08-08).
- `SMB2_TEST_NAS_PASSWORD` and `SMB2_TEST_PI_PASSWORD` env vars (from `.env` file or shell). See `.env.example`.
- **Both hosts are named once**, in `NAS_ADDR` / `PI_ADDR` / `USER` at the top of `integration.rs`. ❌ Don't inline an
  address at a call site: the Pi's was written out four times, so when the box moved, four tests failed at connect and
  nobody could tell it was one fact that had changed.
- **A test that mutates a share owns its own subdirectory.** `cargo test` runs these concurrently against ONE real
  server, so a watch on a shared parent picks up whatever the neighbours are doing (`watch_directory_on_nas` asserted
  on its own Added event and got another test's `removed: smb2-illegal-names`). Clean up leftovers before asserting,
  too: a run interrupted mid-test leaves a file behind, and a write over an existing file is a `modified` rather than
  an `Added`.
- **Gear that is absent skips, it does not fail.** `skip_unless!` prints what is missing and returns. The AWS Windows
  AD DC is an on-demand EC2 instance (Samba's AD DC doesn't run on macOS, so there's no Docker KDC), and panicking on
  it left the live suite permanently red, which is how a suite stops being read.

**What they cover:** Connect, negotiate, auth (NTLM + guest), tree connect, list directory, read/write/delete file, stat, create/delete directory, compound read/write, pipelined I/O, streaming download/upload with progress, reconnect, share enumeration, file watching, disk space, rename, and filenames carrying characters SMB2 forbids (`nas_stores_an_illegal_name_the_way_macos_does`, against real QNAP firmware rather than a container). Also a micro-benchmark comparing smb2 vs native macOS SMB.

These are secondary validation — the primary safety net is the unit tests and the Docker suites. Contributors without NAS hardware can skip these.

**What only real hardware covers** (why the opt-in suite still exists; everything else here has a Docker equivalent):

- QNAP firmware behavior: the stacked CHANGE_NOTIFY and long-poll refresh tests, ECHO under load, `streams_depot`
  streams (the `smb-fruit` fixture runs `streams_xattr`, which refuses a stream past 64 KiB), and the Finder-tag
  deletion quirk (`nas_keeps_a_finder_tag_it_says_it_deleted`).
- macOS interop: xattrs and FinderInfo read back through a real `/Volumes` mount, and illegal-name mapping checked
  against real QNAP firmware (the `smb-weirdnames` fixture seeds the bytes, it doesn't prove macOS writes them).
- Latency and throughput on a real LAN: the micro-benchmarks, pipelined and streamed transfer timing.
- Kerberos against a Windows AD DC (AWS, skips when not configured).
- The Pi adds real Samba 4.22 on ARM; little that the Samba 4.20 fixtures don't already cover.

## Wire format captures (`tests/wire_format_captures.rs`)

Connect to the real NAS, send a NegotiateRequest, capture the server's raw response bytes, and verify our Pack/Unpack produces byte-identical output. The strongest wire format test — proves we match real-world traffic, not just our own roundtrips.

5 tests, all `#[ignore]` (require NAS). Covers negotiate request/response and header byte layout.

## Log field guard (`tests/log_fields.rs`)

Scans `src/`, `examples/`, and the CLI's `src/` for log macros and fails on any path, share, name, host, or user printed
bare or positionally, per `AGENTS.md` § Logging "The field rule". No server, runs in `cargo test`. A false positive (a
number held in a variable named like a path) is fixed by renaming the variable, not by loosening the list.

## LZ4 frame benchmark

For LZ4 wire assembly, run
`cargo test -p smb2 --release --lib compression_frame_perf -- --ignored --nocapture`.
That compares the copied and direct outputs on compressible and incompressible WRITE frames.

## Docker integration tests (`tests/docker_integration.rs`)

Tests against 31 Docker-based Samba containers. Deterministic, no real hardware needed. Runs in CI on every PR.

Containers live in `tests/docker/internal/`.

❌ **An encryption test asserts the connection encrypts** (`assert_encrypts`, with the cipher), not only that data reads back. Every `encryption_*` test passed in plaintext for months because the client never advertised `SMB2_GLOBAL_CAP_ENCRYPTION`, so Samba agreed on no cipher and served the fixtures in the clear (#32). A new one calls it too.

**Running Docker tests:**

```sh
# One command does everything (~28s locally, ~2-3 min in CI):
just test-docker

# For faster iteration, keep containers running between runs:
./crates/smb2/tests/docker/start.sh internal    # once (~10s)
cargo test -p smb2 --test docker_integration -- --ignored   # repeat (~8s)
./crates/smb2/tests/docker/stop.sh              # when done (~10s)
```

**A failed run keeps the container logs.** `just test-docker`, `test-consumer`, and `test-cli-e2e` run
`docker/save-logs.sh <profile>` before `stop.sh` on failure, which writes `target/docker-logs/<profile>-<timestamp>.log`
and prints the path. `stop.sh` deletes the containers and their logs with them, and Samba's log is what tells a client
it cut off (a credit or sequence violation, logged at level 0) from a socket we tore down: a 2026-10-14
`smallcredits_chunked_transfers_fit_the_window` failure (`read_file_pipelined: Disconnected`, no client log lines,
not reproduced in ~400 runs) stayed undiagnosed for exactly that reason.

Two traps when several sessions share the machine:

- ❌ **Never run two Docker suites against the same fixtures at once.** Tests use fixed paths on the shared shares, so
  two concurrent `test-docker` runs fail 14–50 tests each (sharing violations, files deleted under each other).
- ❌ **`stop.sh` takes down every fixture**, internal and consumer, whatever started them. A `test-cli-e2e` or
  `test-consumer` finishing mid-`test-docker` kills the containers under it, and the tests in flight fail with
  `Disconnected`. The compose project names (`internal`, `consumer`) are the same from every worktree, so this crosses
  worktrees too.

**Containers and what they exercise:**

| Container | Port | Focus |
|-----------|------|-------|
| smb-guest | 10445 | Guest auth, a named login mapped to guest is refused, CRUD, compound, pipelined, streamed write, streaming, progress, cancel, fs_info, reconnect, durable handles (a durable reader reclaimed across a reconnect, its oplock break, and a refused reopen of a rewritten file), a download resumed from its checkpoint across a reconnect (and refused once the file is rewritten), file watching, `probe_server` during an upload |
| smb-auth | 10446 | NTLM auth, wrong-password rejection |
| smb-signing | 10447 | Mandatory signing: write/read, compound, pipelined 512 KB, streamed write |
| smb-signing-hmac | 10468 | SMB 3.1.1 only, mandatory signing, `server smb3 signing algorithms = HMAC-SHA256`: the server picks HMAC-SHA256 from the signing context and the session signs with it (issue #33). Connect, write, read |
| smb-readonly | 10448 | Read-only share: list/read/stat succeed, write/delete/mkdir/streamed-write fail cleanly |
| smb-ancient | 10449 | SMB1-only server: negotiate and `probe_server` fail cleanly (not hang) |
| smb-flaky | 10450 | 5s up / 5s down: connect during up, get clean error when down |
| smb-slow | 10451 | 200ms latency: operations still work, pipelining under delay |
| smb-encryption | 10452 | Mandatory encryption (AES-128-GCM, SMB 3.1.1): write/read, pipelined, streamed write, share listing |
| smb-50shares | 10453 | 50 shares: RPC enumeration returns all 50 (single fragment) |
| smb-manyshares | 10458 | 200 long-comment shares (~90 KiB reply): multi-fragment / overflow srvsvc reassembly |
| smb-maxreadsize | 10454 | 64 KB max read/write: pipelined 512 KB, streamed write, streaming download chunk count |
| smb-smallcredits | 10462 | `smb2 max credits = 64` with the default 8 MiB MaxRead/WriteSize: the connection learns the ceiling, an unfundable compound fails fast with `CreditStarvation` even while a watcher holds a long poll (Samba would cut the connection if it arrived), and every chunked transfer and `write_file` still moves 5 MiB |
| smb-fruit | 10464 | `catia fruit streams_xattr`, what a Mac-friendly NAS runs: named streams, FinderInfo in `AFP_AfpInfo`. A stream past 64 KiB is refused (`STATUS_FILE_SYSTEM_LIMITATION`), which real-hardware `streams_depot` doesn't do. The macOS side is proved on a real mount in `tests/integration.rs` |
| smb-acl | 10475 | Permissions, with `testuser` and `otheruser` so a test can see one kept out. `acls` (`acl_xattr`): a DACL copied whole, inherited, protected, deny order, a refused set, a set beside an open writer, 81 entries. `modes` (Samba's default): files seeded with modes 0600, 0640, and 0644 at build time. `noacls` (`nt acl support = no`): no DACL, and a set that changes nothing. `tiny`: a 1 MiB tmpfs (mounted in the compose file), for a small write that meets a full disk |
| smb-samba415 | 10463 | Samba 4.15.13 on Alpine 3.15, kept old on purpose: it refuses a FLUSH anywhere but last in a compound, and the refusal panics smbd (AGENTS.md pitfall 33). Twenty small `write_file`s on one connection, read back intact. ❌ Don't bump its base image |
| smb-encryption-aes128 | 10455 | Mandatory encryption (AES-128-CCM, SMB 3.0.2): different cipher family |
| smb-encryption-required | 10465 | Global `server smb encrypt = required` (SMB 3.0–3.1.1): refused at session setup unless NEGOTIATE carries the ENCRYPTION capability |
| smb-encryption-aes256 | 10466 | AES-256-GCM only, encryption not required: `private` proves an AES-256 session signs with a 128-bit key (#32), `encrypted` (`smb encrypt = required`) round-trips under AES-256-GCM, through `SmbClient` and through the low-level `Connection` + `Session::setup` + `Tree::connect` (#35) |
| smb-encryption-aes256-ccm | 10467 | AES-256-CCM only, required for the session: 256-bit keys with CCM's 11-byte nonce |
| smb-encryption-desired | 10469 | Samba's default dialects with `server smb encrypt = desired`. `negotiate_proxy` (in the test file) rewrites the NEGOTIATE as an on-path attacker would (3.1.1 and/or the ENCRYPTION capability taken out): every rewrite fails the negotiation check at the first tree connect (Samba hangs up on a mismatch), and `require_encryption` refuses the clear session at login |
| smb-auth-smb302 / smb-auth-smb21 | 10470 / 10471 | smb-auth's image capped at SMB 3.0.2 / 2.1 with `--option=server max protocol=...` in the compose file: honest negotiations below 3.1.1, which validate (Samba 4.20 answers both with a matching signed answer) |
| smb-anonymous | 10472 | `map to guest = never`, a `guest ok` share: only the anonymous login (empty username and password) gets in, and Samba grants it without `IS_NULL`, so the session must know by itself not to sign, and `require_encryption` refuses it. Share listing, write, read, list, delete |
| smb-guest-desired | 10473 | smb-anonymous's image with `map to guest = bad user` and `server smb encrypt = desired`: a `Guest` session flagged `ENCRYPT_DATA` stays in the clear. Reads only: Samba exits on an async reply (a FLUSH) to a guest session here, which no client can prevent |
| smb-guest-signing | 10474 | smb-anonymous's image with `map to guest = bad user` and `server signing = mandatory`: a `Guest` session and an anonymous one both work unsigned (neither has a key the server shares), write included |
| smb-weirdnames | 10459 | Names with SMB2-illegal characters. `populate.sh` writes them with octal escapes, so the on-disk bytes are exactly what macOS smbfs produces; a listing that decodes them proves Finder parity, which is the strongest assertion CI can make without a Mac. ❌ Don't replace those escapes with the literal characters. |
| smb-dfs-root | 10456 | DFS namespace root with msdfs link to smb-dfs-target, plus a seeded `Root-File.txt` in the root share itself (guest can't write there) for `resolve` on a DFS share |
| smb-dfs-target | 10457 | DFS target server with test files (hello.txt, subdir/nested.txt) |
| smb-dfs-namespace | 10460 | A namespace root that refuses TREE_CONNECT (`msdfs root` + `msdfs proxy`): refusal → ROOT referral over IPC$ → target, the cache making the second connect one round trip, and a missing share (`STATUS_NOT_FOUND` on the referral) still reported as the original `STATUS_BAD_NETWORK_NAME` |
| smb-dfs-failover | 10461 | The same root with two targets, the first unreachable: a dead target falls through to a live one |

**What the DFS fixtures can't prove** (verified against Samba 4.20.6, 2026-09-16): that a Windows server behaves the
same. Samba answers a root referral with `ServerType = 0` and header flags `0x02` where Windows answers `1` and `0x03`,
so these fixtures are the stricter case for an accept-anything reading and would miss a regression that started
requiring the Windows values. `windows_and_samba_shaped_root_referrals_resolve_the_same` (`src/client/mod.rs`) closes
that gap on the mock; a real Windows namespace has never been tested. `smb-dfs-root` is the other shape entirely: a share that tree-connects and has an
`msdfs:` link inside, which is the link path.

**Why two Docker harnesses, not one.** The internal containers here ask "does the protocol implementation conform?";
the consumer containers (below) ask "does your app handle the real world?". Some look alike (both have a flaky and a
slow server), but they serve different goals and may drift apart, and a container is a 20-line Dockerfile, so keeping
them separate is cheap. Also rejected: an in-process SMB server (credits, signing, and leases make it a second
implementation to trust) and in-process network simulation (Docker networking plus `tc` is closer to the real thing).

## smol integration tests (`tests/smol_integration.rs`)

The client on smol against smb-guest, smb-auth, smb-signing, and smb-encryption: login shapes, a file round trip on
each, streaming both ways, and a watcher. Every test runs inside `smol::block_on` and asserts no tokio runtime is in
reach first. `just test-docker` and CI run it on a **smol-only build** (`--no-default-features --features smol`), so
tokio's reactor isn't compiled into the library at all; that's the build that proves issue #1 fixed. With both
features on, it still runs on smol (no tokio runtime is current). `#![cfg(feature = "smol")]`, so a default
`cargo test` compiles it to nothing. Runtime rules: `src/rt/CLAUDE.md`.

## Consumer integration tests (`tests/consumer_integration.rs`)

Tests against 14 Docker-based Samba containers designed for apps that depend on smb2. These test app-level SMB integration (browsing, listing, error handling), not protocol internals.

**Three-layer testing model:**

1. **Layer 1: Rust integration tests** -- `TestServers` API provides pre-connected `SmbClient` instances. What `consumer_integration.rs` uses.
2. **Layer 2: E2E tests** -- Playwright, Cypress, etc. connect to containers at known ports. Use `TestServers::write_compose_files()` to extract embedded compose files.
3. **Layer 3: Manual QA** -- Extract compose files, run `docker compose up`, browse virtual servers in your app.

**Running consumer tests:**

```sh
# One command does everything (~30s locally):
just test-consumer

# For faster iteration, keep containers running between runs:
./crates/smb2/tests/docker/start.sh consumer    # once
cargo test -p smb2 --test consumer_integration -- --ignored   # repeat
./crates/smb2/tests/docker/stop.sh              # when done
```

**Feature flag:** The `smb2::testing` module requires `--features testing` to compile. The consumer integration tests enable this automatically. Consumer apps add `smb2 = { features = ["testing"] }` to their `[dev-dependencies]`.

**Containers and what they exercise:**

| Container | Port | Focus |
|-----------|------|-------|
| smb-consumer-guest | 10480 | Guest access, basic operations |
| smb-consumer-auth | 10481 | Login flow |
| smb-consumer-both | 10482 | Mixed auth: guest + authenticated shares |
| smb-consumer-50shares | 10483 | Share list UI, scrolling, search |
| smb-consumer-unicode | 10484 | CJK, emoji, accented chars |
| smb-consumer-longnames | 10485 | 200+ char filenames |
| smb-consumer-deepnest | 10486 | 50-level deep tree |
| smb-consumer-manyfiles | 10487 | 10k+ files in one dir |
| smb-consumer-readonly | 10488 | Read-only share, write errors |
| smb-consumer-windows | 10489 | Windows-like server string |
| smb-consumer-synology | 10490 | Synology-like server string + TimeMachine |
| smb-consumer-linux | 10491 | Default Linux Samba server |
| smb-consumer-flaky | 10492 | Error recovery UI, reconnect handling |
| smb-consumer-slow | 10493 | Loading spinners, progress bars, timeouts |
| smb-consumer-maxreadsize | 10494 | Streaming-fallback chunking (64 KB max read/write) |
| smb-consumer-fruit | 10495 | Named streams and macOS's `vfs_fruit`: Finder tags and other xattrs |

**Using containers without Rust (Layers 2/3):**

```rust
// Extract embedded compose files (one-time)
smb2::testing::TestServers::write_compose_files(Path::new("./test-infra")).unwrap();
```

```sh
cd test-infra && docker compose up -d
# Containers available at localhost:10480-10494
```

Both harnesses bind their ports to **127.0.0.1 only** (`${SMB_BIND_ADDR:-127.0.0.1}` in the compose files), so the fixtures aren't exposed to the LAN or tailnet. Set `SMB_BIND_ADDR=0.0.0.0` if the SMB client runs somewhere other than the Docker host.

## How to run

| Command | What it runs | Needs |
|---|---|---|
| `cargo test` | Unit tests only (~555) | Nothing |
| `just check` | fmt + clippy + unit tests + doc | Nothing |
| `cargo test -p smb2 --test integration -- --ignored` | Real NAS/Pi tests | NAS scratch share + Pi + .env |
| `cargo test -p smb2 --test wire_format_captures -- --ignored` | Wire format vs real server (negotiate only, writes nothing) | NAS |
| `just test-docker` | Docker integration tests | Docker |
| `just test-consumer` | Consumer integration tests | Docker |
| `just check-live` | The release gate: `check` + `test-docker` + `test-consumer` + `test-cli-e2e` | Docker |
| `just check-live-nas` | `check-live` + the real NAS/Pi tests (opt-in) | Docker + NAS scratch share + Pi + .env |

## AWS integration tests (Kerberos)

For Kerberos end-to-end testing, we use AWS EC2 to spin up a Windows Server with Active Directory Domain Services. No Docker alternative exists (Samba AD DC doesn't work on macOS).

**AWS access:**
- **Profile:** `smb2-agent` (configured in `~/.aws/credentials`)
- **Region:** `eu-north-1`
- **IAM user:** `smb2-agent` (account 791732162721)
- **Permissions:** EC2 lifecycle (run/terminate/describe instances, security groups, key pairs), SSM parameter reads. Scoped to eu-north-1 only. ❌ No `GetConsoleOutput`, no SSM `SendCommand`, no `ModifyInstanceAttribute`: you can't see inside the instance or change its security group after launch, so pass the right `--security-group-ids` at `run-instances`.

**Usage:** Always pass `AWS_PROFILE=smb2-agent` or `--profile smb2-agent` for all AWS CLI calls.

**Important:** Terminate instances when testing is done, then delete the security group. David has billing guards but don't leave things running.

**Test:** `kerberos_auth_against_aws_windows_ad` in `integration.rs` -- connects to a Windows AD DC, authenticates via Kerberos (AS + TGS + AP-REQ), establishes an SMB session, writes and reads a file. Requires env vars: `SMB2_TEST_AWS_AD_IP`, `SMB2_TEST_AWS_AD_HOSTNAME` (`SMB2DC` with the script below), and optionally `SMB2_TEST_AWS_AD_SPN`. Passed against Windows Server 2022 AD DS on 2026-09-23, through the final-SESSION_SETUP verification.

**Bringing up the DC, unattended (~6 min):** `tests/aws/windows-ad-dc.ps1` is EC2 user data that renames the machine to `SMB2DC`, promotes it to a DC for `TEST.LOCAL`, and creates `smbtest` / `Kerberos!Test1` plus the `testshare` share.

1. Create a security group allowing TCP 445 and TCP+UDP 88 from your public IP only (`curl -s https://checkip.amazonaws.com`). Descriptions reject apostrophes.
2. `aws ec2 run-instances --image-id $(aws ssm get-parameter --name /aws/service/ami-windows-latest/Windows_Server-2022-English-Full-Base --query Parameter.Value --output text) --instance-type t3.medium --security-group-ids <sg> --user-data file://crates/smb2/tests/aws/windows-ad-dc.ps1 --associate-public-ip-address --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=smb2-kerberos-test}]'`
3. Watch progress with `smb2 cat //<ip>/C$/smb2setup/log.txt -u Administrator` (password `Smb2Admin!2026`, set by the script every boot for exactly this). Ready at `stage2: done`.
4. Run the test, then terminate the instance and delete the security group.

**Kerberos + AES-256 encryption**: add `Set-SmbServerConfiguration -EncryptData $true -EncryptionCiphers 'AES_256_GCM' -Force` to stage 2 of a copy of the script. Every session then encrypts with AES-256-GCM, keyed from the full 32-byte Kerberos subkey (`Session.FullSessionKey`), and the same test proves it; `RUST_LOG=smb2=debug` shows `cipher=Some(Aes256Gcm)`, `Kerberos key_len=32`, and `encrypt=true`. Passed 2026-11-03, with the global setting (the test's `Tree::connect` didn't activate share-level encryption then; since #35 it does, so a per-share `-EncryptData` should work too, untested on Windows).

Gotcha/Why: each reboot in the script is `exit 3010`, never `Restart-Computer`. EC2Launch v2 re-runs user data after a reboot only when the script itself asked for it with 3010; `Restart-Computer` ended the script for good after the rename, and the DC never got promoted (two blind attempts, 2026-09-23).

## Writing new tests

- **Protocol correctness** (does our Pack/Unpack match the spec?): unit test with known byte sequences
- **Client logic** (does the state machine work?): unit test with MockTransport
- **Real server compatibility** (does it work against Samba?): Docker test or integration test
- **Performance** (is it fast?): micro-benchmark in integration tests or `benchmarks/smb/`

**TDD encouraged:** Write the test first, then the implementation. The test defines the expected behavior.

**Avoid self-referential tests:** Roundtrip tests (pack then unpack) don't catch symmetric bugs. Always include at least one known-byte-sequence test per message type, or a real-server repack test.
