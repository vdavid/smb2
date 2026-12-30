# Changelog

All notable changes to smb2 will be documented in this file.

The format is based on [keep a changelog](https://keepachangelog.com/en/1.1.0/), and we use
[Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [0.46.2] - 2026-12-31

Uploads can skip copying your data with the new `FileWriter::prepare_chunk`, and signing, encrypting, and compressing cost a little less CPU. The existing API is unchanged. The CLI gets the CPU savings in 0.9.9.

### Added

- **`FileWriter::prepare_chunk` lends you the upload buffer, which saves copying your data into it** ([#97](https://github.com/vdavid/smb2/pull/97), thanks to [@IvanKuzavkov](https://github.com/IvanKuzavkov)). Read from your source straight into `WriteChunk::buffer_mut`, then `commit` how much you filled. Keep using `write_chunk` when you already have the data. The new way is for a source that can read into a buffer you give it, when CPU time matters: about 10% less of it on a signed connection, nothing measurable on an encrypted one, and a few MB more memory at the peak. Fill the chunk before you commit it, since a short one goes out as a small WRITE. You can mix the two, and the `FileWriter` docs show both.

### Changed

- **Signing or encrypting a message costs 50–150 ns less** ([#97](https://github.com/vdavid/smb2/pull/97), thanks to [@IvanKuzavkov](https://github.com/IvanKuzavkov)). The keys are prepared once per session instead of for every message. You'd notice on many small requests at most; a transfer runs as fast as before.
- **Compressing an upload takes ~16% less CPU, and less memory** ([#97](https://github.com/vdavid/smb2/pull/97), thanks to [@IvanKuzavkov](https://github.com/IvanKuzavkov)). LZ4 writes straight into the frame that goes out, and the uncompressed copy is freed before the frame waits for the network.

### Fixed

- **A request the transport refused to send gives its credits back even if its caller is gone** ([#97](https://github.com/vdavid/smb2/pull/97), thanks to [@IvanKuzavkov](https://github.com/IvanKuzavkov)). They used to stay spent, so the connection had a little less room for requests from then on.

## [0.46.1] - 2026-12-30

Two security fixes, so please update: one against someone on the network between you and the server, one against a hostile server. New: you can wait longer for a server that has gone silent, and ask whether it's still there. The existing API is unchanged. The CLI gets both security fixes in 0.9.8.

### Added

- **`Connection::set_silence_limit` waits longer for a server that says nothing** ([#67](https://github.com/vdavid/smb2/issues/67)). A NAS that's busy with its disks can stay silent for minutes, and after about 30 seconds the crate gives the connection up, along with every transfer on it. Set the limit to 10 minutes, say, and downloads, uploads, and watches sit out a silence that long. You can change it while transfers run. Without it, everything behaves as before.
- **`probe_server` asks whether a server is still there** ([#67](https://github.com/vdavid/smb2/issues/67)), over a connection of its own and without signing in. A busy server usually answers that at once, so you can tell it from one that's gone, and stop waiting with `Connection::mark_dead`. It's safe while transfers run.

### Fixed

- **A connect timeout of `Duration::MAX` waits as long as it takes**, and no longer panics.

### Security

- **A request sent back to the client no longer counts as the server's answer** ([#93](https://github.com/vdavid/smb2/pull/93), thanks to [@Danielv123](https://github.com/Danielv123)). On a session signed with AES-CMAC or HMAC-SHA256, someone on the network path could do that to make calls like `rename` and `delete_file` report success for work the server never did. They now fail with `Error::SignatureInvalid` and the new `SignatureFailure::NotAResponse`.
- **A small reply from a hostile server can no longer use up memory** ([#94](https://github.com/vdavid/smb2/pull/94), thanks to [@Danielv123](https://github.com/Danielv123)). Entries in folder listings, change notifications, and named stream lists could each claim everything after them as their name, and entries in a DFS referral could all share one long string, so a 256 KiB listing took about 700 MiB. Such replies are now refused. So is a folder listing or stream list that points past its own end, which used to come back with entries missing.

## [0.46.0] - 2026-12-27

A new small file that can't be written is removed again, safely, and you can write one under a temporary name and rename it in two round trips. You can also watch how each request goes. And two failures on Windows servers are gone: files of about 8 MiB, and renames to a one-character name. The CLI gets those two in 0.9.7. If you match on `Error` variants, read **Breaking**.

### Breaking

- **`write_file_compound_exclusive` removes its new file when the write fails, and says how that went** ([#75](https://github.com/vdavid/smb2/issues/75)). The error is `Error::CompoundWriteFailed { leftover, source }` now, and `source` is the error you got before. What to change: if you delete the file by name after a failure, do it only for `Leftover::Kept`. After `Removed`, whatever is at the path is someone else's, and after `Unknown` it may be. A refused CREATE (a taken name, say) and a connection lost during the write come back as before. A folder where you may add files but not delete them still takes new ones, and a failed one stays there.
- **A WRITE the server cut short is `Error::ShortWrite { written, sent }`**, where it was `Error::InvalidData`. That goes for every kind of file write, named streams included.

`kind()`, `status()`, and `is_retryable()` answer as before for both, so code that uses only those needs no change.

### Added

- **`write_file_then_rename` writes a small file under a temporary name, then renames it** ([#66](https://github.com/vdavid/smb2/issues/66)), on `SmbClient` and `Tree`. The final name never holds part of a file, and it takes two round trips, as many as a plain small write. You pick the temporary name. Both names must be free, since it never replaces a file. When it fails, `Error::WriteThenRenameFailed` says how far it got.
- **`Connection::on_request` tells you how each request went** ([#68](https://github.com/vdavid/smb2/issues/68)): its size, how long it waited to go out, how long the answer took, and how it ended. Use it for a graph, or to pace uploads with `Connection::set_write_budget`. This crate doesn't act on the numbers itself.

### Changed

- **The docs of `Connection::set_write_budget`** say how to use it for pacing, where they told you not to.
- **The docs of `Connection::set_send_timeout`** say that a stuck write can keep the socket open for that long after you drop the connection, and how to let go at once ([#79](https://github.com/vdavid/smb2/issues/79)).

### Fixed

- **A file of exactly 8 MiB, or a little less, no longer costs you the connection to a Windows server.** Windows counts the path and the headers too when it checks a request's size, and hangs up when it's too big. So `write_file`, `upload`, `write_file_compound`, and named stream and xattr writes failed with `Error::SendFailed` ("connection reset"), along with everything else on that connection. In our tests on Windows 10 it was the last 24 to 96 bytes below 8 MiB, more with a longer path. `write_file` has done this since 0.3.0. `Connection::compound_write_limit` leaves room for the whole request now, so it's lower: 8,322,560 bytes where it was 8,388,608. A bigger file goes up in pieces, as before. If you use `write_file_compound` yourself, compare with that limit, and not with `max_write_size`.
- **You can rename a file or folder to a one-character name at the top of a Windows share.** `rename` and `rename_with` to a name like `x` failed there with `Error::Protocol` and status `0xC0000004` (`STATUS_INFO_LENGTH_MISMATCH`), and nothing was renamed. Longer names, and any name inside a folder, were fine.

### Notes

- **We tested `write_file_then_rename` against Samba 4.15 and 4.20 and Windows 10, and the removal against Samba 4.20 and Windows 10.** No NAS has confirmed either yet.

## [0.45.4] - 2026-12-27

If your app replaces files (uploads a temp file, then renames it over the original), the new file can now keep the original's permissions. The CLI is unchanged.

### Added

- **`SmbClient::get_security_descriptor` and `set_dacl` read a file's permissions and put them on another file** ([#87](https://github.com/vdavid/smb2/issues/87)), and so do the same methods on `Tree`. Without them, a file you replace gets the folder's default permissions, so a private one can become readable by everyone who can read the folder. Entries keep their order, inherited ones stay inherited, and a file that's protected from inheritance stays so. The owner and group aren't copied.
- **`SecurityDescriptor` and `Dacl`** hold the permissions as an opaque block, with the questions you need when replacing a file: is there a list at all (`dacl`), is it protected from inheritance (`is_protected`), was any of it set on this file itself (`has_explicit_entries`), and do two files grant the same access (`grants_same_access_as`). You can keep one as bytes (`as_bytes`, `from_bytes`). There's no way to edit entries yet.

### Notes

- **Read the permissions back after you set them.** A server can answer success and keep something else: a Samba share with `nt acl support = no` changes nothing. The docs of `Tree::get_security_descriptor` have a full example.
- **On a Samba share with Unix permissions only, the copied file gets a POSIX ACL.** Exactly the same people can read it as before, but `ls` shows other group bits than on the original. If the new file already grants the same access, leave it as it is.
- **We tested against Samba 4.20 only.** The Windows side follows Microsoft's specs, and no Windows server has confirmed it yet.

## [0.45.3] - 2026-12-26

Two fixes for telling a lost connection from a tampered one while a share is connecting. They only concern connections below SMB 3.1.1. The CLI gets both in 0.9.6.

### Fixed

- **Giving up on a connection while a share is connecting is no longer reported as a tampered negotiation** ([#80](https://github.com/vdavid/smb2/issues/80), thanks to [@r00tkrnl](https://github.com/r00tkrnl)). Below SMB 3.1.1, the first share you connect also checks that nobody rewrote the negotiation. If your own side ended the connection during that check (another task called `reconnect` or `mark_dead`, or a send timed out), `connect_share` and `Tree::connect` failed with `Error::NegotiateValidationFailed`, which sounds like an attack and isn't retryable. You now get `Error::Disconnected`, and the next try checks again.
- **A server that hangs up on that check is now always reported as `Error::NegotiateValidationFailed`.** Hanging up is how Samba refuses a rewritten negotiation. If another task had already reconnected by the time the error came back, you got a retryable `Error::Disconnected` and never heard about it. The new connection ran its own check either way, so nothing went out unchecked. A server that happens to go away at that very moment, for a restart say, looks the same, so you can get this error for that too.

## [0.45.2] - 2026-12-23

Fixes for connections that were given up, and requests that failed, although the server was fine: during big uploads on slow links, after sleep, or in the moment the last credit came back. A server that's really gone is still noticed after 30 seconds in most cases. Some cases are left, see the notes below. The CLI gets all of the fixes in 0.9.5.

### Added

- **`Connection::last_unresponsive()` says what an `Error::ServerUnresponsive` rests on** ([#67](https://github.com/vdavid/smb2/issues/67)): whether a probe went out and when, how many bytes were still unsent, when the socket last took one, and how many requests were waiting. That tells a server that's gone from one that may only be saturated. It's in the diagnostics and the log line too, and it stays after a reconnect. The error itself is unchanged, so your matches keep compiling.
- **`TransportSend::send_progress` and `SendProgress`**, for a transport of your own: publish the bytes your socket takes, and a slow link gets the extra time below. Without it, the send timeout stays per frame, as before.

### Fixed

- **A busy connection is no longer declared dead because the crate's own probe never got out** ([#67](https://github.com/vdavid/smb2/issues/67)). After 30 seconds of silence, a request failed with `Error::ServerUnresponsive` and took the connection down, even if the probe that asks the server for a sign of life was still waiting behind your upload. Such a request now waits as long as data keeps leaving, for at most 3 minutes, and a probe that gets out late has its 5 seconds to be answered. A dead server is still noticed after 30 seconds. One that takes your data but never answers can take longer, up to those 3 minutes.
- **The send timeout no longer cuts off a frame that's still going out.** On a slow link, a big write had 20 seconds to leave as a whole, or the connection was torn down. It now gets more time while the socket keeps taking bytes or the server keeps answering, up to six times the timeout (2 minutes by default, or six times what you gave `set_send_timeout`). If neither happens, it still fails after the same 20 seconds at most.
- **Waking from sleep no longer fails a half-sent write at once.** The time asleep counted toward its send timeout on systems whose clock runs on during sleep. If the connection didn't survive the sleep, the write now fails up to 20 seconds after waking.
- **A request no longer fails with `Error::CreditStarvation` when its credit is there or about to come back** ([#81](https://github.com/vdavid/smb2/issues/81)). With all credits in use, a request could give up in the moment the last answer came in, or while the credit was with another request that hadn't gone out yet. It now waits for it. If it was the CLOSE of a dropped handle, the file stayed open on the server until the session ended. When no credit can come any more, it still fails right away.

### Notes

What can still go wrong with a server that's fine. None of it is new in this release:

- **A server that stops reading altogether still loses the connection**, say one that waits longer than 20 to 30 seconds for a slow disk. From the client it looks the same as a dead one. That part of [#67](https://github.com/vdavid/smb2/issues/67) is still open.
- **On macOS, writes too big for the link to move in about 15 seconds can still end the connection**, after 20 seconds: 2 MiB at 100 KB/s, say. The default 512 KiB ones got through at that speed. If you set a bigger chunk size, keep it small for slow links.
- **A request waiting for a credit when the computer goes to sleep can fail with `Error::CreditStarvation` right after waking**, on systems whose clock runs on during sleep. It was never sent, so it's safe to retry.

## [0.45.1] - 2026-12-23

Mostly fixes for connections that drop or reconnect while requests are still in flight. We found nearly all of them with stress tests and by reading the code, and they take unlucky timing, but some could hang a request, or hand a read the wrong bytes. The ones about a reconnect only concern you if you reconnect (`ClientConfig::auto_reconnect`, or by hand) while requests or handles from before it are still around. The CLI gets all of them in 0.9.4.

### Added

- **`smb2::Bytes`**: the `bytes::Bytes` that `FileDownload::next_chunk`, `Frame::body`, and `Frame::raw` return, so you can name the type without adding `bytes` to your own dependencies.

### Fixed

- **A request no longer waits forever when the connection drops while it's being queued** ([#76](https://github.com/vdavid/smb2/issues/76)). It was rare, but any request on a dropping connection could hit it: it got neither an error nor a timeout, and the dead connection stayed in memory with it. It now fails with `Error::Disconnected`. A dropped handle's CLOSE could get stuck the same way.
- **A dead connection no longer holds requests behind a stuck write.** When a connection was declared dead while its socket took no more bytes (a reconnect, `Connection::mark_dead`), the request being written and the ones queued behind it waited out the send timeout, 20 seconds by default, or forever with `set_send_timeout(None)`. They now fail with `Error::Disconnected` at once. For the request being written that was `Error::SendTimeout` before, so its `kind()` changes from `TimedOut` to `ConnectionLost`; both are retryable. `SendTimeout` meant the server never got the whole request, and `Disconnected` doesn't promise that, so before you repeat a rename, a delete, or a create, check whether it went through. The docs of `Error::Disconnected` and `is_retryable()` now say so.
- **A named stream the server only partly wrote no longer stays behind.** `write_stream`, `set_xattr`, and `set_xattrs_on_new_file` returned an error for a WRITE the server cut short, but left the stream there, holding the start of the value and reading as a real one. They now delete it, as they already did when the server refused the write.
- **A refused FinderInfo write no longer deletes the old FinderInfo.** Samba's `vfs_fruit` keeps the old value when it refuses the new one, and the cleanup after the failed write deleted it. The cleanup now reads back what the stream holds, and deletes it only if it's empty or the start of the value you were writing.
- **`set_xattr` can write FinderInfo over an empty `AFP_AfpInfo` stream**, which a write interrupted by a lost connection can leave. It answered `InvalidData` every time until the stream was removed.
- **Cancelling a request while it's queued no longer hands its credits back.** The request still goes out, so with every cancelled one the client could spend a bit more than the server had granted, which some servers answer by dropping the connection or going silent.
- **Dropping a leftover from before a reconnect no longer fails a request made after it.** A download, watcher, or other request still held from the dead session could knock out a new one that happened to have the same message ID, and the new one failed with `Error::Disconnected` although the connection was fine.
- **A request caught by a reconnect while it was being built can no longer go out on the new connection.** Signing or encrypting a big write takes long enough for another task to reconnect meanwhile. The old request then went to the new session with its old IDs, and unsigned. Servers normally refuse such a request, but the refusal could reach a new request as its answer. It now fails with `Error::Disconnected`, and nothing is sent. On an encrypted connection it could also fail with `Error::InvalidData` about a missing key, which reads as a problem with the request; that's `Error::Disconnected` now too.
- **A reconnect can't be tripped up by a request paid for with the old connection's credits.** Such a request, a keepalive probe for example, could go out before the new connection's handshake, and take the message ID the handshake needs. It now fails with `Error::Disconnected`.
- **An answer from before a reconnect can no longer reach a request made after it.** If the old connection's last answer was still being decrypted while another task reconnected, it could go to a new request with the same message ID, which for a read means the wrong bytes. It's now dropped. An error from the old connection can't bring down the new one either.
- **An oplock break from before a reconnect is no longer acknowledged on the new connection**, where the same IDs can belong to another open file. It only concerned files opened with a durable handle.
- **A panic in a background task no longer leaves a connection nothing can revive.** It takes a bug in your own `TransportSend` or `TransportReceive`, or in this crate. The connection now counts as disconnected and tells its waiting requests at once, so a reconnect works.
- **A reconnect can no longer come back dead for good.** When one task declared the connection dead while another was reconnecting it, the teardown could hit the new session. Every request then failed with `Error::Disconnected`, while `is_disconnected()` said `false` and `reconnect_if_needed` did nothing.
- **A reconnect during a tree connect can't skip the downgrade check.** Below SMB 3.1.1, the first tree connect checks that nobody tampered with the negotiation. If another task reconnected just as the answer came in, that answer counted for the new connection, which then never got its own check. A failed check could bring the new connection down as well.

### Notes

- **Known issue, older than this release:** when a connection has no credits left, a request can fail with `Error::CreditStarvation` although a credit has just arrived ([#81](https://github.com/vdavid/smb2/issues/81)). It's rare, and the error is retryable. If it hits the CLOSE of a dropped handle, the file stays open on the server until the session ends.

## [0.45.0] - 2026-12-23

### Breaking

- **`FileDownload::next_chunk` returns `bytes::Bytes`, and so do `Frame::body` and `Frame::raw`**, where they were `Vec<u8>`. A `Bytes` reads like a `&[u8]`, so code that writes or hashes a chunk compiles as it is; where you need an owned `Vec<u8>`, `Vec::from(chunk)` gives one, without a second allocation when the chunk is the only one holding its buffer. A chunk keeps the whole response it came in alive, so copy out a small piece you plan to keep. `collect`, `read_file`, and the other whole-file reads still return `Vec<u8>`.
- **`ClientConfig` gains `one_frame_small_writes`**, so a struct literal that doesn't end in `..Default::default()` needs the new field.

### Added

- **`ClientConfig::one_frame_small_writes` (and `Connection::set_one_frame_small_writes`): small files in one round trip, for a server you know can take it.** A small write normally takes two round trips, because its FLUSH has to end its frame: Samba 4.4 through 4.15 (and early 4.16.x and 4.17.x) drops the connection otherwise, and Windows refuses the write. With this on, the CLOSE rides in the same frame, which helps most on a link with latency. Works on Samba 4.18 and later (tested on 4.20 and 4.23). Default `false`; leave it off for a server you can't name. The data is flushed either way. Thanks to [@IvanKuzavkov](https://github.com/IvanKuzavkov) for this and the copy savings below ([#72](https://github.com/vdavid/smb2/pull/72)).

### Changed

- **Transfers copy each byte far less.** Uploads pack your bytes straight into the frame that goes out, encryption and decryption work in place, and a download hands you a view of the buffer the response arrived in. A 128 MiB transfer over a signed or encrypted connection allocates 67–83% less memory along the way and takes 9–21% less client CPU (Apple silicon, Docker Samba); the gain in speed depends on whether the client was the bottleneck. Nothing changes on the wire. Thanks to [@IvanKuzavkov](https://github.com/IvanKuzavkov) ([#72](https://github.com/vdavid/smb2/pull/72)).

### Fixed

- **A small write the server only partly accepted is now an error.** `write_file`, `write_file_compound`, and `write_file_compound_exclusive` returned the smaller count as a success, and `SmbClient::upload` dropped it, so a file sent in one frame could end up short with nothing said. They now fail with `Error::InvalidData`, like a bigger upload already did. We don't know of a server that does this.

### Dependencies

- **`bytes` 1.x is now a direct dependency.** A default build already had it through `tokio`.

## [0.44.0] - 2026-12-09

### Added

- **`Error::HostLookupFailed { host, source }` and `ErrorKind::HostLookupFailed`: a server name that doesn't resolve says so.** It used to come back as a plain `Error::Io` (`ErrorKind::Io`), indistinguishable from any other I/O failure without reading the OS's message, so an app couldn't tell a person "couldn't find that server". The connect resolves the name as its own step, so any failure there is a lookup failure by construction; a name resolving to no addresses lands here too. An address with no port still gives `Error::Io`. Not retryable. **Breaking in behavior**: code that caught this case as `Error::Io` / `ErrorKind::Io` should match the new variant. The CLI (0.9.2) now reports it as `could not find <host>:<port>: …`.

### Fixed

- **A handle dropped while the credit window is spent still closes before the next request.** A writer dropped with WRITEs in flight usually finds no credit on hand for its CLOSE, which then went out from a background task that could lose the race to the owner's next request: a delete of the file right after the drop got `STATUS_SHARING_VIOLATION` now and then (#63). The CLOSE now keeps its place in line, and every later request on the connection sends it first, whatever kind it is. It also goes out when the handle is dropped outside an async runtime, where it used to stay open until the session ended, and it no longer fails at once for want of credits when the only requests still due an answer are the dropped writer's own WRITEs.

## [0.43.4] - 2026-12-02

### Fixed

- **A login with no username and no password is anonymous, as `smbclient -N`.** It used to send an NTLMv2 response computed for an empty user, which Samba's default `map to guest = never` refuses with `STATUS_LOGON_FAILURE`, so a share with `guest ok = yes` was unreachable unless the server also mapped bad users to guest. It now sends the anonymous AUTHENTICATE of MS-NLMP § 3.1.5.1.2 (no user, empty NT response, `NTLMSSP_NEGOTIATE_ANONYMOUS`, no MIC), which those servers grant. A login named `Guest` still sends NTLMv2, for servers that take the named `Guest` login but refuse an anonymous one. Thanks to Massimiliano Torromeo for the fix (#57).
- **An anonymous session never signs or encrypts, and neither guests nor anonymous sessions encrypt on a server that merely prefers it.** Samba answers an anonymous login without the `IS_NULL` flag, so the client took it for a full session and signed it with a key that's no secret. And under `server smb encrypt = desired` a guest or anonymous session comes back flagged `ENCRYPT_DATA`, which the client honored with a key the server doesn't share, so Samba hung up at the first tree connect: a guest share on such a server was unreachable. The client now knows by itself that it logged in anonymously, and a session without a shared key stays in the clear. `require_encryption` refuses an anonymous login, as it already refused a guest one. Two limits are Samba's own and remain: under `desired` it encrypts its replies to an anonymous session, which no client can read (`smbclient -N` fails the same way), and it drops a guest session when it answers a FLUSH, so writes there still fail.
- **A guest login works on a server that requires signing.** The client signed guest sessions whenever the server asked for signing, but a guest session has no key the server shares (the server never accepted the password the key came from), so Samba logged every signature as bad and the client refused its replies: the tree connect failed. Guest and anonymous sessions now never sign, as MS-SMB2 asks and as `smbclient` does.

### Added

- **`NtlmAuthenticator::is_anonymous`**: whether `authenticate` sent the anonymous login, for a consumer driving NTLM by hand that has to know the session is anonymous when the server doesn't say so.

### Changed

- **CLI: `--guest` logs in anonymously** (CLI 0.9.1), so it reaches `guest ok` shares on a server that maps no one to guest. `-u Guest` still sends the named login.

### Dependencies

- **`pin-project-lite` 0.2.19 in the lockfile**, which the prebuilt CLI binaries build from. Every earlier release is yanked: 0.2.19 makes `pin_project!` reject code it used to accept by mistake, such as a handwritten `Drop` that breaks the pin guarantee. `tokio` and `futures-util` pull it in, and both were already correct.

## [0.43.3] - 2026-12-02

### Fixed

- **A folder holding a name that isn't valid UTF-16 lists.** NTFS stores names as raw UTF-16 units, so a Windows share can hold one with an unpaired surrogate, and that one entry used to fail the whole listing with `Error::InvalidData` (and lose a watcher's whole batch of events). Such a name now comes back in a lossless escape: each unpaired unit becomes a NUL followed by U+10E800 + (unit − 0xD800). Every path you pass in is encoded the same way, so the listed name opens, renames, and deletes the exact file the server listed. Names that are valid text are untouched, both ways. The same holds for share names, DFS referral paths, and the names `resolve` and the readers report.

### Added

- **`smb2::name::from_utf16`, `to_utf16`, and `has_unpaired_surrogate`**: the codec behind the escape, for a consumer that wants a name's raw UTF-16 units (to spell it its own way) or wants to build a path from units.
- **Hidden shares, on request.** `SmbClient::list_shares_with(ShareListOptions::new().include_hidden(true))` also returns the disk shares whose name ends in `$` (or that the server flags special), like `C$`, `ADMIN$`, or a share someone hid on purpose. `IPC$`, printers, and devices still never come back. `list_shares` is unchanged. Also `client::list_shares_with` for a bare `Connection`, and `rpc::srvsvc::filter_shares` at the codec level.
- **CLI: `smb2 shares -a`** lists the hidden shares too.
- **CLI: a name that isn't valid text prints, and works as an argument.** `ls`, `stat`, `shares`, and every message print an unpaired surrogate as `\u{D800}` (its UTF-16 unit) and a backslash as `\\`, and every target and `--from-file` line reads that back, so a name copied from `ls` names the same file. `get` saves such a file under that escaped name, which a Mac or Linux disk accepts. `--json` still carries the raw names.

### Changed

- **CLI: in a `//host/share/path` or `smb://` target and a `--from-file` line, a backslash starts an escape.** Write a backslash in a name as `\\`; any other backslash is refused with a message saying so. A target used to read it as a separator, and a `--from-file` line as part of the name. The Windows form `\\host\share\path` still takes backslashes as separators.

## [0.43.2] - 2026-11-28

### Fixed
- **A compressed response that decodes short is refused.** A server's compression header names the decoded size, and a stream that came up short used to come back as a truncated message, parsed as if it were whole. It now fails with `Error::InvalidData`. The decoder also writes straight after the uncompressed header now, so there's no second buffer to copy from.

### Dependencies

- **`lz4_flex` → `lz4rip` 0.12.10 for LZ4 compression, with its ratio profile.** Uploads of compressible data to a server that negotiates compression finish ~6–10% sooner on links up to ~1 Gbit (Intel i7) or ~2.5 Gbit (Apple M3), and later on faster ones. A 512 KiB upload chunk comes out 1–12% smaller, for 0–29% more time compressing it (raw image data 3–4x). Messages up to 4 KiB come out the same size and compress faster. Photos, videos, and other incompressible data go out unchanged, as before. The `twox-hash` dependency is gone. Thanks to the `lz4rip` author for the change and the careful numbers in #54 and #56.

## [0.43.1] - 2026-11-25

### Added

- **CLI: `get`, `cat`, and `put` carry on after a dropped connection.** They reconnect and pick up where they left off, so a Wi-Fi blip costs a pause rather than the whole transfer. A download resumes from the last byte it wrote and refuses a file that changed meanwhile; an upload resumes from its last checkpoint (every 64 MiB), or starts over before the first one. A transfer gives up after five drops.
- **The reasons inside an error are importable from the crate root.** `FileChange`, `ResumeRefusal`, `DurableLoss`, and `SignatureFailure` (what `Error::FileChanged`, `ResumeRefused`, `DurableHandleLost`, and `SignatureInvalid` carry) are now `smb2::FileChange` and so on, next to `Error` and `ErrorKind`. `smb2::error::*` still works.

### Fixed

- **`fs_info` works on DFS shares.** It opened the share root with an empty name, but a DFS share (one tree-connected with `SHARE_CAP_DFS`, such as a QNAP "portal folder") expects `server\share` there, so the server refused every space query with `STATUS_INVALID_PARAMETER` while listings and stats on the same share worked. `fs_info` now names the root through `Tree::format_path`, like every other op. This also fixes `smb2 df` on such shares.
- **CLI: a failed `put` no longer destroys the file it was replacing.** `put` used to write straight over the destination, so an upload that failed partway left a truncated file where a good copy had been. It now uploads to `name.smb2-part` beside the destination and renames that over it in one step once every byte is on the share (a replacing rename, so the name is never missing), and a failure deletes the partial file. This needs permission to create a file in the destination's folder, not only to write the file itself.

## [0.43.0] - 2026-11-06

### Added

- **Downloads that survive a dropped connection, and refuse to splice a changed file.** A 20 GB copy that hits a Wi-Fi blip now carries on instead of starting over. `FileDownload::checkpoint` returns a `DownloadCheckpoint` (the path, the bytes handed to you so far, and the file's `FileVersion`), and `SmbClient::resume_download(&mut tree, &checkpoint)` (also `Tree::resume_download` and the free `resume_file_download`) reads on from there after a reconnect. It costs one round trip to reopen the file read-only and check it's still the same version; a file that changed meanwhile is refused with the new `Error::FileChanged` before any byte is read.
  - The checkpoint counts only bytes `next_chunk` returned, never ones still on the wire, and keeps the first open's version through every resume.
  - `SmbClient::resume_download` follows a DFS link again and reconnects a tree from a dead session first.
  - To persist a checkpoint beside a partial file, rebuild it with `DownloadCheckpoint::new` and `FileVersion::new`, or turn on the `serde` feature, which makes it (and `FileVersion` and `FileTime`) `Serialize` + `Deserialize`.
  - On a resumed download, `progress()` counts through the whole file, and `bytes_received()` / `collect()` cover what that download read itself.
- **Readers that survive a reconnect, and refuse to when the file changed.** `reopen_file_reader(tree, conn, &previous)` (and `Tree::reopen_file_reader` / `SmbClient::reopen_file_reader`, which need only the tree and the reader) carries a `FileReader` on after a reconnect: it reclaims the durable handle when there is one, reopens the path when the server no longer has it, and fails with `Error::FileChanged` when the file isn't the version the reader was reading. Thanks, @mrdanielm! (#38)
  - Every `FileReader` records that version in its open's one round trip (`FileReader::version`: length, last-write time, change time, and the file's `FileIdentity` where the server says), plus its `resolved_path`. It also gains `durable_handle` and `is_current`.
  - `Error::FileChanged` (`ErrorKind::FileChanged`) carries a `FileChange` saying whether the file was replaced, resized, or written. The check is best-effort and runs only at the reopen; it compares the change time too, since servers hold the last-write time back while a writer is open, so a metadata-only change is refused as well.
  - `open_file_reader_with` (also on `Tree` and `SmbClient`) takes `ReaderOptions`; `open_file_reader` is its default case. `ReaderOptions::durable(true)` asks for a durable handle on SMB 3.x.
  - A reader always opens and reclaims with read access only (`FILE_READ_DATA`, `FILE_READ_ATTRIBUTES`, `SYNCHRONIZE`, `FileOpen`, never creating).
  - A durable reader's durability rides on a batch oplock, so it lasts until another client opens the file. That break is acknowledged at once so the other client isn't kept waiting, and the next reopen opens the path afresh with the same version check.

### Changed

- **Every download opens the way a reader does.** `Tree::download`, `download_with_streams`, and `SmbClient::open_file_download` / `download` ask for the file's identity and name in the same compound as the CREATE (read access only, never creating), which is what lets them hand out a checkpoint. It's still one round trip; the open's frame carries four more sub-requests.
- **A chunk that had arrived when a download failed is now handed out**, and the error comes on the next `next_chunk` call. It used to be dropped with the error, which a resume would have read as a gap.

### Fixed

- **Other clients no longer wait ~35 s to open a file this client holds.** Two paths left a server's oplock breaks unanswered, so every other client opening the file waited out the server's break timeout for as long as the handle stayed open:
  - `open_file_durable` asks for a batch oplock to get durability, and a server with durable handles off grants the oplock anyway. A Batch or Exclusive oplock an open gets is now acknowledged when it's broken (a Level II break needs no answer and gets none).
  - A reclaimed durable handle can come back under the same file id, and closing the old reader or writer afterwards (which sends nothing to the server) removed the oplock registration the reclaim had just made. A stale handle's close now leaves the connection's bookkeeping alone.
- **A hostile share listing can no longer make the client allocate gigabytes.** `list_shares` sized its buffers from the entry count a `NetShareEnumAll` reply claimed, before checking the reply held them. A count larger than the reply has room for is now refused with `ErrorKind::InvalidData`, and the reassembled reply (every RPC fragment and `STATUS_BUFFER_OVERFLOW` read) is capped at 4 MiB, room for tens of thousands of shares. Thanks, @mrdanielm! (#37)
- **`open_file_durable` no longer leaves its handle open when the server's durable-handle answer doesn't parse.** The open had already happened, and the error returned without closing it.

## [0.42.1] - 2026-11-04

### Fixed

- **A CREATE abandoned in flight no longer leaves its handle open on the server.** The server opens the file whether or not anyone is left to hear the answer, so a caller that went away before claiming it (a `select!` arm that lost, a timeout around the call, an aborted task, or the response deadline itself) used to leave the handle open until the session ended, holding its share modes and counting against the server's open limit. Whoever holds the answer once the caller is gone now sends the CLOSE: the request's guard as it drops, or the receiver task for an answer that arrives later. The same goes for a compound abandoned after its CREATE was answered but before the rest of it (a server may split a compound's answers); that CLOSE waits for the chain's last answer, so it never lands while the chain still has work pending on the handle. A CREATE its own compound closes is left alone, and so is one from a session that has since ended. Thanks, @acseven! (#36)
- **A call dropped between its open and its close no longer leaves the file locked.** `read_file_pipelined` (and its progress variant), `write_file_pipelined`, `write_file_streamed`, `write_file_with_progress`, the server-side copies, and the chunked stream reads and writes hold a handle across several round trips, and a caller dropping one of them partway (a copy stopping on its first failure, a cancelled transfer) left that handle open for the rest of the session, so the caller's own cleanup then hit `STATUS_SHARING_VIOLATION`. Each now closes its handle when dropped, queued before anything the caller sends next, and never a second time once its own CLOSE has started. With the fix above, a dropped call lets go of its file wherever it stopped (#24).
- **A refused FLUSH no longer leaves the handle open.** `write_file_pipelined`, `write_file_streamed`, and `write_file_with_progress` returned the error without closing the file, and the compound write did the same when the server's WRITE answer didn't parse.

## [0.42.0] - 2026-11-04

### Breaking

- **`Session` holds no keys**: `signing_key`, `encryption_key`, and `decryption_key` are gone, and the `Connection` that session setup ran on is the only place they live. `Session` is now `Clone`, with a derived `Debug`.
- **`Connection::activate_encryption` is gone, and `activate_signing`, `set_session_id`, and `adopt_session` are crate-private.** Session setup hands the connection its keys and its session, and `Tree::connect` turns encryption on for a share that asks (below), so nothing outside the crate has keys or a session to pass them. The unused `#[doc(hidden)]` `with_preauth_hasher_mut` is gone too.

### Fixed

- **The low-level `Tree::connect` encrypts a share that asks for it** (`SMB2_SHAREFLAG_ENCRYPT_DATA`), like `SmbClient::connect_share` always did: a `Connection` + `Session::setup` + `Tree::connect` caller used to get a tree reporting `encrypt_data` and a connection that stayed in the clear, which a server enforcing the flag refused request by request. Session setup now stages its encryption keys on the connection, and every tree connect turns them on when the share asks, the IPC$ trees behind share listing and DFS referrals included. No cipher negotiated is still `Error::EncryptionUnavailable`, with the share disconnected again. On SMB 3.0 / 3.0.2 the negotiation check for such a share now goes out encrypted, as MS-SMB2 § 3.2.4.1.8 asks (closes #35).
- **A second `Session::setup` on the same connection no longer inherits the previous session's keys.** It starts from its own keys and its own verdict, where it used to keep encrypting with the old session's keys whenever it didn't encrypt itself, and a guest or anonymous login after a signed one kept signing with the old session's key. A guest or anonymous session now holds no signing key (unless the server requires signing) and no encryption keys.

## [0.41.0] - 2026-11-04

### Breaking

- **`crypto::kdf::derive_session_keys` takes the negotiated cipher instead of a key length**, and the whole key the authentication produced instead of its first 16 bytes: `derive_session_keys(gss_key, dialect, preauth_hash, cipher: Option<Cipher>)`. That's what it needs to get AES-256 right (below). `crypto::kdf::session_key` gives the 16-byte `Session.SessionKey` from the same key.
- **`NegotiatedParams::gmac_negotiated` is now `signing_algorithm`**: the algorithm itself, which on SMB 3.1.1 can be any of the three. `crypto::signing::algorithm_for_dialect` takes the server's pick as an `Option<SigningAlgorithm>` in place of the `bool`. Diagnostics keep `NegotiatedSummary::gmac_negotiated` and gain `signing_algorithm` beside it.
- **A session or share that requires encryption fails with the new `Error::EncryptionUnavailable` when the server negotiated no cipher** (`ErrorKind::Unsupported`, not retryable), where it used to guess AES-128-CCM, which no server agreed to. A share refused this way is disconnected again.
- **`NegotiatedParams::cipher` is `Some(Cipher::Aes128Ccm)` on SMB 3.0 and 3.0.2** when the server granted the `ENCRYPTION` capability, so it now always says what the connection encrypts with. It was `None` on those dialects.
- **`NegotiatedParams` gains `security_mode`**, the server's `SecurityMode` from NEGOTIATE, so a struct literal of it needs the new field.

### Added

- **Connections below SMB 3.1.1 validate their negotiation** with a signed `FSCTL_VALIDATE_NEGOTIATE_INFO` after the first tree connect of a session that signs (MS-SMB2 § 3.2.5.5), on `SmbClient::connect_share`, the low-level `Tree::connect`, and the IPC$ connects alike. A server that doesn't confirm the dialect, capabilities, and security mode it negotiated fails the tree connect with the new `Error::NegotiateValidationFailed` (`ErrorKind::NegotiateValidationFailed`, not retryable) and the connection is closed. A server that answers with a signed "not supported" is accepted, as the spec allows. SMB 3.1.1 needs no extra round trip, since its preauth hash already covers the negotiation.
- **A client can require encryption**: `ClientConfig::require_encryption` (and `Connection::set_require_encryption`) makes every session encrypt with the negotiated cipher even when the server only allows it, and fails the login with the new `Error::EncryptionRequired` (`ErrorKind::Unsupported`) when the connection can't encrypt: no cipher, a dialect below 3.0, or a guest session. It covers DFS target connections and reconnects too. Default `false`.
- **smb2-cli: `--require-encryption`**, a global flag that sets `ClientConfig::require_encryption` on every connection a command opens.
- New Docker containers: `smb-encryption-desired` (default dialects, encryption preferred) and `smb-auth-smb302` / `smb-auth-smb21` (the auth fixture capped at an older dialect).

### Changed

- **The MSRV is now Rust 1.90 (was 1.91)**: one more Rust release can build smb2, and the build OSS Verify runs for its fuzzing proofs needs no `rust-version` patch any more.

### Fixed

- **Servers that require encryption accept the session, and servers that offer it get it**: NEGOTIATE now sets the `ENCRYPTION` capability. Without it, Samba with `server smb encrypt = required` refused the session at setup, and with `desired` the session ran in plaintext. Contributed by acseven in [#34](https://github.com/vdavid/smb2/pull/34), also reported in [#32](https://github.com/vdavid/smb2/issues/32) by InstaZDLL. A new `smb-encryption-required` container covers it.
- **AES-256 sessions sign**: the signing key is always 128 bits (MS-SMB2 § 3.2.1.3). It was derived at the cipher's length, so every session with a server that picked AES-256 failed with "AES-128-GMAC requires a 16-byte key", whether or not it encrypted. Reported in [#32](https://github.com/vdavid/smb2/issues/32).
- **Kerberos with AES-256 encryption derives the keys the server has**: the encryption keys come from the full Kerberos session key (`Session.FullSessionKey`, MS-SMB2 § 3.2.5.3.1), the signing key from its first 16 bytes. Every key used to come from the first 16 bytes. Verified against Windows Server 2022.
- **SMB 3.1.1 connects to a server that signs only with HMAC-SHA256** (reported in [#33](https://github.com/vdavid/smb2/issues/33)): the client offered HMAC-SHA256, the server picked it, and the client verified with AES-CMAC anyway, so the login failed with a signature mismatch. The session now signs with whichever algorithm the server selected. A new `smb-signing-hmac` container covers it.
- **A NEGOTIATE response with a malformed signing or encryption context fails the connect**, as MS-SMB2 § 3.2.5.2 asks: two contexts of a kind, an algorithm or cipher count other than one, or one this client didn't offer. It used to fall back to AES-CMAC or no cipher silently.
- **The encryption tests prove encryption**: every `encryption_*` Docker test asserts the connection encrypts with the expected cipher. They passed in plaintext for months. New `smb-encryption-aes256` (AES-256-GCM, a plain and an encrypting share) and `smb-encryption-aes256-ccm` (AES-256-CCM, required) containers cover both AES-256 ciphers.

## [0.40.0] - 2026-11-03

### Added

- **A read can list the file's named streams in its own frame**: `Tree::download_with_streams` (with `FileDownload::streams`) and `Tree::read_file_compound_sized_with_streams`. So a copy that keeps Finder tags learns which xattrs a file has at no extra round trip; the server still does the listing's work (about 0.3 ms a file on a QNAP). The listing goes after the READ in the compound, so a server that refuses it still hands back the bytes.
- **`Tree::get_xattrs`**: every xattr such a listing names, read overlapped, one round trip for the lot when they're small. FinderInfo comes out of its `AFP_AfpInfo` envelope, and a stream removed since the listing is left out.
- **`Tree::set_xattrs_on_new_file`**: a copy's xattrs onto the file or folder it has just created, overlapped, without `set_xattr`'s existence check or FinderInfo's read-back. A stream opens beside a writer holding the file, and a rename keeps them. ❗ It creates a missing file, so it's only for a path you just made.

### Fixed

- **A compound read no longer leaks a handle when its CLOSE fails**: `read_file_compound*` now sends a standalone CLOSE for it, as `stat` already did. A server that fails what follows an empty file's `END_OF_FILE` is the case that leaked.

### Notes

- **On a QNAP, deleting a file with a resource fork leaves its `._` file behind**, through macOS's own client too: the share's recycle bin moves the file, so `vfs_fruit` never unlinks the AppleDouble. A consumer cleaning up its own temp deletes `._<name>` as well. Evidence: `docs/notes/named-streams-and-xattrs.md`.

## [0.39.0] - 2026-10-31

### Breaking

- **`FileNotifyAction` has three new variants and is now `#[non_exhaustive]`**: `StreamAdded`, `StreamRemoved`, and `StreamModified` (actions 6-8), which used to fail the whole batch of events as invalid data. An exhaustive `match` needs a `_` arm.

### Added

- **Named streams, on files and folders, DFS links included** ([#9](https://github.com/vdavid/smb2/issues/9)): `list_streams`, `read_stream`, `write_stream`, and `delete_stream` on `Tree` and `SmbClient`. A stream name travels apart from its path, so a `:` in a file name stays a name character. `write_stream` never creates a missing file, and a stream op works on a file another client has open.
- **macOS extended attributes, stored the way macOS's own SMB client stores them**: `get_xattr`, `set_xattr`, `remove_xattr`, and `list_xattrs`. A Finder tag written here reads through a mount byte for byte, and the other way round, proved on a QNAP. `com.apple.FinderInfo` and `com.apple.ResourceFork` map onto `AFP_AfpInfo` and `AFP_Resource`. `get_xattr` is `Ok(None)` when the file has no such attribute and `ErrorKind::NotFound` when the file is gone. The crate stays byte-level: no plists, no tag model.
- **Reading one xattr from many files overlaps on one connection**: `get_xattr_many` and `set_xattr_many` give results in input order, each independent of the others, and `Tree::get_xattr_each` hands them over as they finish, so one slow file doesn't hold back a listing. 2,000 files took 1.7 s against a QNAP, 6.3 times the speed of `getxattr` through a macOS mount over the same route. `BatchOptions::assume_paths_exist` reads "not found" as "no attribute" for paths you just listed, at one round trip per file.
- **`Tree::fs_attributes` and `SmbClient::fs_attributes`**: whether a share has named streams, its file system's name, and its longest name.
- **`Tree::watch_with` and `SmbClient::watch_with`**: `WatchOptions::metadata` also reports xattr and stream changes, so another client's tag shows up. `watch` behaves as before.
- **`Error::StreamDeleteIgnored`**: a QNAP answers success to deleting `com.apple.metadata:_kMDItemUserTags` or `AFP_Resource` and keeps them, for macOS's own client too. `delete_stream` and `remove_xattr` check, and say so with kind `ErrorKind::Unsupported`. To clear Finder tags, write what macOS writes: a plist holding an empty array.
- **`Error::NamedStreamsUnsupported`**: what a stream op answers on a share with no named streams, kind `ErrorKind::Unsupported`.
- **`smb-consumer-fruit` in the `testing` feature** (port 10495, `TestServers::fruit_client`): a server with `vfs_fruit` and named streams. `TestServers::start_all` now also starts it and `smb-consumer-maxreadsize`, which it left out.
- **smb2-cli 0.6.0: `smb2 xattr` and `smb2 streams`.** `xattr` works like macOS's command (`-l`, `-p NAME`, `-w NAME VALUE`, `-x`, `-d NAME`), with `-j`, `--from-file`, `--json`, and `--dry-run`.

### Notes

- smb2-cli 0.6.0 also picks up 0.37.0 and 0.38.0, so it now refuses a DFS link to another server.
- Server behavior and every number above: `docs/notes/named-streams-and-xattrs.md`. No Windows server was tested.

## [0.38.0] - 2026-10-31

### Security

- **A DFS referral can no longer send your credentials to a different server by default.** A referral comes from the server, and following one dialed the host it named and signed in there, so a malicious or compromised share could point a link, a namespace root, or an Interlink at a machine of its own and capture the sign-in. A client now follows a referral only to its own server, and answers anything else with the new `Error::DfsTargetNotAllowed { path, server, target }` (kind `ErrorKind::DfsTargetNotAllowed`, not retryable) without dialing. Hosts compare after ASCII case, one trailing dot, and an IP's spelling; a short name and its FQDN, or a name and its IP, count as different.

### Breaking

- **Following a referral to another server now takes `ClientConfig::dfs_target_policy`.** `DfsTargetPolicy::SameServerOnly` is the default, `DfsTargetPolicy::Ask(Arc<dyn Fn(&DfsSignIn) -> bool + Send + Sync>)` decides per `(server, target)` pair and is asked on every use, so taking a consent back stops a link on its next call and a target's automatic reconnect too, and `DfsTargetPolicy::FollowAll` is the old behavior. A struct literal without `..Default::default()` needs the new field.

### Notes

- No smb2-cli release goes with this one. The CLI in the repo builds against 0.38.0 with the default policy, so once it's next released it refuses a link to another server. The published smb2-cli 0.5.2 stays on 0.36.2.

## [0.37.0] - 2026-10-31

### Breaking

- **A DFS link whose target can't be reached is no longer `ErrorKind::ConnectionLost`** ([#28](https://github.com/vdavid/smb2/issues/28)). It's the new `Error::DfsTargetUnreachable { path, target_count, source }`, kind `ErrorKind::DfsTargetUnreachable` (still retryable), because the connection to your share is fine: refuse that one path and keep your session. Before, a consumer reconnecting on `ConnectionLost` treated one dead link as the whole share gone. If you matched `Error::DfsNoReachableTarget` from a call through a link or from `resolve_dfs_link`, match the new variant. A namespace root whose targets are all down stays `Error::DfsNoReachableTarget` and `ConnectionLost`, since there the target is the share.

### Fixed

- **A link's target connection dropping under a call says the same thing.** A call on a link's target (followed, or on a `DfsLink::tree`) that loses that connection returns `Error::DfsTargetUnreachable` with `target_count` 1 and the loss as its `source`. A link on the share's own server, with that connection gone, still reports the lost connection.
- **A DFS link's target comes back after it dropped.** The client kept the dead connection pooled, so with `auto_reconnect` off every later call through that link failed until the whole client was rebuilt. The next call now dials the target again.

### Notes

- No smb2-cli release goes with this one: the CLI in the repo builds against 0.37.0, and the published smb2-cli 0.5.2 stays on 0.36.2.

## [0.36.2] - 2026-10-30

### Added

- **`SmbClient::resolve_dfs_link(&mut self, tree, path) -> Result<Option<DfsLink>>`: where a path behind a DFS link really lives.** `DfsLink` carries the link's target `tree` (connected and pooled, so its `server` and `share_name` name the target), the `path` on it, and the `link_path` (the link folder on your share, so you can route a whole folder at once). It answers from the referral cache when it can, else with one referral round trip, and costs nothing on a share that isn't in a DFS tree. It's `None` outside every link. With **`SmbClient::connection_for(&self, tree) -> Result<Connection>`**, also new, you can call `Tree` methods on the target directly, on your own task, instead of sending them to your share first and having each refused (#27).

### Fixed

- **A call through a DFS link no longer pays a refused request every time.** Every call through a link sent its request to your share first, got `STATUS_PATH_NOT_COVERED`, and only then went to the link's target, even when the referral cache already knew the link: one extra round trip per call, so a 1,000-file copy out of a link cost 1,000 of them. Now only the first call through a link is refused; the rest go straight to the target while the referral is fresh (MS-DFSC § 3.1.4.1), and a referral past its TTL is asked for again (#21).
- **Moving a file between folders inside a DFS link works.** `rename`, `rename_with`, and `rename_files` moved a file behind a link only within one folder, and a move like `data/a/x.txt` to `data/b/x.txt` failed with `STATUS_PATH_NOT_COVERED`. Any destination inside the same link folder works now. A destination outside the link is a move to another share, which no single SMB rename can do, so it still reports `STATUS_PATH_NOT_COVERED` (#21).

### Notes

- smb2-cli 0.5.2 builds against this release, with no changes of its own; `smb2 mv` picks up the move fix.

## [0.36.1] - 2026-10-29

### Added

- **`SmbClient::open_file_download(&mut self, tree, path) -> Result<FileDownload<'static>>`: a download that follows DFS links without borrowing the client.** It reads the same way as `download` and `Tree::download` (512 KiB chunks, adaptive read-ahead window), but the download owns its connection and tree, so the client is held for the open only. You can spawn it onto its own task, run other calls meanwhile, or stream several files over one session. Before this, the only way through a DFS link that didn't hold the client for the whole file was `open_file_reader`, positioned reads with no read-ahead, which made downloads through a link slower than the same files on an ordinary share (#26). `SmbClient::download` now delegates to it and behaves as before.

### Notes

- smb2-cli 0.5.1 builds against this release, with no changes of its own.

## [0.36.0] - 2026-10-27

### Breaking

- **The MSRV is now Rust 1.91** (was 1.87), under a new policy: smb2 supports the Rust releases from the last 12 months, and raising the MSRV is always a minor version bump with a changelog line. The `aes` and `sha2` version caps are gone, so smb2 no longer holds your whole dependency graph on older `sha2` and `aes` releases. When a dependency's newest release needs a newer Rust than yours, Cargo's MSRV-aware resolver (`resolver = "3"`, the edition 2024 default) picks one you can build. smb2-cli 0.5.0 moves to the same MSRV.

## [0.35.0] - 2026-10-23

### Breaking

- **The MSRV is now Rust 1.87** (was 1.85), so smb2 can require the fixed `ctutils` below.

### Security

- **Signature checks use `ctutils` 0.4.4 or newer**, which fixes RUSTSEC-2026-0385: earlier releases could compile the constant-time mask generation into a branch on secret values, a timing side channel. smb2 compares every response signature through it. smb2-cli 0.4.28 picks it up.

## [0.34.1] - 2026-10-22

### Fixed

- **Parallel deletes on a QNAP with the recycle bin on no longer fail with `STATUS_UNSUCCESSFUL during Close`.** When deletes on several connections are the first into a folder, QNAP's recycle bin races to create the matching `@Recycle` folder, and the losers' CLOSE comes back `STATUS_UNSUCCESSFUL` with the file left in place (`smb2 rm` at its default `-j 8` failed up to 7 of 15 files). `delete_file`, `delete_link`, and `delete_directory` now retry once, after 50 ms, when their CLOSE answers that status; any other failure, or a second one, is reported as before. `smb2 rm` picks it up in smb2-cli 0.4.27. No file was ever lost: a reported failure always meant the file was still there.

- **`smb2 mkdir -p` counts only the directories it created** (smb2-cli 0.4.26). Every directory that was already there counted as created, so a second run said "Created 4 of 4 paths." It now says "Created 1 of 4 paths; 3 already existed.", or "Nothing to create: all 4 paths already existed." when there was nothing to do.

## [0.34.0] - 2026-10-20

### Breaking

- **Deleting, renaming, stat-ing, or setting the times of a junction or symlink acts on the link, never on what it points to.** `delete_file`, `delete_directory`, `rename`, `stat` (and `stat_with_identity`, `stat_files`), and `set_times` now open the path's reparse point itself (`FILE_OPEN_REPARSE_POINT`, MS-SMB2 § 2.2.13), as Windows' own `DeleteFile`, `RemoveDirectory`, `MoveFileEx`, and `SetFileAttributes` do. Before, the server opened a junction's target, so `delete_directory` on a junction to an empty folder deleted that folder and `rename` moved it, and a symlink was refused with `STATUS_STOPPED_ON_SYMLINK`. On Samba 4.23, deleting a symlink deleted the file it pointed to. On anything that isn't a reparse point nothing changes. If you relied on `stat` describing a junction's target, stat the target's own path; listing the junction still lists the target's contents.

### Added

- **Listings say which entries are junctions and symlinks.** `DirectoryEntry::reparse_tag` is the entry's reparse tag, `Some` exactly when its attributes have `REPARSE_POINT` (both listing classes carry it in the slot that otherwise holds the EA size, MS-FSCC § 2.4.8), at no extra cost. `DirectoryEntry::is_link` says whether it names another place, so a recursive walk can list a junction without descending into it: a recursive delete that walked into one deleted the target's files.
- **`ReparseTag`**: a `u32` newtype with the well-known tags as constants (`MOUNT_POINT`, `SYMLINK`, `LX_SYMLINK`, `NFS`, `DEDUP`, `CLOUD`, `STORAGE_SYNC`, ...) and `is_name_surrogate`, the test that tells a link from a dedup or cloud-files placeholder (which carry the reparse bit too), including for tags it has no name for. Any tag round-trips.
- **`FileInfo::reparse_tag` and `FileInfo::is_link`**: `stat` and its siblings ask `FileAttributeTagInformation` (MS-FSCC § 2.4.6) in the same compound. The metadata an open hands back (`read_file_compound_with_info`, `FileReader::info`, ...) has no tag, so it's `None` there.
- **`Tree::delete_link` / `SmbClient::delete_link`** delete a link whatever kind of entry the server calls it: a junction is a directory on Windows, while Samba reports a symlink as a file and refuses `delete_directory` on one with `STATUS_NOT_A_DIRECTORY`. On a path that isn't a link it deletes a file, or a directory only if it's empty.
- `NtStatus::STOPPED_ON_SYMLINK` and `FileAttributes::is_reparse_point`.
- **`smb2 ls -R` doesn't descend into junctions and directory symlinks** (smb2-cli 0.4.25), which walked someone else's tree or looped forever on one pointing up. It still lists them. `ls --json` and `stat --json` gain `isLink` and `reparseTag` (the raw tag, or `null`).

### Notes

- **Samba doesn't mark a Unix symlink in a listing**, so `is_link` is `false` for one there and a walk can't tell. Samba 4.23.10 reports it as `ReparseTag::SYMLINK` to a `stat`; Samba 4.20.6 ignores `FILE_OPEN_REPARSE_POINT` altogether, so deleting a symlink there still deletes its target, whatever the client sends. Details: `docs/notes/samba-symlinks-and-reparse-points.md`.
- The Windows behavior follows the spec; it wasn't run against a Windows server.

## [0.33.0] - 2026-10-20

### Breaking

- **`ClientConfig` has a new `previous_session_id` field.** A struct literal that spreads `..Default::default()` (as the docs show) compiles unchanged; one that lists every field needs to add `previous_session_id: None`.

### Added

- **A client that replaces one whose connection dropped can free the files the old session had open.** Set `ClientConfig::previous_session_id` to the old client's `SmbClient::session_id()` (new), and the first session setup announces it as `PreviousSessionId` (MS-SMB2 § 3.2.4.2.3). The server then ends the old session before it answers the login, closing its handles. Without it, the server keeps them open until it notices the dead connection on its own, which after a drop with no TCP reset takes minutes, and meanwhile deleting or renaming a file the old session was writing fails with `STATUS_SHARING_VIOLATION`. smb2's own reconnects (`auto_reconnect`, `SmbClient::reconnect`) already did this; now a consumer that builds a fresh client can too. Low-level callers use the new `Connection::set_previous_session_id` before `Session::setup`. Things to know:
  - **Name only a session you've given up on.** The server ends it whether or not it was still working, so naming a live one (a sibling connection's, say) cuts it off: on a signed session its requests then fail with `Error::SignatureInvalid`, since the server's refusal comes back unsigned.
  - **Samba only ends a named account's session.** It ignores the field on a guest login (verified against Samba 4.20.6).
  - **Windows 8.1 and later also close the old session's durable opens**, so leave it unset if you mean to reclaim one.

## [0.32.1] - 2026-10-19

### Fixed

- **Kerberos `trace` logs no longer print part of a key.** Two lines printed the first eight bytes of the user's long-term key and of the AS session key. They print the key length now, as every other key log does.

### Changed

- **Log lines print paths, shares, names, hosts, and users as quoted, keyed fields.** `tree: exclusive delete of Summer (Lake House)/a.jpg refused ...` is now `tree: exclusive delete refused (...), deleting shared path="Summer (Lake House)/a.jpg"`, and the same goes for every line that carried one (`path=`, `share=`, `from=`/`to=`, `server=`, `namespace=`, `host=`, `user=`, ...), at every level. A bare name has no end a reader can find, so a consumer's log parser, filter, or redactor couldn't tell where it stopped, and a hostile name could pass for the rest of the line. `{:?}` quoting escapes `"`, `\`, and newlines, so the value always ends at its closing quote. Paths appear as the caller passed them rather than in wire form. Log text isn't API, but if you grep or parse smb2's logs, expect the new shape. A test now keeps future lines to it (`AGENTS.md` § Logging).

## [0.32.0] - 2026-10-19

### Breaking

- **A request whose own send broke the connection reports a lost connection.** When the socket failed while a request was being written (the server reset the connection, say, so the write got `EPIPE` or `ECONNRESET`), that request came back as `Error::Io`, which classifies as `ErrorKind::Io` ("the connection may still be fine") and isn't retryable, while every other request in flight on the connection got `Error::Disconnected`. A consumer then failed the one file it was writing even though it recovered everything else. That request now gets the new `Error::SendFailed { command, source }`: `ErrorKind::ConnectionLost`, retryable, with the OS error kept as its `source` (and in its message) for the log. The connection already reports `is_disconnected()` by the time the caller hears. `Error` is `#[non_exhaustive]`, so every `match` compiles unchanged, but code that matched `Error::Io` to spot a dead connection should branch on `kind()` instead. `Error::Io` from an established connection now only means a local failure, like a streamed upload's own callback.
- **A file handle you drop is closed.** `FileWriter`, `FileReader`, `FileUpload`, `FileDownload`, `DirectoryReader`, and `Watcher` used to leave the handle open on the server when dropped without `finish`, `abort`, or `close` (a debug line said it "may leak"), so the file stayed locked until the session ended. A copy that stopped on its first failure and dropped its writers then couldn't delete their partial files: `STATUS_SHARING_VIOLATION` until it reconnected. Now the drop sends a CLOSE, without a flush for a writer, and queues it before it returns: it reaches the server after the requests that handle already sent and before anything you send next, so deleting the file right after dropping its writer works. With no credit on hand it goes out a moment later instead; that, and a drop outside any async runtime in the same case, are the only times the handle stays open. A handle is never closed twice: once `finish`, `abort`, or `close` has started a CLOSE, dropping it sends nothing more. If you relied on a dropped handle staying open (to keep a file locked, say), keep the handle alive instead.

### Fixed

- **A `FileWriter` whose `finish` failed at the FLUSH, or a `FileUpload` whose last FLUSH failed, closes its handle when dropped.** It used to stay open for the rest of the session.
- **`send_queue_depth()` no longer creeps up when callers are cancelled.** A request dropped while it waited for the socket kept counting as queued forever, so the gauge could read non-zero on an idle connection.

### Notes

- An `async fn` that holds a handle only for the call (`write_file_compound`, the pipelined reads and writes, `copy`) still leaves the handle open if its future is dropped between the CREATE and the CLOSE. Until the CREATE's answer arrives, the client doesn't know which handle to close, so fixing it needs the connection itself to close the handle of an answer nobody is waiting for: [#24](https://github.com/vdavid/smb2/issues/24).

## [0.31.1] - 2026-10-19

### Fixed

- **Copying small files to an older Samba NAS no longer drops the connection.** A file that fits in one WRITE went up as one compound CREATE + WRITE + FLUSH + CLOSE. Samba 4.4 through 4.15 (and early 4.16.x / 4.17.x, which covers a lot of NAS firmware) refuses a FLUSH with anything after it in a compound, and the refusal crashes the server's connection process a moment later (Samba bug 15172), so a small-file copy lost its connection on the first file or two, and every reconnect tripped it again. The write now ends its compound on the FLUSH and sends the CLOSE on its own. This is the shape MS-SMB2 allows a server to process asynchronously, so it works on every server, Windows included, and the crate no longer has to learn per connection that Windows refuses the old chain. It costs one more round trip per small file: on a QNAP over Wi-Fi, 5.5 ms became 9.7 ms per file one at a time, and 1.3 ms became 2.0 ms at eight in flight. Affects `write_file`, `write_file_compound`, `write_file_compound_exclusive` (on `Tree` and `SmbClient`), `SmbClient::upload` for small data, and `smb2 put` (smb2-cli 0.4.21).
- **A small-file write the server can't flush is an error.** The compound write used to log a refused FLUSH and report success. It now closes the handle and fails with `Error::Protocol { command: Command::Flush, .. }`, as `FileWriter::finish` always has, so "written" means the server said the data is on disk.

### Changed

- **`Connection::compound_write_limit()` counts the CREATE and FLUSH next to the WRITE**, not the CLOSE that no longer rides along. It moves only on a server with a small credit window, and only up: one credit more.

## [0.31.0] - 2026-10-16

### Breaking

- **Two security refusals classify differently now.** Both enums are `#[non_exhaustive]`, so every `match` compiles unchanged, but code that branches on the old kinds sees new ones:
  - A response whose signature is missing or wrong, on a session that signs, was `Error::InvalidData` (`ErrorKind::InvalidData`) and is now `Error::SignatureInvalid` (`ErrorKind::SignatureInvalid`). The same goes for a login whose final SESSION_SETUP response is unsigned or doesn't verify, which was `Error::Auth` (`ErrorKind::AuthRequired`).
  - A login naming an account that the server answered with a guest or anonymous session was `Error::Auth` (`ErrorKind::AuthRequired`) and is now `Error::GuestSessionRefused` (`ErrorKind::GuestSessionRefused`). If you show "check your username and password" for `AuthRequired`, show it for this one too: on a Samba set to `map to guest = bad user`, it's what a wrong password looks like.
  - Neither is retryable, as before. `crypto::signing::verify_signature` returns `Error::SignatureInvalid` for a signature that doesn't verify, too.

### Added

- **Tell a tampered or broken connection from a malformed reply.** `Error::SignatureInvalid { command, message_id, reason }` says which response was refused, and `reason` (the new `error::SignatureFailure`) says whether it carried no signature (`Missing`) or a wrong one (`Mismatch`). A consumer can now warn that the connection may be tampered with, without matching message text. The connection stays up; only the request the response answered fails. A WRITE answered this way closes its upload's handle, as before.
- **Tell "your password was taken as guest" from other login failures.** `Error::GuestSessionRefused { username, anonymous }` carries the account the login named and whether the server offered an anonymous session rather than a guest one.
- **`smb2` names a refused signature** (smb2-cli 0.4.20): a reply that fails its signature check reports which command it answered and whether the signature was missing or wrong, where it used to say "Invalid data: signature verification failed".

## [0.30.0] - 2026-10-14

### Breaking

- **`FileInfo` and `DirectoryEntry` are `#[non_exhaustive]`, and both have a new `changed` field.** Marking them now, on the way to 1.0 ([#11](https://github.com/vdavid/smb2/issues/11)), means the next thing either one reports arrives in a minor release instead of breaking every struct literal again, the way `attributes` did in 0.28.0. Reading the fields is unchanged. Code that builds one by hand (a test fixture for code that maps entries, say) can no longer use a struct literal: both now implement `Default`, so start from `DirectoryEntry::default()` (or `FileInfo::default()`) and assign the fields you care about. Clippy's `field_reassign_with_default` doesn't fire on that for a `#[non_exhaustive]` type from another crate. A pattern that destructures either one needs a `..`.
- **New error variants: `Error::HandleInvalidated`, `Error::ResumeRefused`, and `ErrorKind::ResumeRefused`.** Both enums are `#[non_exhaustive]`, so every `match` compiles unchanged, but check what your `_ =>` arm does with them. `HandleInvalidated` is the one existing code meets: a file handle or `Tree` from before a reconnect now fails with it where it used to keep going (see Fixed). It classifies as `ErrorKind::ConnectionLost` and is retryable, so code that retries on `is_retryable()` reopens the file and carries on.

### Added

- **A rename can replace the file at its destination, in one step on the server.** `rename_with` and `rename_files_with` (on `SmbClient` and `Tree`) take a `RenameOptions`, and `RenameOptions::new().replace_if_exists(true)` swaps the source in under a name that's already taken. That's the safe way to save over a file: write `notes.txt.tmp`, then rename it over `notes.txt`, and the server swaps the file under the name in one step, so `notes.txt` never goes missing the way it does between a delete and a rename. `rename` still refuses a taken name with `ErrorKind::AlreadyExists`. A directory at either end is refused either way. The CLI's `mv` gets `--replace` for the same thing. Based on [#4](https://github.com/vdavid/smb2/pull/4) by @kalicyh.
- **List a big folder a batch at a time.** `open_directory_reader` (on `SmbClient` and `Tree`) returns a `DirectoryReader`, and each `next_batch()` hands over one server answer's worth of entries (a few hundred, typically), so a 100,000-entry folder can be shown as it arrives, never sits in memory whole, and can be abandoned after the first batch with `close()`. The end of the listing closes the handle by itself. `next_batch()` is cancel-safe: dropped in a `select!`, the next call returns the batch the dropped one asked for, not the one after it. After a reconnect a reader fails with `Error::HandleInvalidated` (the server's place in the listing went with the old session), so open a new one. `list_directory` now collects through a reader and sends exactly the same requests as before. Based on [#4](https://github.com/vdavid/smb2/pull/4) by @kalicyh.
- **Checkpoint an upload without closing it.** `FileWriter::flush_checkpoint()` sends what's buffered, waits for every WRITE, flushes the file on the server, and returns a `WriteCheckpoint`: the offset everything before is known to be on disk, and the file's `FileIdentity` (also on `FileWriter::identity()`, asked in the same round trip as the open). The offset moves only once the flush succeeds, and dropping the call loses nothing. `FileWriter::durable_offset()` holds the last one. Based on [#4](https://github.com/vdavid/smb2/pull/4) by @kalicyh.
- **Resume an interrupted upload, safely.** `resume_file_writer(path, &checkpoint)` (on `SmbClient` and `Tree`, plus the free `open_file_writer_resume`) reopens the file a `WriteCheckpoint` names and carries on writing from its offset, but only once the server has proven, in the one round trip that opens it, that the file is still there, is still the same file (by its `FileIdentity`), and is at least as long as the checkpoint. Otherwise it writes nothing, closes what it opened, and fails with the new `Error::ResumeRefused`, whose `ResumeRefusal` says which (`Missing`, `Replaced`, `IdentityUnavailable`, `Truncated`); it classifies as the new `ErrorKind::ResumeRefused` and isn't retryable, so a resume layer can tell "start the upload over" from a network problem, which comes back as itself. It never creates a file. Bytes the crash left past the checkpoint get overwritten, and `finish` trims whatever is still past the last write, so a finished resume matches a fresh upload. `create_file_writer_at` stays as it was, for patching a region of a file you know. Based on [#4](https://github.com/vdavid/smb2/pull/4) by @kalicyh.
- **See metadata-only changes that `modified` misses.** `FileInfo::changed` and `DirectoryEntry::changed` carry the file's change time (`ChangeTime`), which moves when the attributes, the timestamps, or the security change, not only the contents. Every listing, `stat`, and open already got it back, so it costs nothing on the wire; a sync tool compares it next to `modified` to catch a file whose Hidden flag or date was touched. Based on [#4](https://github.com/vdavid/smb2/pull/4) by @kalicyh.
- **Ask which file a path names, at no extra round trip.** `stat_with_identity` (on `SmbClient` and `Tree`) returns what `stat` does plus the file's `FileIdentity` (its index number and volume serial), or `None` when the server won't say in full. It's how a sync tool tells a renamed file from a new one, and it's the same identity a `WriteCheckpoint` carries, so you can check a path against a checkpoint before resuming. The identity rides in the same compound as the stat, after the metadata, so a server that refuses it still answers the stat. Plain `stat` doesn't ask and sends exactly what it did. Based on [#4](https://github.com/vdavid/smb2/pull/4) by @kalicyh.
- **A checkpoint saves and loads with serde.** With the `serde` feature, `WriteCheckpoint` and `FileIdentity` implement `Serialize` and `Deserialize`, so a resume layer can write a checkpoint to disk as JSON (or anything serde speaks) and read it back after a crash. Based on [#4](https://github.com/vdavid/smb2/pull/4) by @kalicyh.
- **A listing can say which file each entry is.** `ListOptions::new().index_numbers(true)`, passed to `list_directory_with` or `open_directory_reader_with` (on `SmbClient` and `Tree`), fills the new `DirectoryEntry::index_number` with the file system's 64-bit file ID, the same number `stat_with_identity` puts in `FileIdentity::index_number`, in the same round trips. A sync tool can tell a renamed file from a new one across a whole folder without a `stat` per entry. It's opt-in because it asks for a different listing class (`FileIdBothDirectoryInformation`); a server that doesn't know it gets the usual listing on the same handle, with every `index_number` `None`. The default listing sends exactly what it did. The number alone isn't a `FileIdentity`: it's unique within a volume, and a listing doesn't say which volume.
- **`smb2 ls -i` shows each entry's index number** (smb2-cli), the file ID that stays with a file through a rename, as a column in front of the row and as `indexNumber` in `--json`.
- `NtStatus::INVALID_INFO_CLASS`.
- **`smb2 ls` starts printing after one round trip** (smb2-cli). It used to list everything, sort it, and only then print, so a big folder or an `ls -R` showed nothing until the very end. Now each batch the server sends is printed as it arrives, in the server's order: `ls -R` over 15,250 photos on a QNAP printed its first line after 0.15 s instead of 7.6 s. `--sort` gives the old sorted output, and `--json` stays sorted. `ls … | head` now stops the listing and exits 0, where it used to panic on the closed pipe.
- **`smb2 stat` shows the change time** (smb2-cli), as `changed:` beside the other three times and as `changed` in `--json`, which `ls --json` carries too. It moves when only a file's attributes or dates change, so it shows the edits `modified` misses.
- `Error::HandleInvalidated { opened_on, current }`, carrying the connection generations involved. It classifies as `ErrorKind::ConnectionLost` and is retryable: open the file again.

### Fixed

- **A file handle from before a reconnect can no longer read or write the wrong file.** A reconnect revives the connection in place, so a `FileReader`, `FileWriter`, `FileDownload`, `FileUpload`, or `Watcher` opened earlier kept a working connection and went on sending its old file id into the new session, which numbers its handles from scratch and may have given that id to a different file. Now every request from such a handle fails with the new `Error::HandleInvalidated` before it reaches the wire, and closing or aborting one sends nothing and succeeds, since the server let go of it with the session. The same guard covers the calls that hold a handle across many round trips (`list_directory`, the pipelined and streamed reads and writes, `write_file_with_progress`, and the server-side copies). Based on [#4](https://github.com/vdavid/smb2/pull/4) by @kalicyh.
- **A `Tree` from before a reconnect can no longer act on another share.** A new session numbers its tree connects from scratch, so a share's old tree id could name a different share there, and a `delete_file`, `rename`, or write through the old `Tree` landed in it. Every request through a `Tree` is now refused with `Error::HandleInvalidated` once its session is gone, or when it's sent on a connection other than its own; listings, reads, and `stat` with `auto_reconnect` on reconnect the share and carry on as before. Based on [#4](https://github.com/vdavid/smb2/pull/4) by @kalicyh.
- **A revived connection no longer starts with credits the dead session owned.** A send that waited for credits through a reconnect and then went unsent handed its credits back into the new session's budget, and could take a request in the new session's window for its own, so the new connection could send more than the server had granted, which some servers answer by going silent. The credits now go back to the session they came from. Based on [#4](https://github.com/vdavid/smb2/pull/4) by @kalicyh.
- **Passwords and keys stay out of `{:?}` output.** `ClientConfig`, `Session`, `DerivedKeys`, `KerberosCredentials`, the Kerberos `EncryptionKey`, `CcacheCredential`, and the CLI's credentials used to print them in full when a consumer logged one with `Debug`; they now print `***` in their place, and every other field as before. Based on [#4](https://github.com/vdavid/smb2/pull/4) by @kalicyh.
- **An upload no longer counts a WRITE the server answered short.** A server may write fewer bytes than a WRITE sent, and every streaming upload (`FileWriter`, `FileUpload`, `write_file_pipelined`, `write_file_streamed`, `write_file_with_progress`) used to count what it said and carry on, leaving a hole in the file it reported as written. It's now an error (`ErrorKind::InvalidData`), and the handle is closed. Based on [#4](https://github.com/vdavid/smb2/pull/4) by @kalicyh.

## [0.29.1] - 2026-10-14

### Fixed

- **A project on Rust 1.85 or 1.86 builds again.** `ctutils` 0.4.3, a patch release, raised its minimum Rust to 1.87, and a fresh resolve picked it up unless the project declared its own `rust-version`. `ctutils` is now capped below 0.4.3, the way `aes` is capped for the same reason.

### Changed

- Dependencies updated: `futures-util` 0.3.34, `log` 0.4.34, `thiserror` 2.0.21, `tokio` 1.53.2.

## [0.29.0] - 2026-10-14

### Breaking

- **`ClientConfig` has a new `response_timeout` field.** A struct literal that spreads `..Default::default()` (as the docs show) compiles unchanged; one that lists every field needs to add it, and `Some(Duration::from_secs(30))` keeps the previous behavior.

### Added

- **Bound how long `SmbClient::connect` waits on a silent server**, with `ClientConfig::response_timeout`. It's the same deadline `Connection::set_response_timeout` sets, but in force from the very first request, the NEGOTIATE inside `connect`, which no setter can reach. Together with `timeout` for the TCP connect, a `connect` against a server that never answers now gives up within roughly the sum of the two. Defaults to 30 s, as before.
- `Connection::response_timeout()` reads the deadline currently in force.

### Fixed

- **A server that accepts the connection and then never answers can no longer hang `connect` forever** ([cmdr#406](https://github.com/vdavid/cmdr/issues/406)). The NEGOTIATE that opens every connection waited for its answer with no deadline, so `SmbClient::connect`, `Connection::negotiate`, and any reconnect built on them never returned. It now gets the same response deadline as every other request and gives up with `Error::Timeout`, or `Error::ServerUnresponsive` when the connection is provably dead. A reconnect keeps whatever deadline the connection had.
- **A DFS target connection keeps the response deadline you set on the client.** It used to start from the 30 s default whatever the primary connection had, so a deadline tuned on `SmbClient::connection()` silently didn't cover the server a DFS namespace actually sends you to.

## [0.28.0] - 2026-10-12

### Breaking

- **`FileInfo` and `DirectoryEntry` carry the file's attributes**, in a new `attributes` field. Code that builds either one by hand (a test fixture, say) needs to fill it in; `FileAttributes::default()` means none.

### Added

- **A copy keeps its source's Hidden and Read-only flags, in the frames it already sends.** Every listing, `stat`, and open already got the file's attributes back, and now you do too: `DirectoryEntry::attributes` and `FileInfo::attributes` (so `FileDownload::info()`, `FileReader::info()`, and `read_file_compound_with_info` as well) hand them over as a `FileAttributes`, with `is_hidden()`, `is_readonly()`, and `is_directory()`. To set them, `FileTimes::set_attributes` puts them in the same SET_INFO as the times, so a writer stamps its copy's date and Hidden flag with one `FileWriter::set_times`, and `set_times` by path sets them on a file or a directory. What you pass replaces the file's attributes, and empty ones clear them all. Only the attributes a server lets you set go out, so you can pass a source's straight through: Directory, Sparse, and the like stay off the wire.
- `NtStatus::CANNOT_DELETE`, what deleting a Read-only file gets. Clear Read-only first.

## [0.27.2] - 2026-10-07

### Added

- **Set a file's timestamps, and keep a copy's date with no extra round trips** ([#22](https://github.com/vdavid/smb2/issues/22)). `Tree::set_times` and `SmbClient::set_times` set any of a file's or directory's four times and leave the rest as they are, so you can set only the modification time. Build what to set with `FileTimes`, shaped like `std::fs::FileTimes`: `FileTimes::new().set_modified(t)`, where `t` is a `FileTime` (one `stat` returned, say) or a `SystemTime`. It's one round trip, follows DFS links, and works on directories. A server restamps a file when the handle that wrote it closes, so a writer stamps its own handle with `FileWriter::set_times` before `finish`, and that stamp holds. `Tree::set_handle_times` does the same on any handle you opened. A `FileTime` with its top bit set isn't a date (on the wire it's a handle switch or a forbidden value), so it's refused before anything is sent.
- **Reads hand out the file's dates, at no extra cost.** Every open already gets the file's size and times back, and now you do too: `FileDownload::info()`, `FileReader::info()`, and the new `read_file_compound_with_info` / `read_file_compound_sized_with_info` (on `Tree`, and the first on `SmbClient`) return a `FileInfo`. A copy no longer needs a `stat` beside the read to learn the source's date. `FileDownload::info()` is `None` only for a download you built with `FileDownload::new` around your own handle.
- `FileTime` converts from a `SystemTime` with `From`/`Into`.

## [0.27.1] - 2026-10-05

### Fixed

- **A deleted file's name is free right away, even when macOS has the file cached open** ([cmdr#307](https://github.com/vdavid/cmdr/issues/307)). After any app reads a file through a macOS mount, macOS keeps it open on the server for about a minute. `delete_file` let that open stand, so the file sat in `STATUS_DELETE_PENDING` and writing the same name again failed for up to a minute. `delete_file` now opens the file without sharing read or write, which makes the server ask that client to let go first, and the file is gone at once. When another client genuinely has the file open, the delete goes ahead sharing everything, as before, and the file goes when that client closes it.

## [0.27.0] - 2026-09-29

### Breaking

- **A call through a DFS link no longer moves your `Tree` to the link's target** ([#20](https://github.com/vdavid/smb2/issues/20)). `list_directory`, `read_file`, `write_file`, `stat`, `delete_file`, `rename`, `create_directory`, and the other single-file methods used to rewrite the tree in place, so after one call through `data` (a link to `\\fs02\files`), every later path on that tree was read against `files` on `fs02`: browsing back to the share root or into a sibling folder hit `NOT_FOUND`, or read, overwrote, or deleted a same-named file there. The tree now stays on its own share, and your paths always mean the same thing. If you relied on the rewrite, go back to the paths you started with. `resolve` answers the same way, link folder included (`data/hello.txt`, where it used to say `hello.txt`).
- **`open_file_reader`, `create_file_writer`, `create_file_writer_exclusive`, and `create_file_writer_at` on `SmbClient` take `&mut self`**, where they took `&self`. Following a DFS link can mean dialing the server it points at, which adds to the client's connection pool. The `Tree`-level openers and the free `open_file_reader` / `open_file_writer` functions are unchanged.

### Changed

- **The methods that never replay after a reconnect take `&Tree`**: `write_file*`, `delete_file`, `delete_files`, `stat_files`, `rename`, `rename_files`, `create_directory`, `delete_directory`, `read_file_with_progress`, `write_file_with_progress`, `write_file_streamed`, and `flush_file`. Passing `&mut tree` still compiles; clippy's `unnecessary_mut_passed` asks you to drop the `mut`. The ones that replay (`list_directory`, `read_file*`, `fs_info`, `stat`, `resolve`) keep `&mut Tree`, because a reconnect gives the share a new tree id.

### Fixed

- **Every `SmbClient` call follows a DFS link inside a share** ([#15](https://github.com/vdavid/smb2/issues/15)). The single-file methods did, but `download`, `upload`, `watch`, `open_file_reader`, the three `create_file_writer*` methods, `read_file_with_progress`, `write_file_with_progress`, `write_file_streamed`, `delete_files`, `stat_files`, and `rename_files` answered a path behind a link with `STATUS_PATH_NOT_COVERED`, so browsing into a link worked and copying or watching a file there didn't. They now resolve the link, open on its target, and retry once. The streaming, handle, and watch calls hand their handle the target share and leave the tree you passed on its own share; a batch follows the link item by item, asking for the referral once, so its other items and your tree stay put. The progress and streamed calls retry only a refused open, before any callback runs or any source chunk is read. A link a call follows reuses one tree connect per target share rather than leaking one per call. A referral that fails now hands back the server's `STATUS_PATH_NOT_COVERED` rather than the referral's own error (unless the link resolved and none of its targets answered, which is `Error::DfsNoReachableTarget`). A `rename` through a link moves its destination along when both names sit in one directory, and keeps `STATUS_PATH_NOT_COVERED` otherwise, where it used to send the destination unchanged to the target share. `Pipeline` still reports a link per operation; its docs now say so.
- **Downloads, uploads, file readers and writers, and watches work on a DFS namespace, and can no longer touch the wrong share** ([#14](https://github.com/vdavid/smb2/issues/14)). A share `connect_share` resolved to another server lives on that server's connection, but `download`, `upload`, `watch`, `open_file_reader`, the three `create_file_writer*` methods, and `write_file_with_progress` sent it over the primary one anyway. The primary's session doesn't know that share's tree id, so these calls failed with `STATUS_NETWORK_NAME_DELETED` on a share every other method could use. Worse, when the id happened to match a share the primary did have, a download read from it and an upload wrote into it. They now go over the share's own connection, like every other method, and a share whose connection a reconnect dropped gets `Error::Disconnected`.
- **A `stat` answered during a download no longer waits for the rest of the download to arrive first.** On tokio's multi-thread runtime, the task a response wakes waits on the same worker thread as the connection's receiver task, and nothing else may run it. A receiver that kept finding the next frame ready (a loaded client, a fast link) went on routing READs back to back, so a side `stat` on a QNAP NAS ran 333 ms after its answer came in. The receiver now steps aside for one turn after each frame it routes, which costs about 40 ns a frame, so the woken caller runs first.
- **A download that starts after an idle spell no longer leaves a standing queue ahead of everything else on its connection** ([#10](https://github.com/vdavid/smb2/issues/10)). After a quiet spell, TCP restarts slow start, so a download's first READs cross slower than the rate the connection measured last time. The download counted them as landed at that rate, sent more, and the surplus stayed queued for the rest of the file: in the simulator at 3 MB/s, 2.6 MB against a 690 KB target at +200 ms, and 868 KB against 270 KB at +60 ms. Downloads now check that estimate against the READs whose answers haven't arrived yet, the same way uploads have since 0.26.0. They look at every READ in flight, so an answer the server sent out of order counts as arrived. They do it while the first flight lands, which is where slow start bites. Throughput is unchanged on every simulated link.

## [0.26.0] - 2026-09-24

### Breaking

- **A build with `default-features = false` now has to pick a runtime.** The async runtime is a Cargo feature now (see Added), and a build with neither `tokio` nor `smol` fails with a compile error that says so. Add `features = ["tokio"]` to keep what you had. Builds on the default features change nothing.

### Added

- **smb2 runs on smol, and through smol on any executor** ([#1](https://github.com/vdavid/smb2/issues/1)). The README called the crate runtime-agnostic, but it called tokio's reactor directly, so on smol it panicked with "there is no reactor running". Now the runtime is a feature: `tokio` (on by default, nothing changes for existing users) or `smol`, which brings its own reactor and executor threads, so `futures::executor::block_on` and friends work too. With both on, a call made inside a tokio runtime runs on tokio and anything else on smol, so a dependency somewhere in your graph turning `smol` on can't move you off tokio. Every socket, timer, and background task goes through it, the Kerberos KDC client's included, and a Samba suite (guest, NTLM, signing, encryption, streaming, a watcher) runs against a smol-only build in CI. See the new `smol_list_shares` example.

### Changed

- **`TcpTransport::connect` and `connect_with` take any `impl Display` address**, where they took tokio's `ToSocketAddrs` plus `Display`. Everything that worked before still does (`&str`, `String`, `SocketAddr`); the display form is what gets resolved.

## [0.25.2] - 2026-09-24

### Changed

- **A listing waits less behind a download or upload.** The adaptive read-ahead and write-behind windows keep a margin on top of the round trip (the headroom) so the pipe stays full, and every other request on the connection queues behind it. It was a fixed 250 ms. Now each connection learns it per direction from how late answers arrive, from 30 ms on a steady link up to 500 ms on a jittery one, and keeps it for the next transfer the same way it keeps the rate (30 s, cleared on reconnect). Answers Samba sends out of order, timestamps a few ms off, and TCP's slow restart after an idle spell don't read as jitter. Measured against Samba with a `stat` every 20 ms on the same connection (median wait during the transfer, against 0.25.1):
  - 30 MB/s, +1 ms, steady: 35 ms against 141, at the same throughput.
  - 3 MB/s uplink, +60 ms: 160 ms against 343. The windows now budget for the round trip of the quickest small request rather than NEGOTIATE's, which overstated it whenever a connection's first exchange was slow.
  - 30 MB/s, +20 ms with ±40 ms jitter: 107 ms against 225, and 24.7 MB/s against 16.9.
  - A real QNAP NAS over Wi-Fi: 61 ms against 92 during a 32 MiB download, at the same throughput. No other measurement there moved beyond noise.
  - The trade: a server that freezes now and then (a NAS disk seeking) is mostly left uncovered, so transfers run 4–7% slower through recurring 150 ms freezes, while a listing waits 52–108 ms through them instead of ~140.
- **`download_rate_hint` and `upload_rate_hint` report what the link can carry, so `quick_read_limit` and `quick_write_limit` stop streaming files that one frame moves faster.** They used to report the last transfer's pace, which a small window keeps well under the link's speed: a 4 MiB download at +60 ms on a ~1 GB/s link reported ~24 MB/s, so a consumer choosing by `quick_read_limit` streamed files a compound READ moves in half the time. The rate now comes from answers that queued behind each other on the wire, timed as they arrived, so a consumer catching up after a stall no longer reports a link several times faster than the real one either. It still errs low. The adaptive windows pace by the same rate, so they open faster on fast, distant links. `quick_read_limit` and `quick_write_limit` keep their fixed 250 ms budget.

Both changes come from a grid of 28 shaped links plus a real-NAS validation, written up in `benchmarks/read-ahead/results/self-tuning.md`.
- **A listing waits less behind a download or upload, on steady links and on ones that jitter or stall.** The adaptive windows' margin on top of the round trip (the headroom) was a fixed 250 ms; it's now learned per connection and per direction from how late answers come, and kept for the next transfer the same way the rate is (30 s, cleared on reconnect). On a steady link it shrinks to 30 ms, so what a `stat` waits behind drops accordingly: on a 30 MB/s link against Samba, 52–66 ms instead of 141 ms during a download, and 70 ms instead of 142 ms during an upload, at the same throughput. Where answers jitter it grows, up to 500 ms, and shrinks again once they stop. A server that freezes now and then (a NAS disk seeking) is mostly left uncovered: transfers run ~4–7% slower through recurring 150 ms freezes, and a listing waits 52–108 ms through them instead of ~140. Answers Samba sends out of order, answers timed a few ms off, and TCP's slow restart after an idle spell aren't mistaken for jitter. The round trip the windows budget for is now the quickest small request's rather than NEGOTIATE's alone, which overstated it whenever a connection's first exchange was slow; on a 3 MB/s uplink a `stat` behind an upload waits 161 ms where 0.25.1's waited 343. `quick_read_limit` and `quick_write_limit` keep their fixed 250 ms budget. The parameters come from a grid of 28 shaped links in `benchmarks/read-ahead/results/self-tuning.md`.

### Fixed

- **`write_file` flushes on Windows servers.** It sends CREATE, WRITE, FLUSH, and CLOSE in one frame, and Windows refuses a FLUSH that isn't last in a chain (`STATUS_INTERNAL_ERROR`), so a small file written to Windows was never flushed to disk, and nothing said so. Now the first write on a connection notices the refusal and flushes that file again, and later writes to that server end the chain on the FLUSH and close separately. That costs one extra round trip per file, on Windows only; Samba and NAS servers keep the one-round-trip write.

### Notes

- **The new `__bench-tuning` feature is internal.** It exposes a hidden `smb2::__bench` module that overrides the read-ahead tuning process-wide, for `benchmarks/read-ahead/`. It's unstable, outside SemVer, and can change or go away in any release, so don't enable it in an application.

## [0.25.1] - 2026-09-23

### Fixed

- **A login named `Guest` connects as guest again.** 0.25.0 refused a guest or anonymous session to every login that names an account, `Guest` included, so a consumer that signs in to guest shares as `Guest` (the long-standing way to ask for one) failed with `Error::Auth`. Now `Guest`, in any ASCII case, is a guest login on purpose, exactly like an empty username, which relaxes 0.25.0's breaking change for that one name. Keep using `Guest` if you did: some servers accept the named `Guest` login but refuse an anonymous (empty-username) one. Any other name answered as guest still fails, look-alikes such as `guest1` or `DOMAIN\Guest` included, and a `Guest` login the server answers with a full session (an enabled Windows `Guest` account) is verified like any other account.

## [0.25.0] - 2026-09-23

### Breaking

- **A login with a username fails when the server answers it as a guest.** Samba with `map to guest = bad user` does that for a wrong password or an unknown user, and those logins used to connect as guest silently; they now fail with `Error::Auth`. To connect as guest on purpose, leave the username empty. Details under Security below.

### Security

- **A signed session no longer accepts an unsigned response.** The client verified a response's signature only when the response itself claimed to be signed, so someone on the network path could clear the `SMB2_FLAGS_SIGNED` bit and rewrite file contents, listings, or metadata without any error. Now every response on a signed session is verified, except the two kinds MS-SMB2 § 3.2.5.1.3 exempts (interim `STATUS_PENDING` responses and oplock break notifications). A stripped or forged response fails with the same error as a bad signature and ticks `signature_failures`. Thanks to [@rwbh](https://github.com/rwbh) for the report, the proof of concept, and the suggested fix ([#5](https://github.com/vdavid/smb2/issues/5)).
- **Signatures are compared in constant time**, so a verifier's timing no longer reveals how many leading bytes of a forged signature were right. Also from [#5](https://github.com/vdavid/smb2/issues/5).
- **Nobody on the network path can switch signing or encryption off at login.** Whether a session is signed and encrypted is decided by flags in the server's last SESSION_SETUP response, and the client believed them without checking. Setting `IS_GUEST` there turned signing off for the whole session, and clearing `ENCRYPT_DATA` turned encryption off, which reopened everything the fix above closes. Now a login with a username (NTLM or Kerberos) verifies that response's signature before reading its flags: on SMB 3.x it must be signed, as MS-SMB2 § 3.2.5.3.1 requires, and on SMB 2.x a signed one must verify. On SMB 3.1.1 a good signature also vouches for the whole negotiation, since the signing key comes from a hash of it. A missing or bad signature fails the login with `Error::Auth`.
- **A login with a username no longer quietly becomes a guest session.** When a server answers a named login with a guest or anonymous session, the login now fails with `Error::Auth` (`ErrorKind::AuthRequired`) saying so. That covers the tampering above, and it changes one thing you might notice: a Samba server set to `map to guest = bad user` answers a wrong password (or an unknown user) with a guest session, which used to connect you as guest with no signing and now reports the login as failed. To connect as guest on purpose, leave the username empty, which works as before.

### Changed

- **Uploads fill a fast link and stop blocking the connection on a slow one**, the way downloads have since 0.24.0. Every pipelined upload (`FileWriter`, `FileUpload` from `SmbClient::upload`, `Tree::write_file_pipelined`, `Tree::write_file_streamed`, `SmbClient::write_file_with_progress`) now writes 512 KiB WRITEs (`UPLOAD_CHUNK_SIZE`, capped at `MaxWriteSize`) with an adaptive write-behind window: about `upload rate × (RTT + 250 ms)` handed to the connection but not yet confirmed, at least one WRITE, at most 4 MiB. They used to keep up to 32 WRITEs of `MaxWriteSize` in flight (up to the connection's 32 MiB write budget), and every other request on the connection queued behind all of it. Measured against Samba with the uplink shaped (`benchmarks/read-ahead/results/adaptive-uploads.md`), 8 MiB uploads:
  - 375 KB/s: a `stat` on the same connection waits 1.5 s at most, down from 23.4 s, and a cancel takes 2.0 s, down from 6.1 s. Same total time.
  - 3 MB/s: a `stat` waits 370 ms at most, down from 2.9 s.
  - Fast links keep their throughput (100 MiB: 793 MB/s unshaped, against 637 before; 45.6 MB/s at +60 ms against 49.7; 16.0 at +200 ms against 16.6), and the worst `stat` at +200 ms drops from 1.8 s to 416 ms.
  - The next upload on a connection starts from the rate the last one measured. A cold connection sends one WRITE and opens the window once it's answered, so a small streamed file pays one extra round trip; `quick_write_limit` (below) is how a consumer avoids it.
  - To keep the old behavior on a `FileWriter`: `.with_chunk_size(max_write_size).with_write_behind(WriteBehind::Fixed(32))`.
- **`FileUpload::write_next_chunk` pipelines.** Each call hands one WRITE over and returns while the window has room, `bytes_written()` counts what the server has confirmed so far, and the call that sends the last chunk waits for every answer, flushes, and closes. It used to wait for each WRITE's answer before returning.
- **`SmbClient::write_file_with_progress` reports progress as the server confirms bytes**, and a cancel waits for the WRITEs already on the wire before closing the handle.

### Added

- **`WriteBehind`** (`Adaptive`, the default; `Fixed(n)`; `SEQUENTIAL`), and on `FileWriter`: `with_write_behind`, `with_chunk_size`, `write_behind()`, `chunk_size()`, and `peak_in_flight_bytes()`.
- **`UPLOAD_CHUNK_SIZE`** (512 KiB).
- **`Connection::quick_write_limit()`**: the largest file worth writing as one compound CREATE + WRITE + FLUSH + CLOSE on this connection right now; anything bigger streams better through a `FileWriter`. It's what the uplink moves in 250 ms, never less than one `UPLOAD_CHUNK_SIZE`, and never more than `compound_write_limit()` (which wins over the floor, and can be 0). On the bench, a 1 MiB file at +60 ms took 82 ms as one frame against 355 ms streamed, while at 375 KB/s it streams anything over one chunk, where one frame held every other request for 2.9 s.
- **`Connection::upload_rate_hint()`**: the rate, in bytes per second, that recent uploads on this connection had their WRITEs confirmed at, which `quick_write_limit` is built on. Measured apart from `download_rate_hint()` because most links are asymmetric. `None` until an upload of two or more WRITEs has run, 30 seconds after the last measurement, and after a reconnect.
- **Find out exactly which file the server opened.** `Tree::resolve` and `SmbClient::resolve` return the path as the server stores it, relative to the share: on-disk casing, and 8.3 aliases like `PROGRA~1` replaced by their long names. So a policy you enforce against a path can check the file the server actually picked, in one round trip, even when the parent directory isn't listable. The result also carries what `stat` returns and the file's `FileIdentity` (index number and volume serial) when the server provides one. Servers that can't name a file (SMB 2.x and 3.0.2, Windows before 10 / Server v1803) get an error classified `ErrorKind::Unsupported`, so you can fall back. Thanks to [@rwbh](https://github.com/rwbh) for the idea ([#6](https://github.com/vdavid/smb2/issues/6)).
- **`FileReader::resolved_path()` and `FileWriter::resolved_path()`** name the file behind an open handle, asked in the same round trip as the open. A check against that name can't race the read or write that follows. `None` when the server can't say; the open works the same either way.
- **`FileIdentity` is exported from the crate root.**
- **`smb2 realpath //host/share/path`** (smb2-cli) prints the path the server stores a file under, as `//host/share/<path>`, with `--json` for scripts.

### Fixed

- **`FileWriter::write_chunk` is cancel-safe.** Dropping it while it waited for room (a consumer's `select!`) lost the WRITE it was holding, and the next one landed at that WRITE's offset, so the file came out short with everything after the gap shifted. Now pushed bytes stay buffered until their WRITE is on the wire and go out with the next `write_chunk` or `finish`.
- **A `FileWriter`'s WRITEs go out when the window releases them.** They used to be queued as futures that nothing polled until the writer next needed room, so a WRITE could sit unsent while the consumer read its next piece.
- **Kerberos works with tokens larger than 64 KiB.** An AP-REQ carries the service ticket and its PAC, which grows with group and claim count, so a user in many groups on a large Active Directory can pass 64 KiB. The DER encoder dropped the length's high bits there, declared a far shorter value, and the server refused a malformed request with no clear reason. Lengths of any size now encode correctly, including the GSS-API wrapper around the AP-REQ, which had its own copy of the same cap. Thanks to [@rwbh](https://github.com/rwbh) for spotting it ([#6](https://github.com/vdavid/smb2/issues/6)).
- **A server's credit ceiling survives compound requests.** Servers grant a compound's credits on one of its replies and 0 on the rest, and Samba answers a pipeline at its maximum unevenly, and the client read those as the window shrinking and then growing again. So on a small-window server (Samba with `smb2 max credits = 64`, embedded NAS firmware), any `stat`, compound read, or similar made the client forget where the window stops, and the next `FileWriter` or chunked transfer sized its requests past what the server funds and failed with `CreditStarvation`. The ceiling now holds until the server actually grows the window.

### Dependencies

- **`ccm` is on its stable 0.6 line** (`0.6.1`, and any later 0.6.x), where 0.24.x pinned the exact `0.6.0-rc.3` prerelease, so your tree can share one copy with other crates.
- **`lz4_flex` 0.13 → 0.14.**

## [0.24.4] - 2026-09-23

### Fixed

- **A request the server's credit window can never fund fails at once instead of after 30 seconds.** A server that caps its window below one big request (Samba with `smb2 max credits = 64`, embedded NAS firmware) paired with a large `MaxReadSize` made a compound READ of a few MiB wait out the whole `set_credit_wait_timeout`, and every other request on that connection waited behind it. It only failed fast when nothing else was outstanding, which a directory watcher's long poll never allows. Now the connection tracks the server's whole window and where it stopped growing, and a request wider than that fails right away with the same `Error::CreditStarvation`, before anything reaches the wire. Against a 64-credit Samba with a watcher running, a 5 MiB compound read now fails in under a second, where it used to take 60 seconds with a 60-second credit wait. A window that's still growing (servers ramp up during and after session setup) still gets waited for.
- **Chunked transfers fit a small credit window instead of failing on it.** `FileWriter`, `FileUpload`, `FileDownload`, `FileReader`, `Tree::read_file_pipelined`, `Tree::write_file_pipelined`, and `Tree::write_file_streamed` sent chunks of up to `MaxWriteSize` / `MaxReadSize`, so on that 64-credit server an 8 MiB WRITE could never be funded. Once the server has shown its ceiling, their chunks fit in half of it (2 MiB at 64 credits), so the transfer runs slower rather than failing.
- **`Tree::write_file` and `SmbClient::upload` use the compound write only when the window can fund it**, and stream otherwise.

### Added

- **`Connection::credit_ceiling()`**: where the server's credit window stopped growing, or `None` while it may still grow.
- **`Connection::compound_write_limit()`**: the largest `data` a compound CREATE + WRITE + FLUSH + CLOSE (`write_file_compound`, `write_file_compound_exclusive`) sends comfortably right now: `MaxWriteSize`, lowered to what half the credit window funds once the server has shown its ceiling. A consumer that skips staging for a one-frame write should decide by it up front.

### Changed

- **`Connection::quick_read_limit()` and `Connection::credit_capacity_for()` account for the credit ceiling.** The quick-read limit drops to what half the window funds next to the CREATE and CLOSE (can be 0 on a tiny window, meaning stream everything), and the capacity counts the ceiling where it's below the 512 credits the client steers toward.

## [0.24.3] - 2026-09-23

### Added

- **`Tree::write_file_compound_exclusive` / `SmbClient::write_file_compound_exclusive`**: the one-round-trip CREATE+WRITE+FLUSH+CLOSE write for a name that must be new. If the name exists, the server refuses the whole write with `ErrorKind::AlreadyExists` and the existing file stays exactly as it was. Use it when you checked that a name was free and then write: `write_file_compound` replaces whatever is there, including a file someone else put there in between. It's the compound counterpart of `create_file_writer_exclusive`.

## [0.24.2] - 2026-09-23

### Added

- **`Connection::quick_read_limit()`**: the largest file worth reading in one compound CREATE + READ + CLOSE on this connection right now, in bytes; anything bigger streams better through `Tree::download`. It's what the link moves in 250 ms (the same headroom the adaptive read-ahead window uses), never less than one `DOWNLOAD_CHUNK_SIZE` and never more than `MaxReadSize`. On the read-ahead bench, a consumer choosing by it read a 1 MiB file at +200 ms RTT in 212 ms, where streaming took 422 ms to the last chunk, and a 4 MiB file at +60 ms in 139 ms against 203 ms. It errs toward streaming: at +200 ms it still streams 4 MiB.
- **`Connection::download_rate_hint()`**: the delivery rate, in bytes per second, that recent downloads on this connection measured, which `quick_read_limit` is built on. `None` until a download of two or more chunks has run, 30 seconds after the last measurement, and after a reconnect.

### Changed

- **A download's last chunk arrives one round trip sooner.** `FileDownload::next_chunk` used to wait for the CLOSE's answer before handing out the last chunk. Now it sends the CLOSE as the last chunk lands and returns the chunk right away: 64–68 ms sooner at +60 ms RTT, 202–210 ms sooner at +200 ms. The call after the last chunk collects the CLOSE's answer, so `None` still means the server has closed the handle, and a CLOSE error still arrives there as `Some(Err(_))`. A consumer that has every byte and doesn't need that confirmation can stop early (for example, when `bytes_received() == size()`): the handle gets closed either way.

### Fixed

- **A download dropped after its last chunk no longer leaks its file handle.** The CLOSE is already on the wire by then.
- **A CLOSE that couldn't be sent no longer loses the last chunk.** The chunk's data is good, so it's handed out, and the error follows on the next call.
- **A reconnect forgets the old connection's download rate**, like the rest of its state. The next download used to start its read-ahead window from a rate measured on the dead socket.

## [0.24.1] - 2026-09-23

### Fixed

- **Dropping a connection now closes its socket.** The task reading from the socket held the connection alive, and only the connection's cleanup could stop that task, so the two kept each other going. The socket, the session on the server, and a keepalive timer firing once a second all stayed until the server hung up. Samba doesn't reap idle sessions by default, so against Samba that was never: a file manager that mounted and unmounted a share ~60 times held 78 open sockets. Now the socket closes the moment the last `Connection` clone (or the `SmbClient` holding it) drops.
- **A server that hangs up gets the socket closed back right away.** The reading task saw the hang-up and stopped, but the writing task shares the socket and kept waiting for a frame that would never come, so the socket sat in `CLOSE_WAIT` for as long as anyone held the dead connection. Now a connection that's disconnected holds no socket, whatever made it so: a hang-up, a bad frame, a failed write, a server declared unresponsive, or `Connection::mark_dead`. A dead connection still works as one (it reports `Error::Disconnected`), and auto-reconnect revives it on a fresh socket as before.

## [0.24.0] - 2026-09-23

### Changed

- **`Tree::download` / `SmbClient::download` fill a fast link and stop blocking the connection on a slow one.** They read 512 KiB chunks (`DOWNLOAD_CHUNK_SIZE`, capped at `MaxReadSize`) with an adaptive read-ahead window, where they used to send one `MaxReadSize` READ (8 MiB on most NAS) and wait for it. The window keeps about `delivery rate × (RTT + 250 ms)` bytes on their way: at least one READ, at most 4 MiB. Measured against Samba with injected latency and bandwidth caps (`benchmarks/read-ahead/`):
  - +60 ms RTT, 100 MiB: 2.0 s, down from 2.7 s. 8 MiB: 338 ms against 328 ms for one 8 MiB READ.
  - 375 KB/s, 8 MiB: a chunk every 1.6 s at most, where the old default delivered nothing for 23.6 s, and a `stat` on the same connection waits 1.5 s at most, down from 23.5 s. Same total time.
  - 3 MB/s, 8 MiB: full link speed, with a `stat` waiting 367 ms at most, down from 2.9 s.
  - A file that fits one chunk still costs exactly one READ. The next download on a connection starts from the rate the last one measured, so a folder of small multi-chunk files doesn't pay a round trip per file.
  - To keep the old behavior: `.with_chunk_size(max_read_size).with_read_ahead(ReadAhead::SEQUENTIAL)` on the `FileDownload`.
- **`FileDownload::new` uses the adaptive window too.** Pass `ReadAhead::SEQUENTIAL` for one READ at a time.

### Added

- **`ReadAhead`** (`Adaptive`, the default; `Fixed(n)`; `SEQUENTIAL`), and on `FileDownload`: `with_read_ahead`, `with_chunk_size`, `read_ahead()`, `chunk_size()`, and `peak_in_flight_bytes()`.
- **`DOWNLOAD_CHUNK_SIZE`** (512 KiB) and **`client::read_ahead::ADAPTIVE_MAX_IN_FLIGHT`** (4 MiB), with the measurements behind both in the `client::read_ahead` module docs.

### Fixed

- **A `FileDownload` could lose its last chunk without an error.** Once the last chunk was counted, `next_chunk` sent CLOSE and awaited it before returning the chunk, so a caller whose future was dropped there (a `select!` arm losing) got `None` on the next call: the file came out short and nothing said so. `next_chunk` is now cancel-safe throughout: a received chunk waits in the download until it's handed out, and READs sent ahead stay registered.
- **`aes` is capped below 0.9.3**, which needs Rust 1.89, so a consumer on the 1.85 MSRV resolves a version it can build. The lockfile alone can't do that for a library.

## [0.23.0] - 2026-09-22

### Breaking

- **`TransportReceive` gains `receive_progress()`**, with a default that returns `None`, so an existing transport keeps compiling and keeps working. Breaking under this crate's pre-1.0 rules because it is a new method on a public trait. A transport that can see inside a frame should implement it (below); one that can't loses nothing it had before.

### Fixed

- **A large response still arriving over a slow link was mistaken for a dead server.** An 8 MB READ over a ~200 KB/s link spends 40 s on the wire, and TCP delivers in order, so nothing else can arrive meanwhile, ECHO replies included. Only whole frames fed the connection's liveness clock, so the wire read as silent, the keepalive probes as unanswered, and the read ended in `Error::ServerUnresponsive` with the connection torn down under every other caller, while the bytes were landing the whole time. Every inbound byte now counts as the server speaking: a trickling frame keeps the connection provably alive, earns a slow request the alive-connection deadline ceiling, and sends no pointless probes. A frame that stops arriving is silence again, and a dead link is still declared dead.
  - Known limit: one frame slower than the alive ceiling (6× the response deadline, 3 minutes by default; with the keepalive off, the plain 30 s) still fails that one request with `Error::Timeout`, without tearing the connection down. At an 8 MB `MaxReadSize` that means a link below ~46 KB/s.

### Added

- **`Connection::liveness() -> Liveness`**: whether the server is still there, by the connection's own clocks, as pollable state. `Idle`, `Alive`, `Quiet { silent_for }`, `Unresponsive { silent_for }`, `Disconnected`. `Unresponsive` is exactly the evidence `Error::ServerUnresponsive` rests on (keepalive armed, work outstanding, the wire silent past the liveness window), readable before any request has paid for it, and reading it tears nothing down. Built for a transfer watchdog that must tell a dead link from a slow one.
- **`Connection::inbound() -> InboundProgress`**: what the server has put on the wire, counted as the bytes land. `bytes_received` (never runs backwards, revivals included) gives a live rate while one large response arrives, `frame` says how far into the current frame the transport is, and `since_last_byte` says whether the server is talking right now. Counts only: a partial frame is unverified, so it's for a rate and for liveness, never a byte bar.
- Both readings are in `ConnectionDiagnostics` (`inbound`, `liveness`) and its `Display`.
- **`transport::ReceiveProgress`** (with `ReceiveSnapshot` and `FrameProgress`): the counter a transport updates from its receive path and hands out through `TransportReceive::receive_progress`. `TcpTransport` and `MockTransport` both publish one; the per-read cost in `TcpTransport` is one relaxed add, one clock read, and one relaxed store, with no allocation.
- **`SmbClient::connection(&self) -> &Connection`**, so a consumer can poll the primary connection without `&mut` (or clone one out and poll that).

## [0.22.1] - 2026-09-17

### Fixed

- **An IPv6 server kept only its first address group in the UNC path.** Four sites derived a host from a `host:port` address with `split(':')`, which is correct for IPv4 and wrong for every IPv6 form: `[::1]:445` read as `[`, `fe80::1:445` as `fe80`. Two of the four are on the DFS path and are the reason this is a bug rather than a blemish:
  - `Tree::format_path` builds the `server\share\` prefix a DFS share needs, and the server strips exactly two components off it to recover the local path (MS-SMB2 § 3.2.4.3). With one address group standing in for the host, the second strip ate the caller's first path component, so a DFS share opened the wrong file.
  - `SmbClient::handle_dfs_redirect` builds the referral UNC, so a referral lookup and the tree connect that followed it could name two different servers.
  - The other two, `Connection::connect_with` (the UNC path in every `TREE_CONNECT`) and `SmbClient::unc_for` (the DFS referral cache key), disagreed with each other: the latter already split on the last colon and kept the brackets.
  - All four now share one derivation, which strips a bracketed literal at its bracket and otherwise splits on the last colon **only when the tail parses as a port** — the same reading `ToSocketAddrs` gives the string, so the name always matches what was dialled.
  - Latent until now because every fixture here is IPv4 and most servers ignore the server half of a `TREE_CONNECT` UNC path. A full `ipv6-literal.net` treatment (the form Windows writes for a UNC path, which cannot contain a colon at all) still wants an IPv6 fixture and stays on the follow-up list.

## [0.22.0] - 2026-09-16

### Breaking

- **`DfsReferralEntry` is a sum type over the three tails MS-DFSC defines**, rather than one struct flattening V2–V4. A field a given shape doesn't carry can no longer be read off it: `V1 { server_type, share_name }` has no DFS path and no TTL, `Target { .. }` is a V2/V3/V4 target, and `NameList { .. }` is a domain or DC referral. `RespGetDfsReferral::header_flags` is a typed `ReferralHeaderFlags` rather than a bare `u32`, and an entry's flags are a typed `ReferralEntryFlags`. Accessors (`version()`, `target_address()`, `dfs_path()`, `ttl()`, `flags()`, `server_type()`) cover what most code wants without matching.
- **`Tree` is `#[non_exhaustive]`**, so an external struct literal no longer compiles. Only the library ever produces one, so nothing of value is lost and every later field is free — starting with `dfs_origin`, below. `Tree` also derives `Debug` now.
- **`TcpTransport::connect` gains a `+ Display` bound** on its address argument, so a failed connect can name what it tried to reach. `&str`, `String`, and `SocketAddr` satisfy it; a `(&str, u16)` tuple does not.

### Added

- **DFS namespace roots resolve, which nothing could open before.** `\\<domain>\<namespace>` is MS-DFSC § 2.2.1.4's *preferred* form for a domain-based namespace, and it is not a share on the server answering that name — so `TREE_CONNECT` is refused with `STATUS_BAD_NETWORK_NAME`, and the existing DFS support keys off `STATUS_PATH_NOT_COVERED`, which a server can only send once a share has tree-connected. To a consumer it read as "the server exists, the share does not", which is the one thing that isn't true.
  - `SmbClient::connect_share` now checks the referral cache first, otherwise tree-connects as before, and on a refusal from a server that advertised `SMB2_GLOBAL_CAP_DFS` asks for a ROOT referral and connects the target it names, on whichever server that turns out to be. Interlinks (§ 3.1.5.4.5) are followed by re-resolving, bounded at eight hops.
  - ❌ **A failed referral never replaces the original error.** The overwhelmingly common cause of `STATUS_BAD_NETWORK_NAME` is a mistyped share name, and telling that person about DFS is worse than telling them nothing. The only outcome that reports differently is `Error::DfsNoReachableTarget`: the namespace is real, we found it, its storage is out of reach.
  - A namespace resolved once is cached, so the refused tree connect and the referral are paid once per TTL rather than once per connect. An ordinary share on a DFS-capable server still costs exactly one tree connect.

- **`Tree::dfs_origin: Option<DfsOrigin>`** carries both the name the caller asked for and the target the tree landed on. Show `requested`, not `server`: a person who typed `\\corp.example.com\projects` should not be shown `\\fs01\projects_dfs`, and macOS reports `SERVER_NAME corp.example.com` for exactly this mount.

- **`ConnectOptions` + `TcpTransport::connect_with` / `Connection::connect_with`**, and `ClientConfig::connect_options`, for tuning how a connect is spread across a name's addresses.

- **`ClientConfig` implements `Default`**, so the next field added to it isn't a breaking change for every caller writing a struct literal. Fill in `addr` and spread the rest.

- **New error variants** (`Error` and `ErrorKind` are both `#[non_exhaustive]`, so this is not breaking): `DfsNoReachableTarget`, `DfsTooManyReferrals`, `ShareRedirected`, and `ConnectFailed { host, attempts }`.

- **`DfsCacheEntry` reports what the resolver knows about a namespace**: which target is the hint, whether the referral named root targets, whether it is an Interlink, and whether the server enabled target failback.

- **V1 referral entries parse**, and `NameListReferral` entries get their own branch. The request asks for `MaxReferralLevel = 4` and MS-DFSC § 2.2.2 says a client MUST support every version up to the one it asks for, so refusing V1 was a false claim on the wire. A NameList entry read as a target used to yield three plausible-looking strings from wherever the buffer happened to point, and never an error.

### Fixed

- **A DFS-resolved path no longer comes back lowercased.** The resolver normalized the whole input and then sliced the *normalized* string, so `Docs/Report.PDF` under a DFS prefix resolved to `docs\report.pdf` — the wrong file, or none at all, on a case-sensitive export. Matching stays case-insensitive, because DFS paths are; the path handed back is the caller's own.
- **A cached DFS prefix no longer matches mid-component.** `\\dom\ns` used to swallow `\\dom\nsfoo\x` and route it to a server that had never heard of it. MS-DFSC § 3.1.4.1: "Whole path components are used in the match."
- **A DFS target share that asked to be encrypted is no longer moved in the clear.** `connect_share` activated share encryption for `SMB2_SHAREFLAG_ENCRYPT_DATA`; the DFS target path did not.
- **`auto_reconnect` now covers DFS target connections.** They were armed with no reviver and `recover_tree` refused any tree not on the primary connection — which on a namespace root is the only connection carrying the user's traffic.
- **A DFS referral costs one frame instead of three.** It reused nothing: every referral tree-connected and tree-disconnected IPC$. MS-SMB2 § 3.2.4.20.3 permits any existing tree connect, so the connection keeps one.
- **A referral bigger than 8 KiB no longer fails outright.** MS-DFSC § 3.1.5.4 says to retry with a bigger buffer; a namespace with many root targets needs it.
- **A target that works is remembered** (§ 3.1.1 TargetHint), so a failover survives the next lookup instead of re-walking the dead target on every operation. The referral cache is also bounded now; it was keyed by server-supplied strings and grew forever.
- **One dead address no longer eats the whole TCP connect budget.** `TcpStream::connect` walks every resolved address serially under one deadline, so a single blackholed address spent the entire budget and the live ones were never dialled — which is exactly what a multi-homed AD domain name looks like. Attempts are staggered now (RFC 8305's shape), with the families alternating, and `Error::ConnectFailed` says what each address did.
- **Using a `Tree` whose DFS connection is gone is an error, not a panic.** `SmbClient::reconnect` drops every extra connection, and the next operation on a DFS-resolved tree hit an `.expect()` inside the library. It reports `Error::Disconnected`, whose documented response — reconnect, then `connect_share` again — is exactly right.
- **A scale-out cluster redirect is no longer mistaken for a missing share.** MS-SMB2 § 2.2.2.2.2 reuses `STATUS_BAD_NETWORK_NAME` with an `SMB2_ERROR_ID_SHARE_REDIRECT` error context; it now reports as `Error::ShareRedirected`.

## [0.21.0] - 2026-09-02

### Breaking

- **`Error::FileTooLargeForSingleRead`'s `max_read` field is now `requested`.** It never carried the server's `MaxReadSize` as a fact about the server; it carried the size of the READ that was issued, which used to be the same number and no longer is. A `match` that names the field has to rename it; one using `{ .. }` or `{ size, .. }` is unaffected. The message changed to match (`larger than the {requested}-byte single read issued for it`).

### Added

- **`Tree::read_file_compound_sized(conn, path, expected_size)`: a compound read that asks for the size you already know**, and pays credits for that instead of for a whole window. A server charges by *expected response* size (MS-SMB2 § 3.2.4.1.2), so the plain `read_file_compound`, which knows nothing about the file, asks for a full `MaxReadSize` and costs 130 credits on an 8 MiB server no matter what the file weighs. Against the 512-credit window that is three concurrent reads and no more: a 300 GB SMB-to-SMB copy that launched ten stalled with seven of them parked in `reserve_credits` behind `Create needs 130 credit(s) but only 0 are available`. A 4 MiB file read at its real size costs 66, so seven fit; a 4 KiB one costs 3, so 170 do. Callers with a directory scan in hand (most of them) get the concurrency back for one extra argument.
  - **`expected_size` is a bound, not a promise.** A file bigger than it fails with `Error::FileTooLargeForSingleRead` rather than coming back truncated, and the error carries the server's authoritative `size` so a caller can retry with it (when it still fits one READ; past `MaxReadSize` the answer is `read_file_pipelined`). This covers the file that grew between the scan and the read: the READ returns exactly `expected_size` bytes, which is indistinguishable from a complete read of a smaller file, so the guard compares the CREATE response's `end_of_file` against what was requested rather than against `MaxReadSize`. Same round-trip, no extra cost.
  - `read_file_compound` is unchanged in signature and on the wire: it delegates with `expected_size = MaxReadSize`.

- **`Connection::credit_capacity_for(bytes) -> usize`: how many concurrent compound reads of that size the window can carry.** Sizing a batch of reads by hand meant guessing at a number that depends on the server's `MaxReadSize`, and guessing high is what parks tasks in `reserve_credits` for no gain. Counts the whole CREATE+READ+CLOSE chain, clamps `bytes` to `MaxReadSize`, and never returns 0. It estimates steady state rather than reading unspent credits, which is what `Connection::credits` is for.

## [0.20.1] - 2026-08-28

### Fixed

- **Overlapping connects to one server no longer wedge.** A pool of connections opened at once (`smb2-cli -j N`, a test binary running its cases in parallel, any consumer doing the same) could leave one worker hanging 30 s at connect and then failing it with `ServerUnresponsive`. It landed on a different worker each run, at a few percent, from four concurrent connects upward.
  - **Cause: every connection from one process presented the same `ClientGuid`**, held in a process-wide `OnceLock`. Samba reads a guid it already knows as another channel for a client it has, and passes the new socket to the smbd process owning the first connection (`smbXsrv_connection_pass`). That hand-off is keyed at negprot, before any capability is negotiated, so not advertising multi-channel doesn't opt out of it, and when two connects overlap it loses the negotiate's credit grant: the stored `negotiate_request` in the pass record is empty, the sequence window is never opened, and the SESSION_SETUP that follows is rejected as over-credit. Confirmed at `log level = 10` against Samba 4.20.6, and `server multi channel support = no` makes it vanish.
  - **The guid now lives on `Inner`**, so each connection has its own and Samba treats them as the separate clients they are. It still survives a revival, which is what durable-handle reclaim needs (MS-SMB2 § 3.3.5.9.12 matches on it), so a reclaim after a reconnect still looks like the same client.
  - **It buys reliability, not speed.** Neither real server on hand (a QNAP TS-464, and a Pi on Samba 4.22.10) wedges at all, and on both, a shared guid costs nothing measurable: order-balanced A/B at `-j 16` puts the two builds within noise of each other. So the exposure is version-dependent, and the value here is that a pool of connections can't hang. Details, the log evidence, and how to measure it without fooling yourself: `docs/notes/samba-client-guid-connection-pass.md`.
  - **It was also the cause of the docker suite's long-standing flake** (~2 failures in 101 tests, always `ServerUnresponsive`, always different tests). 20 consecutive full runs are now clean, and `concurrent_connects_all_finish_their_handshake` covers it directly: 448 handshakes at widths 4, 8, and 16, which took 51.6 s and failed 25 times before the fix and takes 0.39 s and fails none after.

## [smb2-cli 0.4.1] - 2026-08-28

### Fixed

- **`-j N` is reliable and faster on a Samba server**, via the library fix above. There's no CLI code change; the release exists so installing the binary gets it.

### Changed

- The end-to-end suite runs the pool at the CLI's real default of 8 rather than the `-j 2` it was pinned to, and `rm_at_full_pool_width_deletes_every_path` opens it all the way at `-j 16`.

## [smb2-cli 0.4.0] - 2026-08-28

### Fixed

- **`get` and `cat` work on files bigger than the server's `MaxReadSize`.** Both asked for the whole file in a single READ, and a server answers a single READ with at most `MaxReadSize` -- 8 MB on a stock Samba. Anything larger failed outright with a message naming a library function (`use read_file_pipelined for files this size`), so a 12 MB download was already impossible while `put` had been carrying a 2.35 GB video the other way. They now stream: a sliding window of positioned reads, written out as each lands.
- **A transfer costs the window, not the file.** `put` read the whole local file into memory before sending a byte, and `get` held the whole download. On a 600 MB file `put`'s peak resident set drops from 679 MB to 88 MB, and `get` runs in 58 MB where it previously could not run at all. Wall clock is unchanged (19.7 s vs 20.9 s on loopback), because both paths were already pipelined -- only where the bytes live changed.
  - A file that fits in one WRITE still goes up as a single compound CREATE+WRITE+FLUSH+CLOSE, so uploading something small is still one round trip. Downloads pay three round trips where they used to pay one, which is the price of not asking for a whole file at once; see the note on `commands/transfer.rs::Download::pump` for why trying the compound first is worse.
  - **A failed `get` leaves the destination exactly as it found it.** Streaming opens the destination while bytes are still arriving, so it takes care not to: the remote file is opened first, the bytes land on a `.smb2-part` sibling, and only a complete transfer renames it into place. Re-downloading a file you already have can no longer destroy your copy when the server says no.

### Added

- **End-to-end tests against a live Samba server** (`crates/smb2-cli/tests/e2e.rs`, 30 of them, ~1.4 s), wired into CI as the `cli-e2e-tests` job. They run the built binary and check the result through the library, covering `put`'s destination rules, `mkdir -p` over a file and over a directory, `get`/`cat` destinations and byte fidelity, dry runs that must change nothing, `--from-file` batches, partial-failure exit codes, and the `--json` keys. Both data-safety bugs this CLI has shipped were caught by hand against a live server because nothing in CI opened a connection.

### Notes

- `smb2 rm -j N` and friends open their connections concurrently, and above two at a time they can hit a Samba connection-passing bug that hangs one of them for 30 s at connect. Not new, not introduced here, and diagnosed in `docs/notes/samba-client-guid-connection-pass.md`.

## [0.20.0] - 2026-08-26

### Breaking

- **`Connection::send_cancel` takes the generation the `MessageId` came from.** `send_cancel(msg_id, async_id)` becomes `send_cancel(msg_id, async_id, generation)`, where `generation` is `Connection::generation()` read at the moment the id was obtained -- not at cancel time, which is already too late. Callers that never reconnect can pass `conn.generation()` inline; callers that do should capture it alongside the `MessageId`. See the fix below for why the parameter exists.

### Fixed

- **A CANCEL can no longer be sent into a session that never issued the request it names.** A CANCEL identifies its target by `MessageId` alone, and a `MessageId` is only meaningful inside one session: a revival resets the counter to zero, so an id from a dead session names an unrelated live request, or nothing at all. Nothing stopped one from going out.
  - **The timing is the worst part.** `install_transport` clears `disconnected` before the handshake runs, and `revivals` ticks only once the WHOLE revival has succeeded, so a stale cancel could land during NEGOTIATE / SESSION_SETUP -- exactly when the server's credit window is zero wide. Samba logs that as `client used more credits than granted, mid 1, charge 1, credits_granted 0` and then says nothing, so the client waits out a response deadline for an answer that was never coming.
  - **The generation is now stamped where the `MessageId` is handed out**, on the waiter itself, and `send_cancel` drops a cancel whose stamp doesn't match -- or that would go out with no session id, which is the handshake window the generation check alone can't see. A skipped cancel is not an error and is not counted in `explicit_cancels_sent`: the request it named died with its session, and the server has already forgotten it.

- **A request racing the handshake can no longer send a frame the server funded nothing for.** A client holds no credits until the server grants some; the one thing it may send before that is NEGOTIATE (MS-SMB2 § 3.2.5.1.1). That was modelled as a single seeded permit in the credit pool, and a permit is fungible: anything arriving while a connection was negotiating -- a watcher re-arming, a listing retrying, any request on a connection being revived after a Wi-Fi blip or a wake from sleep -- could spend it first.
  - **The symptom was a silent stall, not an error.** A server answers an over-spent frame by discarding it without a word (MS-SMB2 § 3.3.1.1 permits dropping the connection; Samba instead logs `client used more credits than granted` and stays quiet), so the client waited out a full response deadline for an answer that was never coming. The ECHO keepalive makes that worse rather than better: the connection genuinely is alive, so the probe succeeds and extends the deadline to ~180 s.
  - **NEGOTIATE is now exempt from the window rather than funded by it.** A fresh or reset pool holds zero permits, and NEGOTIATE carries a reservation that spends nothing -- the one shape no other request can take. A request that races the handshake now waits for a real grant, or gets a bounded `CreditStarvation` if nothing can fund it.
  - **Do you need to do anything?** No. No signature changes, and nothing that worked before behaves differently once the server has granted its first credit.

## [0.19.0] - 2026-08-26

### Changed

- **A slow link no longer buys hundreds of megabytes of hidden latency.** `MAX_PIPELINE_WINDOW` caps one stream at 32 in-flight WRITEs, but says nothing about how many streams share the connection, so N concurrent uploads multiplied it. Ten files at a 1 MiB `MaxWriteSize` put 320 MiB of payload in this process at once; on a 6.7 MB/s link that is ~48 seconds between handing a chunk over and it reaching the socket, which the consumer pays for in cancel latency, in progress reporting that runs ahead of reality, and in plain memory.
  - Outstanding WRITE payload is now bounded connection-wide, at 32 MiB by default. On a saturated gigabit link that is still 0.3 s of buffer, far more than the bandwidth-delay product, so nothing slows down; on a slow link it is ~5 s instead of ~48.
  - **All three pipelined write paths are covered**: `FileWriter`, `Tree::write_file_pipelined`, and `Tree::write_file_streamed`. They pipeline the same way and carried the same multiplication.
  - The permit is held by the in-flight WRITE future itself, so draining, aborting, cancelling, or dropping it returns the budget with no explicit release anywhere.
  - A frame larger than the whole budget is clamped rather than refused, so a server negotiating a `MaxWriteSize` above the budget can still send one.
  - **Do you need to do anything?** Only if 32 MiB is the wrong number for your link or your host, and then it is one call: see `Connection::set_write_budget` below. No signature changes, and a transfer that was correct before is correct now.

- **A busy send queue no longer costs a diagnostic bundle its history.** Frames waiting for the socket were reported one `WARN` line each, every sweep. Copying 282 × 66 MB to a NAS over a 6.7 MB/s Wi-Fi link keeps around 320 one-MiB frames queued at all times, so that came to ~320 lines every 10 seconds: 4,487 of the 4,744 lines in one user's bundle were this single message, and the whole bundle covered 2 minutes 30 seconds. Everything that would have explained anything had already rotated out.
  - **One line for the whole send side now**, naming how many frames are waiting, the oldest one's age, the command mix, the queue depth, and what the writer actually got out over the interval: frames, rate, how many were slow, and the worst queue time and write time. The frame-by-frame detail moved to `TRACE`, where the long-poll list already lives. An idle-and-healthy connection says nothing at all.
  - **The per-frame `send is slow` warning is gone with it.** It fired for any frame that spent 5 s queueing or writing, which on that link was every single frame -- another six or seven `WARN` lines a second, for sixteen minutes, about the same arithmetic. `SLOW_SEND_REPORT` is still the threshold for what counts as slow; it is now a count in the collapsed line rather than a line of its own.
  - **A deep queue that is DRAINING is `INFO`, not `WARN`.** The frames were moving the whole time, at exactly the rate the link could carry, and the transfer finished; calling that a warning is the crate crying wolf about physics. It still gets a line, because it is what explains a transfer that feels slow. `INFO` rather than `DEBUG` on purpose: consumers ship `INFO` in their bundles, and a bundle that can't show the link was the bottleneck sends the next investigation after the server again.
  - **A queue that is NOT draining stays `WARN`, and says so by name.** Depth alone cannot tell a slow link from a wedged writer task or a dead socket; how long it has been since a whole frame reached the socket can, and that is the reading the split is built on -- the same one `CreditInfo::send_queue_depth` already documents for consumers.
  - **The silence has to outlast the send deadline before it counts.** `wire_bytes_sent` ticks only on a whole frame, so a link too slow to finish one between two sweeps would otherwise read as a wedge: that is ~105 KB/s at a 1 MiB `MaxWriteSize` and ~840 KB/s at the 8 MiB one Windows and several NAS boxes negotiate, while `SEND_TIMEOUT` is sized to accept 50 KB/s and 400 KB/s respectively. The whole band between them is ordinary Wi-Fi. Deferring to `send_timeout` closes it by construction, and a link that deadline won't tolerate tears itself down anyway.
  - The per-request `WARN` for a request the server has been asked and has not answered is untouched: that population is a different claim, and the server does owe us a response.

### Added

- **`Connection::set_write_budget` and `Connection::write_budget`**, so the 32 MiB above is a default rather than a verdict. It is sized for a LAN, and there are two ends where that is the wrong call:
  - **Raise it on a very fast link.** At 10 GbE (~1.2 GB/s) 32 MiB is ~25 ms of buffer, and a round trip plus the server's own write latency can exceed that, leaving the pipe briefly dry. A few hundred MiB costs nothing but memory there.
  - **Lower it on a memory-constrained host, or where cancelling has to feel instant.** There is no floor to worry about: a budget below a single `MaxWriteSize` frame clamps that frame to the whole budget rather than wedging it, so an embedded consumer can go well under the default.
  - Counted in 64 KiB granules, so the value rounds up and `write_budget()` reports what the rounding produced. Raising takes effect at once; lowering takes effect as the frames already on the wire complete, since their bytes are committed.
  - ❌ It bounds buffering, not bandwidth. It is not a throttle, and setting it low enough to slow a transfer down mostly costs you the pipelining this crate exists for.

## [0.18.1] - 2026-08-08

### Fixed

- **A process that stops running no longer gets a healthy server declared dead.** Every liveness clock in the crate measures wall time, which quietly assumes the process was running to hear the silence it is measuring. A system sleep, an App Nap, or a machine starved by a parallel build breaks that assumption: the loops stop, `Instant` keeps advancing, and the first tick after the freeze reads minutes of "server silence" that nobody was listening to. The verdict that followed was `Error::ServerUnresponsive` against a NAS that had been answering the whole time, every waiter failed, and the session torn down and rebuilt. A consumer watching a directory saw it three times in twelve minutes on a busy dev machine (freezes of 62 s, 175 s, and 355 s), and **a closed laptop lid produces the same shape on any machine**, which is what makes this worth a patch release rather than a dev-box curiosity.
  - **The witness is cadence, and it was already there.** Every loop on a connection wakes on a keepalive tick or faster, so a gap since the last one that exceeds the probe threshold on top of the tick is this process, not the server. `Inner::forgive_scheduling_stall` shifts `last_frame_at` and every waiter's timestamps forward by that gap, which is exactly the statement "nothing aged while we were gone".
  - **It forgives, it never exonerates.** The clocks restart and the ECHO probes restart with them, so a server that really is dead is declared dead one response deadline later. Suppressing the verdict instead would have traded a false death for a permanent hang, which is the worse of the two.
  - **Checked by every loop, not just the keepalive task.** They all wake from the same stall at the same instant, so `await_response` and `await_long_poll` each correct before reading a clock. The correction is idempotent; whoever gets there first does it.

### Changed

- **`Error::ServerUnresponsive` is logged at `warn` instead of `error`, and says what to check.** The crate reconnects itself, and an `error` a library heals on its own teaches consumers to filter the level out. It stays above `info` because the reader does have somewhere to look: the wire is up, so this is a server that accepted a session and then served nothing. The line now names the command and message id it was waiting on, replacing a duplicate pair of lines that reported the same silence twice.

### Added

- **`MetricsSnapshot::scheduling_stalls`**, the only counter here about the process rather than the server. Read it before blaming a burst of `response_timeouts` on the network. `Connection::diagnostics()` prints it only when non-zero.

## [0.18.0] - 2026-08-05

### Breaking

- **`\` in a path is a name character now, not a second separator.** It has to be: an SMB2 name cannot contain a literal backslash, so carrying one means mapping it to U+F026 (see *Fixed* below), and one string cannot mean both separator and character. `/` is the separator. A caller passing `"dir\file.txt"` used to reach `dir\file.txt` and now asks for a single file whose name contains a backslash. **This is the one thing to check when upgrading**: search your call sites for `\`-separated paths and switch them to `/`. It fails loudly rather than quietly on reads -- a depth-50 navigation test in this repo caught it with `STATUS_OBJECT_NAME_INVALID` -- but a `write_file` with a `\`-separated path will create an oddly named file rather than erroring.

- **`FileNotifyEvent::filename` reports `/` separators and decoded names.** It used to carry the server's raw `\`-separated form, so a recursive watch's path can now be joined onto the watched directory's path and handed straight to any `Tree` method. Code that split it on `\` needs to split on `/`.

- **`delete_directory` returns an error for a non-empty directory instead of reporting success.** It used `FILE_DELETE_ON_CLOSE`, and against Samba a delete-on-close CREATE on a non-empty directory answers `STATUS_SUCCESS` for both CREATE and CLOSE and then deletes nothing -- so the crate logged "deleted directory" and returned `Ok(())` while the directory was still there. A consumer clearing 4,883 directories was told every one of them worked; none had. The compound is now CREATE + SET_INFO (`FileDispositionInformation`) + CLOSE, still one round trip, and the server validates while it still has somewhere to put the error. Code that relied on the old `Ok(())` now sees `STATUS_DIRECTORY_NOT_EMPTY`, which is the truth it was missing. Verified against the Docker fixtures and a live Samba 4 on Debian trixie.

### Fixed

- **A file whose name carries `?`, `*`, `"`, `:`, `<`, `>`, `\`, `|`, or a trailing space or period can now be written to a share at all.** SMB2 borrows its name syntax from Windows, so those eight characters are wildcards or separators in the protocol's own grammar and are illegal in a name, along with the control characters and a trailing space or period. The crate put such a name on the wire verbatim and the server answered `STATUS_OBJECT_NAME_INVALID` (0xC0000033), which no amount of retrying could fix. A real QNAP Samba share refused `"how_are_you_feeling?"_emojis.json` this way.
  - **The fix is the one every SMB client carrying POSIX names has used since Services for Macintosh**: substitute each illegal character with a code point in the Unicode private-use area at U+F000 on the way out, and substitute back on the way in. The server stores an ordinary legal name and never knows it happened. **No server-side configuration is involved.**
  - **The table is an interop contract, not a design choice.** macOS smbfs does exactly this, so a file written through this crate and the same file written through Finder have to land on the same on-disk name or the two clients disagree about what a share contains. It was derived empirically -- probe files created through a macOS `/Volumes` mount, on-disk bytes read back over SSH on a QNAP TS-464 (2026-08-05) -- rather than from a spec: `"` → U+F020, `*` → U+F021, `:` → U+F022, `<` → U+F023, `>` → U+F024, `?` → U+F025, `\` → U+F026, `|` → U+F027, trailing space → U+F028, trailing period → U+F029, control `0x01`–`0x1F` → U+F001–U+F01F. Two details a table copied from memory gets wrong: the trailing rule applies to the **last character of each path component and only that one** (`"a.. "` is one substitution, not three), and a private-use code point already in a name travels unescaped.
  - **Always on, and public.** For a name with nothing to map -- almost every name -- encoding is the identity and returns the input borrowed. For a name with something to map, the mapped form is the only form the server accepts, so there is no competing correct behavior to offer and no switch to get wrong. `smb2::name::{encode_name, decode_name, encode_path, decode_path}` are public for anyone who wants the literal wire form.
  - **Mapped per path component, decoded everywhere a name arrives.** Directory listings (`DirectoryEntry::name`) and change notifications (`FileNotifyEvent::filename`) both decode; share names, tree-connect paths, DFS server and share fields, the `srvsvc` pipe name, and the `*` search pattern are deliberately left alone. An encode/decode asymmetry would be worse than no mapping at all, so the audit for it was the bulk of the work.
  - **Where the round trip is not exact is documented in the `name` module**, and both gaps match macOS: a local name already holding U+F001–U+F029 reads back as the character it stands for, and a wire name carrying U+F028/U+F029 mid-component decodes to a space or period that re-encoding will not restore. U+F000 is deliberately outside the table -- decoding it would hand you a name with an embedded NUL, which truncates in every C API it reaches, and macOS does exactly that.

- **`Tree::download`, `SmbClient::upload`, and `SmbClient::write_file_streamed_with_progress` never applied the `server\share\` prefix a DFS share needs.** Each carried its own copy of the old path normalization instead of going through `Tree::format_path`, so all three would have opened the wrong path on a DFS tree (and none would have got the new mapping either). `SmbClient::upload` also normalized and then handed the result to `write_file_compound`, which normalizes again -- harmless while normalizing was idempotent, corrupting once a mapping exists. The public `Tree::open_file`, `open_file_for_write`, `open_file_for_exclusive_create`, and `open_file_readwrite` never normalized at all, so a consumer calling them directly put a raw `/` on the wire. Every method that accepts a caller path now formats it at its own boundary, and nothing passes a formatted path to another method.

- **A server that answered a compound chain with fewer frames than it had sub-requests was a panic waiting to happen.** `all_or_first_err` now takes the expected frame count and errors on a mismatch; every caller indexes fixed positions (`responses[2]`) right after it returns.

### Added

- **`ErrorKind::InvalidName`**, and `NtStatus::OBJECT_NAME_INVALID` to go with it. The status was missing from the table, so it rendered as bare hex in every log line and classified as `ErrorKind::Other`. The old doc comment said it fell through "because no consumer needs to branch on it", which is no longer true: a file manager that just failed a copy wants to distinguish a name this server cannot store (rename and retry) from a generic protocol error (don't). Rarer now that the mapping handles the characters SMB2 forbids outright, but still reachable -- a reserved Windows device name, a name past the server's length limit, a character the server's filesystem cannot hold. `ErrorKind` is `#[non_exhaustive]`, so this is not a breaking change.

- **`smb-weirdnames`, a 15th internal Docker fixture** (port 10459), seeded with filenames whose *on-disk bytes* are the ones macOS smbfs writes. Real Finder cannot run in Linux CI, so those pinned bytes stand in for it: a listing that comes back with the plain characters proves the two clients agree. `weirdnames_what_this_crate_writes_is_what_finder_writes` checks the other direction, requiring an exclusive create of a name the fixture already holds to fail with `AlreadyExists` -- an encoding off by one code point would create a second file and pass on an `Ok`. Ten tests cover every character in every position, multiple substitutions in one name, illegal characters in directory components, control characters, the trailing rule taking the last character only, emoji/CJK/NFC-vs-NFD names proving nothing else is disturbed, a full write → list → read → stat → rename → delete round trip, and CHANGE_NOTIFY as its own decode site.

- **The consumer fixture `smb-consumer-unicode` carries them too**, so an app depending on smb2 can test the case without building its own server. It previously held only CJK, emoji, accents, Cyrillic, and Arabic -- all perfectly legal SMB2 names, which is why the fixture that looks like it covers "weird filenames" never caught this.

- **`fuzz_name_round_trip`**, the first target in `fuzz/` that asserts a property rather than "does not panic": `decode(encode(name)) == name` over arbitrary UTF-8, plus "nothing SMB2 rejects survives an encode". 2,375,202 executions found nothing.

- **`NtStatus::DIRECTORY_NOT_EMPTY`**, so it prints as a name rather than `0xC0000101`.

### Changed

- **`delete_files`, `rename_files`, and `stat_files` are loops over the single-item methods**, not three hand-inlined copies of the same compound. No API change and no behavior change beyond the `delete_directory` fix above; ~500 lines go away, and the next fix of that shape lands in one place instead of two.

- **The Docker test fixtures publish on `127.0.0.1`, not `0.0.0.0`.** Both harnesses used Docker's default, so running the tests put 29 unauthenticated Samba servers (guest shares included, one writable) on the LAN and tailnet of whoever ran them, for as long as the containers lived. `SMB_BIND_ADDR=0.0.0.0` is the escape hatch for an SMB client that isn't on the Docker host, notably a NAT'd VM reaching the host by gateway IP. ⚠️ **Consumers vendoring the fixtures have to change it at the source and re-vendor**: Compose *concatenates* `ports` across override files rather than replacing them, so an override collides on the host port instead of rebinding it.

- **The batch and pipeline docs stopped promising overlap the crate doesn't do.** `delete_files`, `stat_files`, and `rename_files` (on both `SmbClient` and `Tree`) claimed to send every request before waiting for responses; they issue one round trip per item and wait for each. `Pipeline`'s module doc advertised filling the credit window while its own struct doc said it runs sequentially. Corrected everywhere including `README.md`, with what these APIs are actually for: they save the per-call setup, not wire time, and real overlap comes from several connections.

### Notes

- **No Unicode normalization, deliberately.** macOS smbfs converts decomposed names to NFC before sending (verified the same way, same date) because its local filesystem stores NFD. A cross-platform crate has no such local form to convert from, and an NFD name is perfectly legal on the wire, so this crate sends what it is given. A macOS consumer that wants byte-for-byte Finder parity should normalize to NFC before calling.

## [0.17.1] - 2026-08-05

### Changed

- **`DEBUG` belongs to the application again: an idle connection now logs essentially nothing.** The crate emitted one `DEBUG` line per SMB request, so a consumer that turned on `smb2=debug` to debug its own code got the crate's packet trace instead. Measured over one representative hour on a single NAS with about 12 short-lived connections, mostly idle background watching: 2,150 lines, of which 1,008 were keepalive `ECHO` dispatches, 666 were long-polling `CHANGE_NOTIFY` dispatches, and 255 were interim `STATUS_PENDING` responses. Nothing was happening. The same hour now produces well under 150 lines, and the volume no longer scales with frames on the wire, so a bulk copy or a deep tree walk stops flooding the consumer's log file too.
  - **Per-request and per-response plumbing moved to `TRACE`**, which is where the crate's own convention already put it: `dispatch`, interim `STATUS_PENDING` responses, `send_cancel`, the `pipeline:` operation entries, `stream:` handle opens, the `shares:` and `dfs:` RPC frame steps, and the Kerberos and NTLM key and ciphertext lengths. Turn on `RUST_LOG=smb2=trace` for a packet-by-packet trace; nothing is gone.
  - **The read path moved to `TRACE` as well**: `stat`, `fs_info`, single-round-trip reads, and opening a handle. Reads change nothing and are exactly what a polling consumer does constantly. Mutations stay at `DEBUG`, one line each, and so does one summary line per multi-round-trip transfer with its byte count and MB/s.
  - **A watch that has nothing to report says so at `TRACE`.** An empty `CHANGE_NOTIFY` response is a refresh handover, not an event; on an idle directory that was most of them. Actual events still log at `DEBUG`.
  - **`INFO` is back to protocol milestones only.** Per-file mutations (`tree: created directory`, `tree: deleted`, `tree: renamed`, both batch variants, and `durable: opened with a durable handle`) were logging at `INFO`, so deleting 5,000 files produced 5,000 `INFO` lines; they're `DEBUG` now. The `smb_client:` connect and reconnect lines duplicated the `connection:`, `session:`, and `reconnect:` lines that follow them, so a single connect announced itself six times at `INFO` and now does it four: connected, negotiated dialect, session established, tree connected.

### Notes

- **The rule is written down now**, in `AGENTS.md`: no site at `DEBUG` or above may fire at a rate proportional to the number of frames on the wire, one `DEBUG` line per consumer-visible operation rather than a start/done pair, and `INFO` gets one line per protocol milestone and nothing else. An idle connection is the test case: keepalives and long polls must produce nothing at `DEBUG` when they're working. Without the rule stated, this drifts back.
- **Log levels aren't API, so this is a patch.** No signature, type, or wire behavior changed. If you grep your logs for specific smb2 lines, the ones that moved are listed above; the message text is unchanged in every case except the empty-watch line, and everything still exists at some level.

## [0.17.0] - 2026-08-03

### Fixed

- **`Connection::send_cancel` never actually cancelled anything on an SMB 3.1.1 server negotiating AES-GMAC.** The GMAC signature nonce carries a bit for "this message is an SMB2 CANCEL" (MS-SMB2 § 3.1.4.1) and the crate signed every cancel with it cleared, so the server refused the request. A CANCEL has no success response, so the refusal was invisible: `explicit_cancels_sent` ticked while the server went on holding the operation. The matching read is fixed too -- the server's rejection response is itself a CANCEL-command frame, so verifying it with the bit cleared reported a `signature_failures` tick and a protocol-anomaly log line instead of the one frame that said the cancel had not taken.
  - Found by running the new watch refresh cycle against a QNAP TS-464 (2026-08-03): with the bit missing, every cancel was refused, the abandoned CHANGE_NOTIFYs stayed registered, and the directory watch stopped delivering events entirely. With it set, the same watch survived three cancel-and-re-issue rounds and reported the change. **Only AES-GMAC signing is affected** — HMAC-SHA256 and AES-CMAC don't use a nonce, so SMB 3.0/3.0.2 and any 3.1.1 server that didn't negotiate GMAC were never wrong.

### Added

- **A directory watch now heals itself when a server quietly drops the subscription.** Every liveness verdict this crate reaches is about the *connection* -- the ECHO probes, `quiet_for`, `unresponsive_for`, and the long-poll bound built on them. A server that keeps answering everything while it has silently forgotten one CHANGE_NOTIFY is, to all of them, perfectly healthy, so the watch waited on an event that could never arrive with nothing anywhere able to say so. Measured on a QNAP TS-464 (2026-08-03): two CHANGE_NOTIFY requests outstanding for 6,186 s, while `fs_info` on the same connection round-tripped in 4 ms and every ECHO probe was answered.
  - **This cannot be detected, so it isn't.** A subscription the server has forgotten and a directory nobody has touched produce the identical observation: nothing. Hours of silence is the healthy case -- it is why CHANGE_NOTIFY is exempt from the response deadline in the first place -- so any rule that "notices" a dead watch also ends live ones. Instead the client stops relying on one subscription surviving indefinitely: `Connection::set_long_poll_refresh` (10 minutes, on by default) retires each request and issues a fresh one, and a server-side loss heals within a cycle with no verdict to get wrong.
  - **The wire is never left unarmed.** The replacement goes out before either retirement, so the pipelined watcher's guarantee -- the server always has an outstanding request to deliver events into -- holds through the handover. Strict servers (older Samba, NAS firmware) drop events that land in such a gap, which is the bug the pipelining was written to fix.
  - **Retired requests are CANCELled properly.** A request the server has answered with an interim `STATUS_PENDING` has been assigned an `AsyncId`, and a cancel that does not carry it matches nothing (MS-SMB2 § 3.2.4.24) -- so without this the server would keep every subscription the cycle walked away from, one more per interval for the life of the watch. The client now records the `AsyncId` from the interim response and cancels with it.
  - **Cost and settings.** Three frames per cycle per watched directory. `set_long_poll_refresh(None)` restores the old behavior, which suits a consumer that re-creates its own watchers on a schedule. Watch `MetricsSnapshot::long_poll_refreshes` to see cycles happening -- it counts handovers, never faults. ❌ Shortening the interval detects nothing faster; there is nothing to detect.
  - **No API breaks.** `Connection::set_long_poll_refresh` / `long_poll_refresh` and `MetricsSnapshot::long_poll_refreshes` are new; `OutstandingRequest` gained an `async_id` field (a struct nothing constructs outside the crate); `Connection::send_cancel` relaxed from `&mut self` to `&self`, which accepts strictly more callers. `Watcher::next_events` behaves the same from the outside: a refresh is a handover, so the caller never sees one.

### Changed

- **A parked CHANGE_NOTIFY is no longer logged as a stalled request.** The stale-request sweeper's every line means "this should have come back by now", which for a long poll is false by construction -- the deadline exempts it precisely because hours of silence is healthy. Warning about it every 10 s anyway was the sweeper contradicting the deadline, and at that volume it buried the lines that matter: a file manager watching two panes logged 5,911 `WARN`s in six hours about requests nothing was ever going to answer.
  - They stay observable, in the two places worth being observable: at `TRACE` on every sweep, and named in full at `WARN` whenever a genuine stale request is reported, because a wedge investigation wants the whole in-flight picture rather than a filtered one. The per-request naming that the 2026-07-31 incident asked for is untouched for every command that can actually stall.
  - With the refresh cycle above, a long poll no longer stays parked longer than the interval either, so the state the old lines described is now bounded rather than perpetual.

### Notes

- **Nothing breaks, and a minor bump anyway.** `MetricsSnapshot` and `OutstandingRequest` are both `#[non_exhaustive]`, so their new fields are additive, and `send_cancel` relaxing from `&mut self` to `&self` accepts strictly more callers. The bump is minor because the behavior on the wire changes for everyone holding a `Watcher`: a subscription is now cancelled and re-issued every 10 minutes where it used to sit forever. Nobody should have to discover that from a patch release.
- **Nothing to do to adopt it.** The refresh is on by default and `Watcher::next_events` looks the same from the outside — a handover is not an answer, so the caller never sees one. `Connection::set_long_poll_refresh(None)` restores the old behavior if a consumer would rather manage its own watcher lifetime.

## [0.16.1] - 2026-08-02

### Fixed

- **A `Watcher` on a silent-but-open session is finally told, instead of watching a dead server forever.** 0.16.0 bounded CHANGE_NOTIFY by connection-wide silence rather than by its own deadline, which is the only thing that can end a wait for an event that may never come. That bound lives in `Connection::await_response`, and `Watcher::next_events` was the one caller that never went through it: it awaited its `WaiterGuard` directly, and `recv()` is a bare `oneshot` await with no deadline of any kind. So the single production consumer of the long-poll bound was the one thing it did not protect, and a watcher whose server stopped answering on a still-open socket waited silently forever -- the exact failure the feature was written to end.
  - **Only the long-poll path could reach this.** Every other operation in the crate already finished through `Connection::await_response` and was bounded the whole time, so if you don't hold a `Watcher`, 0.16.1 changes nothing you can observe. Directory watching is the entire blast radius.
  - Measured against a real Samba (Raspberry Pi 4, Samba 4.9.5) with its `smbd` suspended: 90.3 s of connection-wide silence and 17 consecutive unanswered ECHO probes left the watcher none the wiser. Through `await_response` it is now told at 30.1 s -- the response-deadline budget, as documented. A 20 s stall (25.0 s of silence, three missed probes) still correctly survives.
  - **Nothing else changes.** The bound was already there and already tested; only the path to it was missing. A watch on a healthy server is unaffected: on a QNAP TS-464 saturated with concurrent streamed writes, the connection's longest gap without a frame stayed at the 5 s probe cadence, six times under the 30 s bound.
  - **No API changed**, so this is a drop-in patch. `Connection::await_response` widened from private to `pub(crate)`, which is invisible outside the crate. The one behavior change a consumer can see is that `Watcher::next_events` can now return `Err(Error::ServerUnresponsive { .. })` where it previously never returned at all; `Error` is `#[non_exhaustive]` and that variant shipped in 0.16.0, which already promised this. Handle it like `Error::Disconnected` (both are `ErrorKind::ConnectionLost` and both report `is_retryable() == true`): re-establish the session and re-register the watch.
  - The regression test drives a real `Watcher` rather than `Connection::execute` with a CHANGE_NOTIFY body. The two existing long-poll tests use `execute`, which is why they passed throughout: they exercised a path no consumer takes.
  - Evidence, the per-server silence numbers, and the deterministic `SIGSTOP` recipe: `docs/notes/watcher-silence-tolerance.md`, reproducible via `examples/liveness_probe.rs`.

## [0.16.0] - 2026-08-02

### Breaking

- **`Connection::params()` and `SmbClient::params()` return `Option<NegotiatedParams>` instead of `Option<&NegotiatedParams>`.** A connection revived on a fresh socket renegotiates from scratch, and a rebooted server may come back with a smaller `MaxWriteSize` or a different dialect, so the parameters can no longer live in a `OnceLock`. Every field is a plain scalar, so the copy costs nothing. Call sites of the shape `.map(|p| p.max_write_size)` or `.unwrap().dialect` are unaffected; only code binding `&NegotiatedParams` explicitly needs a touch (drop the `&`, or drop a now-redundant `.clone()`).
- **`SmbClient::reconnect()` no longer replaces the underlying `Connection`.** It revives the existing one in place, so `Connection` clones a consumer was holding stay usable instead of being permanently dead. Tree connects and file handles are still invalidated — they belong to a session that no longer exists — so callers must still `connect_share` again.
  - **The error you get from misusing a stale handle changes.** Before, an old clone was dead and everything through it failed `Disconnected`. Now the clone is alive on a *new* session, so a stale `FileId` or `TreeId` reaches the server and comes back as a protocol status (`STATUS_FILE_CLOSED`, `STATUS_NETWORK_NAME_DELETED`) instead. Not a data-safety change — a fresh session's open table can't resolve another session's handle — but if you were treating `Disconnected` as "I must have used a stale handle", that signal has moved. `Connection::generation()` is the reliable one: it changes on every successful revival.

### Added

- **`ClientConfig::auto_reconnect` finally does what its name says.** It has been stored and ignored since the crate's first release; its own doc admitted the logic "will be implemented alongside the concurrent pipeline". Setting it now arms the connection with a reviver built from the same config, so a session that dies — a NAS rebooting, a Wi-Fi roam with no TCP reset, a share briefly offline — is re-dialed, re-negotiated, and re-authenticated. The ECHO keepalive in this same release turned a permanent wedge into a clean error, which is better and still a failed transfer; this is the part where the transfer survives.
  - **The revival happens in place, under the handles that outlived the connection.** `FileWriter`, `FileReader`, `Watcher`, and every pipelined task own a `Connection` clone. Minting a fresh `Connection` on reconnect would leave every one of them dead and force the consumer to rebuild the world, which is reporting the blip with extra steps.
  - **It cannot become an unbounded retry.** `ReconnectPolicy` (4 attempts, 0.5 s backoff doubling to 8 s, 60 s total, 10 s failure cooldown) bounds attempts, backoff, and wall clock. The budget wraps the *entire* revival rather than each attempt, because a per-attempt timeout multiplies by the attempt count and an attempt that parks forever never reaches the second one. A failed revival's verdict stands for a cooldown, so a 32-deep pipeline doesn't pay the budget 32 times over. Exhaustion surfaces as `Error::ReconnectFailed`.
  - **The 60 s default is sized for what actually recovers** — a Wi-Fi roam, a share flapping, a switch relearning a port — and deliberately *not* for a full NAS reboot. Sitting on a frozen transfer for minutes on the chance the box comes back is the behavior this whole effort exists to delete.
  - **Only work whose retry cannot change what you asked for is replayed.** Directory listings, reads, `stat`, and `fs_info` re-run with the tree re-connected in place. A `delete`, `rename`, `create`, or write that died in flight may already have taken effect on the server, so it surfaces the error and lets you decide — the library has no way to tell, and guessing about your data is not its job.
- **Durable handles, so an interrupted write resumes instead of restarting.** `Tree::open_file_durable` asks the server to keep an open alive across a disconnect; `Tree::reclaim_durable_handle` claims it back on the new session.
  - **A reclaim is two independent proofs, and anything less fails.** Reclaiming the wrong handle writes your bytes into the wrong file, which is far worse than a failed transfer. The `DH2C` context carries a `CreateGuid` this client chose at open and the server stored with the open (MS-SMB2 § 3.3.5.9.12), so a grant means it found *your* open; and a compounded `QUERY_INFO` says which file the handle points at, read at open and again after the reclaim. Both must hold, or the handle is closed and `Error::DurableHandleLost` says which guarantee didn't.
  - **SMB 2.1's v1 durable handles are deliberately not implemented.** They identify the open by nothing but the server-allocated `FileId`, so a server that recycles ids across a restart could hand back a different file. On SMB 2.1 a dead session means the transfer restarts.
  - **Everything degrades quietly.** A pre-SMB3 server, durable handles switched off, a share that declines the batch oplock, a server that won't answer the identity query: all produce an ordinary working handle with `DurableOpen::durable == None`, never an error.
  - Verified end to end against Samba 4.20.6: a handle granted, the connection dropped and re-established on a fresh socket with a new NTLM session, and the handle claimed back with both proofs intact.
- **Oplock breaks are now acknowledged.** A batch oplock is the price of a durable handle (MS-SMB2 § 3.3.5.9.10), and while a client holds one, anyone else opening the file waits out the server's break timeout — about 35 s on both Samba and Windows. Breaks used to be logged and dropped. Acknowledging gives the oplock up and therefore the durability, which is the right trade: a resumable transfer is worth less than freezing somebody else's file operation for half a minute. **Only handles from `open_file_durable` ever hold an oplock**, so nothing changes for code that doesn't opt into durable handles.
- **`Connection::set_reviver` / `can_reconnect` / `reconnect_if_needed` / `mark_dead` / `is_disconnected` / `generation`**, plus `set_reconnect_policy` and `on_reconnect`. `SmbClient` mirrors the last three.
- **`ReconnectEvent`, pushed via `Connection::on_reconnect`.** A counter says how flaky a link has been to whoever polls it later and a log line is for a human reading a bug report; neither can put "reconnected to the NAS, resuming" in front of someone watching a progress dialog. The observer must not block or call back into the connection.
- **`MetricsSnapshot::reconnect_attempts` / `reconnects_succeeded` / `reconnects_failed`.** `reconnects_succeeded` is the after-the-fact answer to "was this link quietly flaky?" — a transfer that finished with a non-zero value survived something the user never saw, and the number is there whether or not anyone subscribed to the events.
- **`Error::ReconnectFailed { attempts, waited, cause, reason }`** and **`Error::DurableHandleLost { path, reason }`** with a typed `DurableLoss`. Both classify as `ErrorKind::ConnectionLost` and report as retryable. `reason` on `ReconnectFailed` is display text for a human; branch on `cause` (`Error` is `#[non_exhaustive]`, so neither breaks compilation).
- **`msg::create_context`**: the CREATE context codec plus `DH2Q` / `DH2C` (durable handles v2) and `QFid`, pinned against the `smb-rs` reference implementation's wire vectors and hardened against a chain that points outside itself.
- **An SMB2 ECHO keepalive, so "slow" and "dead" stop looking the same.** In one sentence: **the keepalive tells the response deadline whether the server is alive, and an alive server gets more time.** A deadline on its own cannot tell those apart, so it has to be sized for the slowest healthy case, which makes it a poor detector of the dead one: a large write to a loaded spinning-disk NAS gets killed for being slow, while a genuinely dead session freezes a transfer for the full deadline. ECHO settles it — it touches no share, no handle, and no disk, so an answer means the server is processing requests, full stop.
  - **On by default (5 s), because it can only ever hand time out.** A request on a connection ECHO has just proven alive gets six times the response deadline (3 minutes at the defaults) before being abandoned; a probe the server ignores simply leaves that extension ungranted. `MetricsSnapshot::response_deadline_extensions` counts every request this rescued.
  - ❌ **A missed probe never ends anything.** That is the safety property the whole design turns on. A real NAS drops ECHO probes precisely when it is busy writing, which is exactly when a transfer is running (measured on the QNAP TS-464 from the original incident: two answered, one dropped, under write load), so a keepalive that could declare a session dead would tear connections down during the transfers it exists to protect. The worst a dropped probe can do is decline to be generous.
  - **It measures silence, not elapsed time.** A connection with responses flowing never probes at all, so a busy transfer pays nothing for this, and an idle connection isn't probed either because there is no work to protect. It only ever fires on the shape that wedges: requests outstanding, wire quiet.
  - **A probe answered with an error still counts as alive.** `STATUS_NETWORK_SESSION_EXPIRED` is the realistic case: the session needs re-establishing, but the server put a frame on the wire, which is the only question the probe asks. Reading it as death would retire the keepalive for the life of a connection a consumer is about to re-authenticate on, and silently — nothing announces a keepalive that stopped.
  - **Independent of `auto_reconnect`.** This decides how patient a deadline is; that decides whether a dead session gets re-dialed. Neither switches the other on.
  - Verified against real Samba in guest, NTLM, and mandatory-signing modes: all three answer the probe as constructed, with the session id set and signed to match the session. ⚠️ A fourth mode was originally claimed here as "mandatory encryption"; that claim is withdrawn — see Notes, the encryption fixtures do not actually negotiate encryption, so no test in this repo has ever exercised the probe (or anything else) on an encrypted session.
- **`Connection::set_keepalive(Option<Duration>)`** (default `Some(5 s)`) — how much server silence, with a request on the wire, triggers a probe. `None` turns it off, and with it two things: the deadline extension (with nothing refreshing the liveness clock, a fresh reading is luck rather than evidence, and a deadline extended on luck is the hang coming back) and `Error::ServerUnresponsive`, since "nobody could get a word out of this server" is a claim only probing can support.
- **`Error::ServerUnresponsive { silent_for }`** — the socket is up and the server is answering nothing at all. It is `Error::Timeout` with a second fact attached: a request burned its whole deadline *and* the connection produced no frame of any kind meanwhile, not even an answer to a probe. One stuck operation cannot look like that, so the connection is torn down and every other waiter is told at once instead of sitting out its own deadline one by one. Distinct from the three that already existed: `Timeout` means *this* request went unanswered and the connection may be fine, `SendTimeout` means the request never reached the network so nothing about the server follows, `Disconnected` means the socket went away. Classifies as `ErrorKind::ConnectionLost`, the same as `Disconnected`, so existing reconnect paths pick it up unchanged, and reports `is_retryable() == true`.
  - **Reaching it always costs a request its full deadline first**, which is what keeps it off the false-positive path: it can never abandon anything the plain deadline was not already abandoning, and it only relabels the failure once the whole link has gone quiet.
  - **A `Watcher` on a dead session finally finds out.** CHANGE_NOTIFY is exempt from the *request's* deadline by design — it waits for an event that may never come, and hours of silence is the healthy case — so before this a dead server left a watcher waiting on an event that could never arrive. It is bounded by the connection instead: the same verdict, measured on how long the whole link has been quiet rather than on how long this one request has waited.
- **`MetricsSnapshot::keepalive_probes_sent` / `keepalive_probes_skipped` / `keepalive_failures` / `response_deadline_extensions`.** Neither middle counter is a failure in any operational sense: a skipped probe (no credit on hand) says nothing about the server, and an unanswered one costs the connection only the extension it would otherwise have earned. Read them next to `response_deadline_extensions` — probes going unanswered while slow operations need the extra room is the shape that ends in `Error::Timeout`.

### Changed

- **Per-connection diagnostics counters now carry across a reconnect** instead of returning to zero, because the connection survives one rather than being replaced. The numbers describe the whole life of the client's link to a server, blips included — which is also what makes `reconnects_succeeded` meaningful, since a counter reset by the event it counts would always read zero.
- **`SESSION_SETUP` now announces `PreviousSessionId` after a reconnect**, which is how a client says "this is me again" (MS-SMB2 § 2.2.5). A wire-level change with no API: expect the server to reap the old session's state promptly instead of holding it until its own timeout. Zero on a first connect, as before.
- **An explicit `SmbClient::reconnect()` leaves the connection armed to reconnect**, because it installs a reviver from the config if there isn't one. `Connection::can_reconnect()` therefore reports `true` afterwards even with `auto_reconnect: false`. Nothing automatic uses it — the crate's own retry path checks the config flag as well — but a consumer calling `Connection::reconnect_if_needed()` directly will find it works where it previously returned `Disconnected`.
- **A connection that has gone quiet with work outstanding now sends a periodic ECHO.** Notably, a connection holding a `Watcher` open counts as having work outstanding, so it will show a probe every few seconds where it used to be entirely silent. That is what lets a watcher discover a dead session at all.
- **`fan_error_to_waiters` no longer collapses every cause to `Disconnected`.** Waiters on a connection declared unresponsive get `Error::ServerUnresponsive` instead. If you match on `Error::Disconnected` specifically rather than on `ErrorKind::ConnectionLost`, add the new variant (`Error` is `#[non_exhaustive]`, so this doesn't break compilation).
- **A wedged connection now recovers in half a minute instead of three.** The deadlines added in 0.14.0 and 0.15.0 were correct but far too patient to be a recovery: a stuck transfer sat there for minutes before anything fired, which for anyone watching a progress bar is indistinguishable from the hang they were meant to fix. The response deadline (`Connection::set_response_timeout`) drops from **180 s to 30 s** and the send deadline (`Connection::set_send_timeout`) from **60 s to 20 s**. Worst case for a dead socket goes from 4 minutes to 50 s.
  - **Nothing legitimately slow gets cut off, and the shorter number doesn't change that.** The response deadline measures *silence*, never elapsed time. Its clock starts when the frame reaches the wire, and every interim `STATUS_PENDING` restarts it (MS-SMB2 § 3.2.5.1.5), so a `FSCTL_SRV_COPYCHUNK` that runs for 10 minutes or a multi-megabyte write to a busy NAS is never touched — the server keeps saying "still working" and the budget keeps resetting. 30 s is the amount of *total silence* tolerated, sized to clear the slowest thing a healthy server does without a word: spinning a parked NAS disk back up (10–20 s) before answering the first CREATE. CHANGE_NOTIFY remains exempt at any setting.
  - **The send deadline has no such refresh**, so 20 s is sized to cover a whole worst-case frame in one go: a 1 MB `MaxWriteSize` frame at 50 KB/s, or an 8 MB one at 400 KB/s. If you support a link slower than that, raise it.
  - If you'd already tuned either setter, nothing changes for you — only the defaults moved.
- **The stale-request warning now fires at 15 s** (`Connection::set_stale_request_warning`, was 30 s). At 30 s it would have coincided with the new response deadline, meaning the log line that names a wedged request would only ever have been written after that request was already abandoned. Expect the warning a little earlier and on connections that never used to produce it; that's the point of it.

### Fixed

- **The client GUID was regenerated on every NEGOTIATE**, so this client reintroduced itself as a stranger on every connection. MS-SMB2 § 3.2.1.1 makes `ClientGuid` a property of the *client*, and it is now stable for the life of the process. Wire-visible and worth knowing about even if you change nothing: a server that logs, rate-limits, or groups sessions by client GUID now sees one identity per process instead of one per connection. It is also what durable-handle reconnect keys on, so nothing could ever have been resumed without this.
- **`CreditPool` could never reopen once a teardown closed it** (tokio makes closing a `Semaphore` terminal), which would have left a revived connection with no budget at all.
- **Three of the four background tasks exited for good when a connection was marked dead**, so a revival that only swapped the transport would have come back with no keepalive and no stale-request warning — silently, which is how the wedge this effort started with went undiagnosed for a year.

### Notes

- **⚠️ The encryption test fixtures do not test encryption.** Both `smb-encryption` and `smb-encryption-aes128` run `smb encrypt = desired`, and Samba 4.20 only sets `SMB2_SHAREFLAG_ENCRYPT_DATA` for `required` — so this client never activates encryption against either, and their traffic is plaintext (verified 2026-08-02: `should_encrypt` and `tree.encrypt_data` are both false, and each fixture's own comment claims the opposite). Nothing in this release changes that; it is called out because the encrypted-session path is far less covered than `AGENTS.md`'s container table implies, and one claim in this changelog rested on it. Encryption *code* is covered by unit tests; encryption *against a real server* is not covered at all.
- **Two findings a mock could never have surfaced**, both verified against Samba 4.20.6 with `log level = 10` on 2026-08-02. A durable-reconnect CREATE carrying *any* other create context is rejected outright before the open is even looked up (MS-SMB2 § 3.3.5.9.12 permits this), which is why the identity proof is a compounded `QUERY_INFO` rather than the tidier `QFid` create context. And `FileIdInformation` (class 59), which returns both halves of the identity at once, is answered `STATUS_INVALID_INFO_CLASS`; the proof uses `FileInternalInformation` (class 6) plus `FileFsVolumeInformation` instead. The volume serial is best-effort: a server that won't answer it reports 0 on both sides, so the comparison degrades to the index number alone and never to anything weaker.

## [0.15.0] - 2026-08-01

### Fixed

- **A transfer could wedge forever because nothing bounded getting a request ONTO the wire.** 0.14.0 bounded the wait for a *response*; this bounds the wait to *ask*. Every caller used to lock the transport's write half for the duration of its own `write_all`, so one send that never completed silently parked every later request behind it — with no deadline, no error, and no log line. Caught live on 2026-08-01: a Cmdr copy to a QNAP TS-464 sat frozen for **40 minutes** with ~700 requests registered as in-flight and **zero bytes** in either direction on two `ESTABLISHED` sockets, while a fresh connection wrote to the very same directory at 84 MiB/s. Neither the 180 s response deadline nor the 30 s credit deadline could fire: both live downstream of the send, and the server had never been asked. A dedicated writer task now owns the write half; callers hand it whole frames through a bounded queue, each frame gets `Connection::set_send_timeout` (60 s default) to reach the socket, and a breach surfaces as `Error::SendTimeout` and tears the connection down.
- **A cancelled caller could desynchronize the connection permanently.** `TcpTransport::send` writes a 4-byte length header and then the body. A future dropped between the two left a header with no body on the wire, and every subsequent frame landed inside the length the server was still waiting to fill. Consumers cancel routinely — a user aborting a copy — so this was reachable in normal use. Frames are now queued as one unit, which makes a partial write impossible from cancellation.
- **Aborted requests leaked their in-flight entry for the life of the connection.** Only the response deadline ever removed a waiter, so the usual `tokio::spawn` + `abort()` shape left one behind every time. Two things broke: `Connection::outstanding_requests()` accumulated long-dead requests (observed climbing to 219 and never draining under 1-in-3 cancellation), and `reserve_credits`' "is anything outstanding that could bring a grant back?" check could never again be false, so genuine starvation waited out the full deadline instead of failing immediately. `register_waiter` now returns a guard that deregisters on drop.
- **`Watcher` leaked its pre-issued CHANGE_NOTIFY** on every drop, for the same reason. A long-lived watcher's abandoned requests showed up as unanswered for hours.

### Added

- **`Error::SendTimeout { command, bytes, waited }`** — a request could not be handed to the network in time. Distinct from `Error::Timeout` on purpose: `Timeout` means the server was asked and said nothing, `SendTimeout` means it was never asked, so nothing about the server follows from it. Classifies as `ErrorKind::TimedOut` and reports `is_retryable() == true`.
- **`Connection::set_send_timeout(Option<Duration>)`** (default `Some(60 s)`) — how long one frame may take to reach the socket. Generous enough that a `MaxWriteSize` frame on a very slow link is never cut off; `None` restores the pre-0.15 unbounded behavior.
- **`OutstandingRequest::sent_age: Option<Duration>`** — how long ago the frame reached the transport, or `None` while it is still queued. **Read this before concluding anything about a server.** "In flight" starts at registration, which is before the bytes go out; reading a large `age` as server silence is precisely the mistake that misdirected this investigation three times. The stale-request warning now says which case it is, and reports the send-queue depth when a request isn't on the wire yet.
- **`Connection::send_queue_depth()` and `CreditInfo::send_queue_depth`** — frames handed to the writer task and not yet written. Persistently non-zero while `wire_bytes_sent` stands still is the signature of a stuck send side.
- **`MetricsSnapshot::send_failures`** — frames the transport refused to write. Non-zero means the wedge was on the client's side of the wire.

### Changed

- **Breaking: `Error` and `CreditInfo` gained members, and both are now `#[non_exhaustive]`.** An exhaustive `match` on `Error` needs a `_` arm, and `CreditInfo` can no longer be built with a struct literal. Both were already breaking through the new members, so they are marked now to stop the next addition from breaking anyone. Matching on `ErrorKind` needs no change: `SendTimeout` classifies as the existing `ErrorKind::TimedOut`.
- **Behavior change: a failed or timed-out send now tears the connection down.** It previously returned an error and left the connection up, which is not safe once bytes may already be on the wire — the stream can't be resynced past a partial frame. A frame rejected before any byte went out (oversized) still leaves the connection alive.
- **`wire_bytes_sent` counts bytes actually written**, not bytes handed to the transport, so a frame that never made it no longer inflates the one counter that says whether we are talking to the server at all.

### Notes

- Samba 4.9.5 crashes on `write_file_compound` (`PANIC: Bad talloc magic value`, 8/8 reproductions at concurrency 1 with a 4 KB body). Samba 4.20.6 and QNAP QTS are immune, so this is a server bug rather than a malformed frame from us, but it means small-file copies kill the connection on older Samba builds. Written up in `docs/notes/samba-4.9-compound-write-crash.md`; not fixed here.

## [0.14.0] - 2026-08-01

### Fixed

- **A transfer to a NAS could wedge forever because the client was over-spending the server's credit budget.** Every SMB2 request spends credits the server grants and replenishes on each response; sending more than you hold is a protocol violation MS-SMB2 § 3.3.1.1 lets the server punish. This crate charged credits when the **response** arrived rather than when the request was **sent**, so every in-flight request was invisible to the counter: `Connection::credits()` reported the server's whole window instead of the unspent part, and each of the four pipelined loops divided that same number by its own chunk charge. Several concurrent transfers over one connection therefore each filled a full window from a budget they were all sharing. Observed against a QNAP TS-464 (2026-07-31, reproduced twice): seven transfers all reached their final byte and never returned, 13 requests outstanding, **zero** SMB responses of any kind, while TCP stayed `ESTABLISHED` and other clients were served the same share instantly. Credits are now reserved before a request's bytes reach the wire, from a pool shared by every clone of a `Connection`, and a request that can't afford its charge waits for a grant instead of sending anyway.
- **Two silent-truncation paths in the pipelined loops.** `read_file_pipelined`, its progress-reporting variant, and `write_file_pipelined` only launched the next chunk `if credits_available > 0`; skipping it drained the in-flight set to zero with chunks still unsent, ending the loop early and returning a partially-filled buffer as success. `write_file_streamed` could likewise strand a chunk it had stashed for lack of credits if the stash happened on the final response. Both were latent before this release (the inflated credit reading made the branch nearly unreachable) and would have become live once the reading was accurate. All four loops now bound only the queue depth and let the connection's gate do the throttling, which is the only place that can do it correctly.
- **A server that stops answering no longer hangs the caller.** A request whose server goes silent while the TCP socket stays open now ends in `Error::Timeout` after 180 s rather than an `await` that never resolves. The deadline measures silence, not elapsed time: every interim `STATUS_PENDING` restarts it (MS-SMB2 § 3.2.5.1.5), so a slow operation the server has acknowledged — a multi-minute `FSCTL_SRV_COPYCHUNK`, say — is never cut short. CHANGE_NOTIFY, whose job is to wait for an event that may never come, is exempt at any setting.

### Added

- **`Error::CreditStarvation { needed, available, waited }`** — the typed answer when a send waits out its deadline for a credit grant that never comes. In practice it means the server has stopped answering while its socket is still up, so treat it as a dead connection and reconnect. Classifies as `ErrorKind::TimedOut` and reports `is_retryable() == true`, so existing retry logic keyed on either handles it without changes.
- **`Connection::set_credit_wait_timeout(Duration)`** (default 30 s) — how long a send waits for a grant before giving up. A send only waits at all once the connection's whole budget is in flight, which on a healthy server clears in milliseconds. There is deliberately no "wait forever" setting: an unbounded wait is the failure this bound exists to prevent.
- **`Connection::set_response_timeout(Option<Duration>)`** (default `Some(180 s)`) — the silence deadline described above. Pass `None` to restore the pre-0.14 wait-forever behavior if your application imposes its own.
- **Three diagnostics counters**: `credit_waits` (sends that parked on credits — a trickle is normal on a saturated pipeline, a flood means the server's window is small relative to your chunk size), `credit_starvations`, and `response_timeouts`.

### Changed

- **Breaking: `Error` has a new variant.** `Error` is not `#[non_exhaustive]`, so an exhaustive `match` on it needs a new arm for `CreditStarvation`. Matching on `ErrorKind` (which is `#[non_exhaustive]`) needs no change — the new variant classifies as the existing `ErrorKind::TimedOut`.
- **Behavior change: sends can now block, and requests can now time out.** Both are bounded and both replace a hang, but a `Connection` that previously always sent immediately may now park briefly under a saturated pipeline, and a request that previously waited indefinitely may now return `Error::Timeout`. Nothing needs to be re-tuned for a healthy server; the knobs above exist for the unusual ones.
- **`Connection::credits()` means something different.** It now reports credits *on hand* — granted and not reserved by a request in flight — where it previously reported the server's window as of the last response. It is a gauge, not a gate: the connection reserves and waits internally, so callers should not pre-check it before issuing a request.
- **The credit request on each message is derived rather than a flat 256.** Every request now asks for its own charge back plus enough to climb to a 512-credit target, so an idle connection asks for little and the window can't shrink under a steady load.

### Notes

- Validated against the full Docker Samba suite (84 tests), the consumer harness (16), and real hardware.

## [0.13.3] - 2026-08-01

### Fixed

- **0.13.2 doesn't compile with the `serde` feature enabled. Skip it: take 0.13.3 or later.** `OutstandingRequest` (new in 0.13.2) derives `Serialize` under that feature and carries a `Command`, which did not implement `Serialize`, so any consumer building `smb2` with `features = ["serde"]` got a trait-bound error from inside the crate. `Command` now derives `Serialize` under the same feature. Consumers on default features were unaffected. **0.13.2 has been yanked**, but a yank only stops *new* resolutions: an existing `Cargo.lock` pinning 0.13.2 still resolves it, so pin `>=0.13.3` if you enable `serde`.

### Changed

- **The release gate builds every feature it ships.** `just check-all` ran clippy and the tests on default features only, which is exactly why the above shipped: nothing in the pre-release gate ever compiled the `serde` path. Both steps now run a second time under `--all-features`. That immediately caught a second, unrelated staleness: `testing::tests::embedded_files_count` still asserted 35 embedded fixtures after a 15th container brought the real count to 37, and had gone unchecked because the `testing` feature was never built either.


## [0.13.2] - 2026-08-01

### Added

- **A hung request can now be identified, instead of only being counted.** `ConnectionDiagnostics::outstanding` lists every request that has been sent and not yet answered — command, `MessageId`, and age, oldest first — and `Connection::outstanding_requests()` returns the same data directly. Previously a connection waiting forever on one request was indistinguishable from a healthy one: credits recover, counters advance, `disconnected` stays `false`, and `CreditInfo::in_flight` gives a bare number with no way to tell WHICH request is stuck or for how long. This is the case where a client keeps serving small requests normally while one large write never comes back. `ConnectionDiagnostics` is `#[non_exhaustive]`, so the new field is additive.
- **A background sweeper logs a warning naming any request outstanding past a threshold** (default 30 s), re-reporting every 10 s while it stays stuck, since a single line is easy to miss in a long session. It runs as its own task rather than inside the receive loop: that loop is parked in `transport_recv.receive()` exactly when a wedged connection most needs reporting, and racing that read against a timer would mean dropping a read that isn't necessarily cancel-safe. It holds a `Weak` and exits when the last `Connection` clone drops.
- **`Connection::set_stale_request_warning(Option<Duration>)`** to retune that threshold or silence it entirely. The default is a guess about someone else's server, so it has to be tunable: raise it for a server that's legitimately slow under load, or pass `None` if your application renders `outstanding` itself and doesn't want the log line.

### Notes

- No breaking changes; `Waiter` bookkeeping is internal, and the new diagnostics field lands on a `#[non_exhaustive]` struct. Existing code needs no edits, and consumers that want none of this get one background task per connection whose only cost is a 10 s timer.

## [0.13.1] - 2026-07-15

### Fixed

- **Logon-rejection statuses now classify as `ErrorKind::AuthRequired` instead of `ErrorKind::Other`.** When a server refuses a session because the credentials or the account itself were rejected, the response NTSTATUS is one of a known logon-failure family — but only `STATUS_LOGON_FAILURE` and `STATUS_ACCOUNT_DISABLED` were mapped, so the rest fell through to the generic `ErrorKind::Other` and a consumer couldn't tell an auth refusal from an unrelated protocol error. In particular, macOS smbd answers a guest/anonymous `SessionSetup` it won't accept with `STATUS_ACCOUNT_RESTRICTION` (0xC000006E), which consumers were treating as a generic failure (a misleading warning plus a pointless CLI fallback in Cmdr). The full family now maps to `AuthRequired`: `STATUS_ACCOUNT_RESTRICTION`, `STATUS_INVALID_LOGON_HOURS`, `STATUS_INVALID_WORKSTATION`, `STATUS_PASSWORD_EXPIRED`, `STATUS_ACCOUNT_EXPIRED`, `STATUS_PASSWORD_MUST_CHANGE`, and `STATUS_ACCOUNT_LOCKED_OUT`, alongside the existing `STATUS_LOGON_FAILURE` and `STATUS_ACCOUNT_DISABLED`. They all mean the same thing to a caller: this logon won't work, supply different credentials. No new `ErrorKind` variant, so no `match` needs updating. Pinned by rows in the `classify_status_contract` test.

### Added

- **`NtStatus` constants for the logon-rejection family** (from MS-ERREF): `ACCOUNT_RESTRICTION` (0xC000006E), `INVALID_LOGON_HOURS` (0xC000006F), `INVALID_WORKSTATION` (0xC0000070), `PASSWORD_EXPIRED` (0xC0000071), `ACCOUNT_EXPIRED` (0xC0000193), `PASSWORD_MUST_CHANGE` (0xC0000224), and `ACCOUNT_LOCKED_OUT` (0xC0000234). Additive constants on the `NtStatus` newtype, so they carry named `Debug`/`Display` output and feed the classification above.

## [0.13.0] - 2026-07-09

### Added

- **Server-side copy (`FSCTL_SRV_COPYCHUNK`): copy byte ranges between two files on the server without the data crossing the wire.** This is the mechanism Windows Explorer uses for same-share copies — the server copies the bytes between two of its own open files, so a multi-gigabyte copy moves only a handful of small control messages instead of the whole file twice (down and back up). Two tiers, both on `Tree` with `SmbClient` wrappers:
  - **Convenience:** `server_side_copy_file(source, dest)` copies a whole file (truncating the destination); `server_side_copy_file_range(source, source_offset, dest, dest_offset, length)` copies a byte range to a chosen destination offset without truncating. Both open source (read) and destination (read+write), fetch a resume key, batch the copy within the server's limits, flush and close both handles, and never leak a handle on an error path. They return the number of bytes copied.
  - **Primitives:** `request_resume_key` (turn an open source handle into an opaque `ResumeKey`), `copy_chunks` (one copychunk IOCTL against an open read+write destination, returning a typed `CopyChunkOutcome`), and `server_side_copy_range` (batch a range over already-open handles). New public types: `ResumeKey`, `CopyChunk`, `CopyChunkResult`, `CopyChunkOutcome`, `ServerSideCopyLimits`.
  - **Limits are negotiated transparently.** A server that receives a request exceeding its per-request limits doesn't fail — it returns `STATUS_INVALID_PARAMETER` carrying a `SRV_COPYCHUNK_RESPONSE` that advertises the limits (MS-SMB2 3.2.5.14.3). The batched methods start at a conservative 16 × 1 MiB / 16 MiB per request (the common Windows/Samba minimum) and re-batch within the advertised limits if rejected; `copy_chunks` surfaces this as `Ok(CopyChunkOutcome::Rejected { limits })` rather than an error.
  - **Unsupported servers are typed, not string-matched.** Older Samba builds and some NAS firmware lack copychunk and return `STATUS_NOT_SUPPORTED` / `STATUS_INVALID_DEVICE_REQUEST`; these now classify as the new `ErrorKind::Unsupported`, so a consumer can branch on it and fall back to a read-then-write copy. The `server_side_copy` example shows the fallback.
  - Pinned by unit tests (copychunk wire round-trips including the limits-negotiation path; batching across chunk and per-request limits; renegotiation; the full open→copy→close choreography; chunk offsets) and three Docker tests against real Samba: a whole-file copy verified to move <10% of the file size on the wire (proving the data stays server-side), a 20 MiB copy that spans multiple copychunk requests and byte-matches, and a range-copy-then-positioned-append round-trip.
- **Positioned `FileWriter`: `create_file_writer_at(path, offset)`.** Opens a file without truncating (`FileOpenIf`) and starts writing at an arbitrary offset — the write analog of `FileReader`'s positioned reads. The natural way to append after a server-side-copied prefix (the archive tail-rewrite shape) or to patch a known region of an existing file. Available as `open_file_writer_at` (free fn), `Tree::create_file_writer_at`, and `SmbClient::create_file_writer_at`.
- **`Tree::open_file_readwrite` and public `Tree::close_handle`.** A read+write open (needed as a server-side copy destination) and a public close for the raw handles that `open_file` / `open_file_readwrite` / `request_resume_key` hand back — completing the raw-handle open/close pair for advanced callers.
- **`ErrorKind::Unsupported`** (and the `STATUS_NOT_SUPPORTED` NTSTATUS): the typed classification for "the server doesn't implement this operation". `ErrorKind` is `#[non_exhaustive]`, so adding it is non-breaking; `STATUS_NOT_IMPLEMENTED` now classifies here too (previously `Other`).
- **`ErrorKind::TooLarge`** and `Error::FileTooLargeForSingleRead { size, max_read }`: the typed signal that a single-read path was asked for a file bigger than the server's per-READ maximum (see the behavior change below).

### Changed

- **Behavior change: `read_file` / `read_file_compound` now error on files larger than one READ instead of silently truncating.** These paths issue a single CREATE+READ+CLOSE compound, so a file larger than the server's negotiated `MaxReadSize` (commonly 8 MiB, but as small as 64 KiB on some servers) came back as just the first chunk — a silent short read that looked like success and could corrupt whatever consumed the "file". They now return the new typed `Error::FileTooLargeForSingleRead { size, max_read }` (classified `ErrorKind::TooLarge`), whose message and rustdoc steer the caller to `read_file_pipelined`, which reads any size in a sliding window of chunked READs. Callers that only ever read small files (config, metadata, text) are unaffected; callers that might hit large files should branch on the error (or use `read_file_pipelined` unconditionally). Detected via the CREATE response's end-of-file size, so it costs no extra round-trip. Pinned by a unit test (a file past the negotiated cap errors rather than returning short) and a Docker test against the 64 KiB-`MaxReadSize` Samba fixture (a 128 KiB file errors from `read_file`, while `read_file_pipelined` returns it whole).

### Notes

- Minor bump per the crate's pre-1.0 SemVer (minor = potentially breaking). Most of the release is additive (server-side copy, positioned writer, the read+write/close handle methods, `ErrorKind::Unsupported`/`TooLarge`), and no existing signatures changed. Two things are technically breaking and land in this minor deliberately: `read_file` / `read_file_compound` now return an error instead of a truncated buffer for oversized files (see Changed), and `Error` gains the `FileTooLargeForSingleRead` variant (a non-wildcard `match` on `Error` must add an arm).

## [0.12.1] - 2026-07-09

### Changed

- **RustCrypto dependencies relaxed from release-candidate pins to stable.** `aes` (`=0.9.0-rc.4` → `0.9.1`), `aes-gcm` (`=0.11.0-rc.3` → `0.11.0`), `cmac` (`=0.8.0-rc.5` → `0.8.0`), and `pbkdf2` (`=0.13.0-rc.10` → `0.13.0`) now track the stable releases. These crates had been hard-pinned to specific pre-releases because a stable `aes 0.9` didn't exist yet; now that it does, the exact `=` pins were forcing every downstream that also wants a RustCrypto crate onto the same rc, causing unresolvable version conflicts. In particular this unblocks Cmdr from enabling `zip`'s `aes-crypto` and `sevenz-rust2`'s `aes256` features, both of which require stable `aes ^0.9`. No API or behavior change — the rc-to-stable transition of these crates carried no public-API drift, so smb2's own surface is unchanged; verified by a clean `--all-features` build, the full check suite, both Docker suites, and real-hardware AES-CMAC/GMAC signing against a QNAP NAS. `ccm` stays pinned at `=0.6.0-rc.3` because it has no stable 0.6 release yet; it unifies cleanly with the stable `aes`/`aes-gcm`/`aead`/`cipher` versions in one lockfile with no duplicate crates. Revisit and unpin `ccm` when its stable ships.

## [0.12.0] - 2026-07-06

### Added

- **`FileReader`: random-access positioned reads over one open handle.** Opens a file once and serves any number of `read_at(offset, len)` calls — the SMB analog of `pread` — at arbitrary offsets, then an explicit `close()`. It's the primitive for a consumer that parses a file's structure by jumping around it (a media container's index, a database page, a zip's end-of-central-directory then its central directory then member data) rather than streaming front-to-back, where the previous public read paths (`FileDownload` sequential, `read_file` whole-file) forced a reopen-and-leak per read. Same owned-`Connection` + `Arc<Tree>` shape as `FileWriter`, so it's `'static`; `read_at` takes `&self` (no shared cursor), so concurrent positioned reads pipeline over the single SMB session. A range larger than the negotiated `MaxReadSize` splits into consecutive wire READs and reassembles; reads clamp to the size seen at open, so a read at or past EOF returns empty and a straddling read is short, never an error. `close()` consumes `self` (read-after-close is a compile error); like the other stream handles, `Drop` can't CLOSE (no async drop) and only logs a debug warning, so close explicitly. Build one via `open_file_reader(tree, conn, path)` (free fn), `Tree::open_file_reader`, or `SmbClient::open_file_reader`. Exported at the crate root. Pinned by the `stream.rs` `file_reader_*` mock tests (one CREATE, N READs, one CLOSE; EOF clamping; range splitting; drop-sends-no-close proving the no-leak contract) and the `guest_file_reader_positioned_reads` Docker test against real Samba.

## [0.11.4] - 2026-06-28

### Changed

- **Per-frame protocol logging moved from DEBUG to TRACE.** Per-message signing (`signing: signed …`), per-request dispatch (`execute …`, `execute_cap …`, `execute_compound …`), per-response success routing (`recv: routed …`), and per-listing directory ops (`tree: list_directory …`) now log at TRACE instead of DEBUG. These fire once per SMB frame, so on a high-throughput operation — a recursive directory scan walking millions of dirs — they flooded a consumer logging at DEBUG (one report: ~170 MB of logs in 25 min, ~90% of it this plumbing, so a rotating buffer held only minutes of history). Lifecycle (connect, negotiate, session, tree connect), credit changes, per-operation mutations (rename/delete/write), and the low-volume error/orphan/late-arrival routing diagnostics stay at DEBUG; routing error and orphan frames stay visible. No behavior change beyond log levels. Get the per-frame detail back with `RUST_LOG=smb2=trace`. The AGENTS.md logging table is updated to match (per-frame request/response is TRACE, not DEBUG).

## [0.11.3] - 2026-06-01

### Fixed

- **Share enumeration on servers that fragment the srvsvc reply.** `list_shares` (and `SmbClient::list_shares`) now reassembles a `NetShareEnum` response that the server splits across multiple DCE/RPC fragments — `PFC_LAST_FRAG` set only on the last (MS-RPCE 2.2.2.6) — and follows `STATUS_BUFFER_OVERFLOW` on pipe reads (MS-SMB2 3.3.5.10) instead of treating it as a fatal error. Previously a listing larger than one 4280-byte RPC fragment or one 64 KiB pipe read came back as an error or a truncated list against older Samba builds and some NAS firmware (many shares and/or long comments). New `parse_response_fragment` reports the last-fragment flag; the read loop stitches fragments before NDR-decoding. Pinned by unit tests on both seams plus the `smb-manyshares` Docker fixture (200 long-comment shares — real Samba fragments the reply into 26 RPC fragments, all reassembled).

## [0.11.2] - 2026-05-28

### Added

- **Exclusive-create file writers.** `Tree::create_file_writer_exclusive` and `SmbClient::create_file_writer_exclusive` mirror their `create_file_writer` siblings but issue the underlying CREATE with `FileCreate` disposition instead of `FileOverwriteIf`. If the file already exists the server returns `STATUS_OBJECT_NAME_COLLISION`, which maps to `ErrorKind::AlreadyExists`. Use this for race-free "create only if absent" writes (file managers' "New File" actions, ID-claim files, etc.) where silently truncating an existing file is unsafe. Pinned by `client::tree::tests::open_file_for_exclusive_create_*` and the Docker integration `guest_create_file_writer_exclusive_fails_on_existing`.

## [0.11.1] - 2026-05-28

### Changed

- **`receiver_loop` log levels.** Idle teardowns (transport error with no in-flight waiters — the routine "server or OS reaped a quiet session" case) drop from WARN to DEBUG. The decrypt / decompress / malformed-frame teardowns stay at WARN since those are protocol corruption regardless of how many waiters were affected, and transport teardowns *with* pending waiters also stay at WARN since they surface real disconnects to callers. No behavior change beyond log levels — cuts a meaningful amount of false-positive noise in long-running clients (cmdr was logging 6 WARNs per session on idle SMB connections).

## [0.11.0] - 2026-05-21

### Added

- **In-process diagnostics.** `SmbClient::diagnostics()` and `Connection::diagnostics()` return a `Diagnostics` / `ConnectionDiagnostics` snapshot of the client's current state — negotiated dialect, credits + in-flight count + next `MessageId`, signing/encryption/compression status, RTT estimate, DFS cache, the per-connection session, and a `MetricsSnapshot` of 17 monotonic `AtomicU64` counters (requests sent, wire bytes sent/received, the four disjoint routing outcomes — `responses_routed_ok`, `responses_routed_err`, `responses_late_after_drop`, `responses_stray` — plus `status_pending_loops`, `unsolicited_notifications_received`, `signature_failures`, `decrypt_failures`, `decompress_failures`, `malformed_frames`, `session_expired_events`, `compound_requests_sent`, `explicit_cancels_sent`, `requests_returned_err`). Counters survive connection teardown; per-connection counters reset on `SmbClient::reconnect`, client-level counters (`reconnects`, `dfs_referrals_resolved`, `dfs_cache_hits`) survive. A `Display` impl renders a compact terminal view. See [`docs/specs/diagnostics-plan.md`](docs/specs/diagnostics-plan.md).
- **Optional `serde` feature** (off by default): `Serialize` impls on every diagnostics type plus the protocol enums they embed (`Dialect`, `Cipher`, `SigningAlgorithm`, `Capabilities`, `Guid`, `SessionId`, `TreeId`, `MessageId`). For consumers building MCP tools, dashboards, or any structured exporter. JSON form is the in-memory shape (newtypes are `transparent`, `Capabilities` is the raw `u32` bits).
- **`examples/diagnostics.rs`**: connect, run a couple of ops, dump the snapshot via `Display` — or `--json` when built with `--features serde`.

### Fixed

- **Stale `src/client/CLAUDE.md` gotcha** about silent frame discard on decrypt/decompress/malformed-header errors. Phase 3 P3.4 fixed this — the receiver task tears down the connection on those paths and fans `Err(Disconnected)` to every pending waiter. Note now matches the code, and the diagnostics counters above attribute each tear-down to its trigger.

## [0.10.0] - 2026-05-19

### Changed

- **Breaking: `Watcher` owns its `Connection` and `Tree` instead of borrowing them.** The lifetime parameter is gone; `Watcher` is now `'static`. `Tree::watch` and `SmbClient::watch` lose their `'a` parameter and return `Watcher` instead of `Watcher<'a>`. Existing call sites that wrote `let mut w = client.watch(&tree, "path", true).await?;` keep compiling unchanged — only code that explicitly named the type as `Watcher<'_>` needs the `<'_>` removed. The connection clone is cheap (`Arc::clone`, multiplexes over the same SMB session), so the caller is free to keep using their `Connection` for other ops while a watcher runs. The previous "use a separate `SmbClient` to perform operations while watching" workaround is no longer needed.

### Fixed

- **CHANGE_NOTIFY consumer-side loss window closed.** `Watcher::next_events` now keeps one CHANGE_NOTIFY request continuously outstanding on the wire by pre-issuing the next request before awaiting the current response. Without this, server-side events that arrived during the consumer's response-processing window were dropped silently by strict servers (older Samba builds, NAS firmware) that don't queue events between consecutive CHANGE_NOTIFY requests. Reproduced in the field as 9 file copies → 4 watcher events delivered. Confirmed against Docker Samba, QNAP TS-464, and Windows-shape servers via `tests/integration.rs::nas_accepts_stacked_change_notify` and the new unit test in `src/client/watcher.rs::loss_window_tests`.

### Added

- `Connection::dispatch` / `Connection::dispatch_with_credits` (crate-internal): variant of `execute` that returns once `transport.send().await` completes, handing back the response `oneshot::Receiver` for the caller to await separately. Enables pipelining patterns where the next request must be on the wire before the previous one's response is processed.

### Notes

- **Server compatibility check**: the fix relies on the server accepting two simultaneous CHANGE_NOTIFY requests on the same `FileId`. MS-SMB2 allows it; Windows, modern Samba (Docker fixtures), and QNAP TS-464 firmware all confirmed-good. Servers that reject would surface `Err(Error::Protocol { status: ..., command: ChangeNotify })` on the second `next_events()` call. If you hit this on a particular NAS, please file an issue with the NTSTATUS — a config-flag fallback to depth-0 (pre-issue off) is straightforward to add but hasn't been needed yet.

## [0.9.1] - 2026-05-17

### Added

- New consumer-class fixture `smb-consumer-maxreadsize` (port 10494, env `SMB_CONSUMER_MAXREADSIZE_PORT`)
  with `smb2 max read = smb2 max write = 65536`. Mirrors the internal-fixture
  `smb-maxreadsize` so consumer apps can guard against streaming-fallback regressions
  (every transfer >64 KB is chunked, exercising the same code path that hung pre-0.9.0)
  without standing up smb2's `internal/` fixtures. Exposed via `smb2::testing::maxreadsize_port()`
  and shipped through `write_compose_files`.

## [0.9.0] - 2026-05-17

### Changed

- **Breaking: `FileWriter` owns its `Connection` and `Arc<Tree>` instead of borrowing `&'a mut Connection`.** The
  lifetime parameter is gone; `FileWriter` is now `'static`. Multiple writers built from clones of the same
  `Connection` pipeline their WRITEs over one SMB session, multiplexed by `MessageId` in the receiver task — no
  external locking needed.
- **Breaking: `Tree::create_file_writer` signature changed** from `(&self, conn: &mut Connection, path)` to
  `(self: &Arc<Self>, conn: Connection, path)`. Callers that previously held an owned `Tree` need
  `Arc::new(tree)` once; callers using `SmbClient::create_file_writer` are unaffected at the call site (the
  client wraps the cloning internally).
- **Breaking: `SmbClient::create_file_writer` takes `&self` instead of `&mut self`** and returns
  `FileWriter` (no lifetime) instead of `FileWriter<'_>`. The previous `&mut self` requirement was the root cause
  of a deadlock in the cmdr SMB volume's `write_from_stream` under sustained concurrent pressure on QNAP — the
  consumer had to hold its session mutex for the entire streaming upload.
- **Breaking: `Tree` is now `#[derive(Clone)]`.** Lets convenience constructors wrap a `Tree` in `Arc` without
  reconstructing field-by-field. Cloning a `Tree` is cheap (one `TreeId`, three short `String`s, two bools).

### Added

- `client::stream::open_file_writer(tree: Arc<Tree>, conn: Connection, path: &str) -> Result<FileWriter>` — free
  function for building a `FileWriter` when you already hold a cloned `Connection` and an `Arc<Tree>` and don't
  want the convenience-wrapper indirection. `Tree::create_file_writer` and `SmbClient::create_file_writer` both
  delegate to it.

### Notes

- Internal callers in `Tree::write_file_pipelined` and `Tree::write_file_streamed` were not touched: they use
  their own per-chunk `execute_with_credits` loop and never built a `FileWriter`.

## [0.8.0] - 2026-05-08

### Changed

- **Breaking: `ErrorKind` is now `#[non_exhaustive]`.** Match expressions over `ErrorKind` must include a `_` arm.
  Adding a new variant in a future release is now a non-breaking change. Consumers that already use a `_` fallback
  (the pattern recommended by the doc example) need no update.

### Added

- `ErrorKind::AlreadyExists` — `STATUS_OBJECT_NAME_COLLISION` (returned by `Create` when a file or directory of the
  same name exists) now classifies as `AlreadyExists` instead of falling through to `Other`. Lets callers handle
  "merge into existing directory" or surface a friendly "name taken" message without substring-matching the error
  text.
- `ErrorKind::IsADirectory` — `STATUS_FILE_IS_A_DIRECTORY` now classifies as `IsADirectory`. Useful for
  delete-fast-path callers that try `delete_file` first and fall back to `delete_directory` on this kind.
- `ErrorKind::NotADirectory` — `STATUS_NOT_A_DIRECTORY` now classifies as `NotADirectory` (e.g., `list_directory` on
  a file).
- `error::tests::classify_status_contract`: a single table-driven test that documents the full `NtStatus → ErrorKind`
  mapping, including statuses intentionally left as `Other`. Replaces the per-arm classification tests so the contract
  lives in one auditable place; adding a new `NtStatus` should also add a row here.

### Notes

- `STATUS_OBJECT_NAME_INVALID`, `STATUS_DELETE_PENDING`, `STATUS_INSUFFICIENT_RESOURCES`, and
  `STATUS_INSUFF_SERVER_RESOURCES` deliberately still classify as `ErrorKind::Other` — no current consumer needs to
  branch on them. Promoting any of these to its own variant is non-breaking under the `#[non_exhaustive]` policy.

## [0.7.2] - 2026-04-21

### Fixed

- DFS referral response parser (`msg::dfs::RespGetDfsReferral::unpack`): a V2 entry whose server-declared `entry_size`
  was small enough to pass the initial `entry_size < 4` guard but short enough to truncate the fixed body would
  trigger a panic (out-of-bounds) on the final `network_address_offset` read. The V2 body is 18 bytes after the
  4-byte version/size prefix, not 16. Found by fuzzing; regression covered by
  `msg::dfs::tests::resp_parse_v2_short_entry_returns_clean_error`.

### Added

- `fuzz/` crate using `cargo-fuzz` with 12 fuzz targets across the parse entry points: top-level SMB2 header,
  TRANSFORM/COMPRESSION transform headers, compound-frame splitter, full frame + sub-frame body parse, Negotiate
  request/response (negotiate contexts), Create request/response (create contexts), QueryInfo response, and DFS
  referral response. Seed corpus generator at `tests/fuzz_seeds.rs` (run with
  `cargo test --test fuzz_seeds -- --ignored`). Targets are feature-gated behind `fuzzing`; the feature exposes
  parse entry points via `smb2::fuzzing` and is not meant for application use.
- `.github/workflows/fuzz.yml`: weekly 5-minute-per-target fuzz run on schedule + manual dispatch.

## [0.7.1] - 2026-04-21

### Added

- `Tree::download` for streaming reads driven by a borrowed `Connection`, mirroring the existing `SmbClient::download`
  but unlocking concurrent downloads on a single SMB session (via `Connection::clone`).

### Changed

- `Tree::open_file` and `FileDownload::new` are now `pub` (were `pub(crate)`), so callers can build custom chunk loops
  or reuse a handle across multiple readers.
- `SmbClient::download` now delegates to `Tree::download` — zero behavior change.

## [0.7.0] - 2026-04-21

First public release on crates.io. Bundles the FileWriter streaming write API with the Phase 3 Connection actor
refactor (breaking API change).

### Changed

- **Breaking: `Connection`'s send/receive API collapsed into `execute` / `execute_compound`** (Phase 3 of the
  actor refactor). The legacy `send_request`, `send_request_with_credits`, `send_compound`,
  `receive_response`, `receive_compound`, and `receive_compound_expected` are gone; callers use a single
  awaitable call per op. `Connection::execute(command, body, tree_id)` returns `Result<Frame>` where
  `Frame = { header, body, raw }`. `Connection::execute_compound(&[CompoundOp])` returns
  `Result<Vec<Result<Frame>>>` — the outer `Result` is "did the compound hit the wire", the inner one is
  per-sub-op so partial-failure handling (for example, `CREATE` ok, `READ` fails, issue standalone `CLOSE`
  with the returned `FileId`) is straightforward. `Connection: Clone`; clones share the receiver task so
  concurrent `execute` calls from different tasks/clones multiplex over the same SMB session. Cancelling
  (dropping) a future mid-flight is safe by construction — the matching late-arriving frame is discarded.
- `Connection` now uses a background receiver task with per-request `oneshot::Sender` routing (Phase 2 of
  the actor refactor). See `docs/specs/connection-actor.md`. A caller's dropped future (for example,
  `tokio::task::JoinHandle::abort()` in a downstream consumer) now correctly discards the corresponding
  late-arriving response instead of letting it pollute the next operation's receive. Credits still tick on
  dropped-caller frames so throughput stays correct under cancellation churn.
- `tokio` is formalized as a hard runtime requirement; added `"rt"` to the tokio feature set. The library
  spawns a receiver task per `Connection`.
- `MockTransport::receive()` now awaits via `tokio::sync::Notify` when the queue is empty instead of
  returning `Err(Disconnected)` immediately. Added `MockTransport::close()` to signal end-of-stream. This
  lets the background receiver task stay alive across a test's interleaved `queue_response` calls. External
  consumers writing tests with `MockTransport` directly need to call `close()` to get the old behavior.
- `MockTransport::enable_auto_rewrite_msg_id()` — opt-in test-mode shim that rewrites each zero-msg_id
  sub-frame of a queued response to match the next pending sent msg_id in FIFO order, so canned
  `build_*_response` helpers that hardcode `MessageId(0)` route through the Phase 3 receiver task without
  needing to predict the caller's allocated msg_ids. Replaces the pre-Phase-3
  `Connection::set_orphan_filter_enabled(false)` escape hatch.

### Migration guide (pre-Phase-3 → Phase 3)

Single request:
```rust
// Before
conn.send_request(Command::Create, &req, Some(tree_id)).await?;
let (header, body, _raw) = conn.receive_response().await?;
// After
let frame = conn.execute(Command::Create, &req, Some(tree_id)).await?;
// frame.header, frame.body, frame.raw
```

Compound request:
```rust
// Before
let ops = vec![(Command::Create, &create_req, CreditCharge(1)), /*...*/];
conn.send_compound(tree_id, &ops).await?;
let responses = conn.receive_compound_expected(3).await?;
// responses: Vec<(Header, Vec<u8>)>
// After
let ops = [
    CompoundOp { command: Command::Create, body: &create_req, tree_id: Some(tree_id), credit_charge: CreditCharge(1) },
    // ...
];
let frames = conn.execute_compound(&ops).await?;
// frames: Vec<Result<Frame>> — each entry may independently be Err (session expired, signature
// verify failure, etc.). Sub-op status codes (OBJECT_NAME_NOT_FOUND and friends) ride in
// frames[i].as_ref()?.header.status, NOT in the inner Result.
```

Pipelined sliding-window reads/writes: use `futures_util::stream::FuturesUnordered` of boxed
`execute_with_credits` futures across `conn.clone()`s — see `src/client/tree.rs::read_pipelined_loop` for
the canonical pattern. `MAX_PIPELINE_WINDOW` and `conn.credits()`-based pacing stay on the caller side.

### Added

- `FileWriter` — push-based streaming write API with pipelined I/O. Consumer drives the loop, pushing chunks via
  `write_chunk()` with automatic backpressure (sliding window, credit-aware). Complement to `FileDownload` for reads.
  Created via `SmbClient::create_file_writer()`.
- `FileWriter::abort()` — fast-cancel companion to `finish()`. Discards any unsent data, drains in-flight
  WRITE responses to keep credits and message IDs in sync, skips the server-side FLUSH (fsync), and does a
  best-effort CLOSE. Errors during drain/close are swallowed so callers can exit quickly. Use on
  cancellation or error paths where the partial remote file is going to be deleted anyway — it saves the
  fsync round-trip vs. calling `finish()`. The caller is responsible for deleting the partial file.
- `Connection::receive_compound_expected(n)` — gathers exactly `n` compound sub-responses, transparently
  reading additional transport frames when the server splits the chain. All compound-using methods
  (`read_file_compound`, `write_file_compound`, `fs_info`, `stat`, `rename`, `delete_file`/`delete_directory`,
  and the batch `delete_files`/`rename_files`/`stat_files`) now use it.
- 13 new Docker integration tests for `FileWriter`: basic, large (5 MB), empty, single byte, overwrite,
  equivalence with `write_file_pipelined`, binary data integrity, 64 KB max-write-size, signing, encryption,
  read-only rejection, 100 MB stress (guest), 100 MB stress (200ms latency)
- 10 new unit tests for `FileWriter` pipelining, backpressure, chunk splitting, error handling

### Fixed

- Unrecoverable frame errors (decrypt auth-tag mismatch, decompression failure, malformed sub-frame
  header after compound splitting) no longer hang pending waiters indefinitely. Previously the
  receiver task log-at-WARN'd and `continue`d, which left any waiter matching the discarded frame's
  `MessageId` stuck on `rx.await` forever — the `msg_id` isn't recoverable from an unparseable frame,
  so no targeted error could be delivered. Per decision E6 in the Phase 3 design, the receiver task
  now tears the connection down on these conditions: fans `Err(Disconnected)` to every pending
  waiter and exits. Callers see the error promptly and can reconnect. Sub-frame signature-verification
  failures and `STATUS_NETWORK_SESSION_EXPIRED` stay targeted (delivered only to the matching waiter)
  because the `msg_id` is known.
- Caller futures that get dropped mid-flight (for example, a cancelled listing task in a consuming
  application) no longer leave in-flight SMB requests on the wire that corrupt subsequent operations.
  The receiver task discards late-arriving frames whose waiter's `oneshot::Receiver` has been dropped.
  Reproduces and fixes the cmdr `listing_task.abort()` regression.
- Compound requests no longer error with `invalid_data: expected N compound responses, got M` when the
  server sends responses as separate frames instead of one compounded frame. Per MS-SMB2 3.3.4.1.3 the
  server SHOULD compound but MAY split, and Samba (including QNAP NAS firmware built on Samba) splits
  in some scenarios. Hit in the wild via `fs_info` against a QNAP NAS.

## [0.6.0] - 2026-04-15

### Added

- `write_file_streamed` — write files from a streaming callback source with pipelined I/O, bounded memory usage
  (sliding window, not full file), automatic chunk splitting at `MaxWriteSize`, works with signing and encryption
  ([f5ade78](https://github.com/vdavid/smb2/commit/f5ade78))
- 14 new tests: 3 unit (basic, empty, callback error), 9 Docker integration (guest, small, large 10 MB, empty, early
  stop, 64 KB max-write-size, mandatory signing, mandatory encryption, read-only rejection), 2 NAS integration
  (write + verify, performance comparison vs `write_file_pipelined`)

### Fixed

- Bumped `rand` 0.9.2 → 0.9.4 (RUSTSEC-2026-0097)

## [0.5.0] - 2026-04-10

### Added

- DFS (Distributed File System) support — resolve `\\domain\dfs-namespace\path` transparently, follow referrals across
  servers, multi-target failover, TTL-based referral cache
  ([d353490](https://github.com/vdavid/smb2/commit/d353490),
  [bfd8557](https://github.com/vdavid/smb2/commit/bfd8557),
  [03c4c2a](https://github.com/vdavid/smb2/commit/03c4c2a),
  [87a7d78](https://github.com/vdavid/smb2/commit/87a7d78))
- Compound delete (1 RTT instead of 2), compound rename (1 RTT instead of 3), compound stat (1 RTT instead of 4)
  ([33938591](https://github.com/vdavid/smb2/commit/33938591),
  [5e0f7a5](https://github.com/vdavid/smb2/commit/5e0f7a5),
  [4dc8fb8](https://github.com/vdavid/smb2/commit/4dc8fb8))
- `read_file_with_progress` for pipelined reads with progress callback and cancellation
  ([37e3370](https://github.com/vdavid/smb2/commit/37e3370))
- Batch operations — `delete_files`, `rename_files`, `stat_files` send all compound requests before waiting for
  responses, partial failures are independent ([afe4395](https://github.com/vdavid/smb2/commit/afe4395))
- DFS wire format types: `ReqGetDfsReferral`, `RespGetDfsReferral` with V2/V3/V4 referral entries
  ([e9e5bf9](https://github.com/vdavid/smb2/commit/e9e5bf9))
- Auto-set `SMB2_FLAGS_DFS_OPERATIONS` based on tree capabilities
  ([f254e96](https://github.com/vdavid/smb2/commit/f254e96))
- Connection pool for DFS cross-server routing, `ClientConfig.dfs_enabled` and `dfs_target_overrides`
  ([03c4c2a](https://github.com/vdavid/smb2/commit/03c4c2a),
  [edcf730](https://github.com/vdavid/smb2/commit/edcf730))
- Docker DFS test containers (smb-dfs-root:10456, smb-dfs-target:10457) with 4 integration tests
  ([edcf730](https://github.com/vdavid/smb2/commit/edcf730))

### Fixed

- IOCTL `InputOffset` double-counted `Header::SIZE`, causing `STATUS_INVALID_PARAMETER` on DFS referral requests
  ([edcf730](https://github.com/vdavid/smb2/commit/edcf730))
- DFS paths missing `server\share` prefix in `Tree::format_path`
  ([edcf730](https://github.com/vdavid/smb2/commit/edcf730))
- Cross-server routing matched hostname-only instead of addr:port
  ([edcf730](https://github.com/vdavid/smb2/commit/edcf730))

## [0.4.0] - 2026-04-09

### Added

- Kerberos authentication — full AS + TGS + AP-REQ flow with pre-auth, tested end-to-end against Windows Server 2022
  with Active Directory Domain Services
  ([9b40b00](https://github.com/vdavid/smb2/commit/9b40b00))
- Kerberos credential cache (ccache) support — read MIT Kerberos ccache files (v3 and v4) for password-less auth from
  `kinit` tickets, `Session::setup_kerberos_from_ccache()`
  ([2344f15](https://github.com/vdavid/smb2/commit/2344f15))
- AP-REP mutual authentication — server sub-session key extraction for cryptographic server identity proof
  ([b966d2c](https://github.com/vdavid/smb2/commit/b966d2c))
- SPNEGO token wrapping — hand-rolled ASN.1/DER encoding for NegTokenInit/NegTokenResp (RFC 4178 / MS-SPNG), no external
  ASN.1 dependency ([c27c88f](https://github.com/vdavid/smb2/commit/c27c88f))
- Kerberos crypto: AES-CTS (RFC 3962), RC4-HMAC (RFC 4757), PBKDF2 string-to-key, n-fold, HMAC-SHA1-96 checksums
  ([e23b851](https://github.com/vdavid/smb2/commit/e23b851))
- Kerberos ASN.1 messages: AS-REQ, TGS-REQ, AP-REQ, Authenticator, KDC-REP parsing — all hand-rolled DER
  ([97b57a5](https://github.com/vdavid/smb2/commit/97b57a5))
- KDC client: UDP primary with TCP fallback on `KRB_ERR_RESPONSE_TOO_BIG`, exponential backoff retries
  ([97b57a5](https://github.com/vdavid/smb2/commit/97b57a5))
- `Session::setup_kerberos()` and `Session::setup_kerberos_from_ccache()` public API
  ([3a63337](https://github.com/vdavid/smb2/commit/3a63337),
  [2344f15](https://github.com/vdavid/smb2/commit/2344f15))
- Support for AES-256, AES-128, and RC4-HMAC encryption types, with AES-256 preferred
  ([01ad252](https://github.com/vdavid/smb2/commit/01ad252))

### Fixed

- KDC-REP field tags: pvno is `[0]` not `[1]` per RFC 4120
  ([3a63337](https://github.com/vdavid/smb2/commit/3a63337))
- AES-CTS key derivation: Ki constant is 0x55 (encrypt/decrypt integrity), not 0x99 (standalone checksum)
  ([661a245](https://github.com/vdavid/smb2/commit/661a245))
- TGS-REQ AP-REQ Authenticator was missing body checksum over KDC-REQ-BODY (RFC 4120 section 7.2.2, key usage 6)
  ([661a245](https://github.com/vdavid/smb2/commit/661a245))

### Key implementation details

Hard-won lessons from testing against Windows AD (documented in `src/auth/CLAUDE.md`):

- MS Kerberos OID (`1.2.840.48018.1.2.2`) required as primary SPNEGO mechanism for Windows
- Key usage 11 (not 7) for AP-REQ Authenticator encryption in SPNEGO exchanges
- GSS-API wrapping of AP-REQ inside SPNEGO mechToken
- Raw ticket byte pass-through (re-encoding corrupts the encrypted ticket)
- Session key etype detection from TGS-REP (may differ from ticket encryption type)

## [0.3.0] - 2026-04-08

### Added

- Compound requests — CREATE+READ+CLOSE (3-way) and CREATE+WRITE+FLUSH+CLOSE (4-way) as single transport frames,
  reducing round-trips from 3-4 to 1 per file operation
  ([a9293b6](https://github.com/vdavid/smb2/commit/a9293b6),
  [cb022bc](https://github.com/vdavid/smb2/commit/cb022bc))
- `read_file()` and `write_file()` auto-select compound (small) or pipelined (large) — callers don't choose
  ([25b2f68](https://github.com/vdavid/smb2/commit/25b2f68),
  [cb022bc](https://github.com/vdavid/smb2/commit/cb022bc))
- Streaming upload with `FileUpload` — compound for small files, chunked for large, same caller API either way
  ([8b2283a](https://github.com/vdavid/smb2/commit/8b2283a))
- Streaming download with `FileDownload`, progress reporting with `ControlFlow`-based cancellation
  ([c11f5f3](https://github.com/vdavid/smb2/commit/c11f5f3))
- Sliding window pipeline — each response immediately triggers the next chunk, keeping the TCP pipe full
  ([dd36181](https://github.com/vdavid/smb2/commit/dd36181))
- SMB 3.x encryption wired into client layer — TRANSFORM_HEADER wrapping, sign-then-compress-then-encrypt send path,
  AES-128/256-CCM/GCM ([101d22d](https://github.com/vdavid/smb2/commit/101d22d))
- LZ4 compression wired into connection layer — negotiated during handshake, applied per-message when it reduces size
  ([e2921f9](https://github.com/vdavid/smb2/commit/e2921f9))
- File watching via `CHANGE_NOTIFY` — `Watcher` struct with `next_events()` long-poll, recursive watching support
  ([75b281d](https://github.com/vdavid/smb2/commit/75b281d))
- Disk space query (`fs_info`) via compound CREATE+QUERY_INFO+CLOSE
  ([6d3a05c](https://github.com/vdavid/smb2/commit/6d3a05c))
- `ErrorKind` for high-level error classification — `NotFound`, `AccessDenied`, `ConnectionLost`, etc. instead of raw
  NTSTATUS codes ([58aead2](https://github.com/vdavid/smb2/commit/58aead2))
- Oplock break notification handling — detected by MessageId `0xFFFF...`, logged and skipped without crashing
  ([371b984](https://github.com/vdavid/smb2/commit/371b984))
- `STATUS_BUFFER_OVERFLOW` accepted as partial success in QueryInfo responses
  ([4122d16](https://github.com/vdavid/smb2/commit/4122d16))
- CANCEL requests and session expiry detection with `Error::SessionExpired`
  ([4924a2a](https://github.com/vdavid/smb2/commit/4924a2a))
- Docker test infrastructure — 12 Samba containers covering guest, auth, signing, readonly, ancient (SMB1), flaky, slow,
  encryption (GCM + CCM), 50 shares, max read size, with 43 integration tests
  ([8edf837](https://github.com/vdavid/smb2/commit/8edf837),
  [7ee088f](https://github.com/vdavid/smb2/commit/7ee088f),
  [812ad39](https://github.com/vdavid/smb2/commit/812ad39))
- Docker tests in CI — builds containers and runs 43 tests on every PR
  ([488e1d0](https://github.com/vdavid/smb2/commit/488e1d0))
- 7 runnable examples: `list_shares`, `list_directory`, `read_file`, `streaming_download`, `disk_space`,
  `watch_directory`, `write_file` ([7203bdb](https://github.com/vdavid/smb2/commit/7203bdb))
- `Send + Sync` bounds on `Pack` trait for async callers
  ([4538205](https://github.com/vdavid/smb2/commit/4538205))
- GitHub Actions CI: fmt, clippy, test, doc, MSRV 1.85
  ([f0b00cd](https://github.com/vdavid/smb2/commit/f0b00cd))

### Fixed

- `STATUS_PENDING` handling — `receive_response()` now loops past interim responses instead of treating them as errors
  ([8edf837](https://github.com/vdavid/smb2/commit/8edf837))
- Multi-credit charges — streaming download/upload and `write_file_with_progress` were sending `credit_charge=1` for
  MB-sized payloads, Samba rejects with `STATUS_INVALID_PARAMETER`
  ([8edf837](https://github.com/vdavid/smb2/commit/8edf837))
- Cipher fallback — fall back to AES-128-CCM when server omits encryption negotiate context
  ([812ad39](https://github.com/vdavid/smb2/commit/812ad39))

### Improved

- Smart read selection — sequential for files < MaxReadSize (1 RTT), pipelined only when beneficial
  ([3f0cd77](https://github.com/vdavid/smb2/commit/3f0cd77))
- Credit request bumped from 32 to 256 per request, credits grow rapidly
  ([dd36181](https://github.com/vdavid/smb2/commit/dd36181))
- Pipeline uses server-negotiated MaxReadSize/MaxWriteSize with correct multi-credit CreditCharge
  ([b0cacdd](https://github.com/vdavid/smb2/commit/b0cacdd))
- `trivial_message!` and `nt_status_codes!` macros to reduce boilerplate
  ([fb4b9e4](https://github.com/vdavid/smb2/commit/fb4b9e4))
- CLAUDE.md files for all 8 modules, agent docs colocated with code
  ([2d884d0](https://github.com/vdavid/smb2/commit/2d884d0))

## [0.2.0] - 2026-04-08

### Added

- Concurrent pipelined read and write — send multiple READ/WRITE requests by filling the credit window, reassemble
  responses in offset order, handles out-of-order responses
  ([7f3068a](https://github.com/vdavid/smb2/commit/7f3068a))
- Share enumeration — IPC$ + srvsvc RPC flow, QNAP returns 8 disk shares, Pi returns 1
  ([cbed0ab](https://github.com/vdavid/smb2/commit/cbed0ab))
- `SmbClient` high-level API — `connect()`, `list_shares()`, `connect_share()`, `reconnect()`, stored credentials
  ([cbed0ab](https://github.com/vdavid/smb2/commit/cbed0ab))
- Convenience `smb2::client::connect("host:445", "user", "pass")` one-liner
  ([cbed0ab](https://github.com/vdavid/smb2/commit/cbed0ab))
- File operations: `write_file`, `delete_file`, `stat`, `rename`, `create_directory`, `delete_directory`
  ([c80f126](https://github.com/vdavid/smb2/commit/c80f126))
- Clean re-exports from `lib.rs` — `use smb2::{SmbClient, Tree}` instead of reaching into submodules
  ([cdb203e](https://github.com/vdavid/smb2/commit/cdb203e))
- 4 runnable examples: `list_shares`, `list_directory`, `read_file`, `write_file`
  ([cdb203e](https://github.com/vdavid/smb2/commit/cdb203e))
- Benchmarks against native macOS SMB and `smb` crate:
  small files 2-3x faster, medium files match native on upload, 8.5x faster than `smb` on download
  ([031d52b](https://github.com/vdavid/smb2/commit/031d52b),
  [4cbc961](https://github.com/vdavid/smb2/commit/4cbc961))
- Integration tests against QNAP NAS (SMB 3.1.1, NTLM, AES-GMAC) and Raspberry Pi 4 (SMB 3.1.1, guest)
  ([c80f126](https://github.com/vdavid/smb2/commit/c80f126))

### Fixed

- Preauth hash: exclude final SESSION_SETUP success response from hash — including it produces wrong keys for SMB 3.1.1
  ([32f0f30](https://github.com/vdavid/smb2/commit/32f0f30))
- QueryDirectory: cap `OutputBufferLength` to 65536, always send `"*"` pattern (empty filename rejected by QNAP + Samba)
  ([b9d49f7](https://github.com/vdavid/smb2/commit/b9d49f7))
- GMAC uses AES-128-GCM (16-byte key), not AES-256-GCM
  ([dc91351](https://github.com/vdavid/smb2/commit/dc91351))
- GMAC nonce needs server role bit for response verification
  ([dc91351](https://github.com/vdavid/smb2/commit/dc91351))
- Only verify signature when `SMB2_FLAGS_SIGNED` is set (skip STATUS_PENDING and oplock breaks)
  ([dc91351](https://github.com/vdavid/smb2/commit/dc91351))

## [0.1.0] - 2026-04-07

### Added

- SMB 2.0.2, 2.1, 3.0, 3.0.2, 3.1.1 dialect support — negotiate with all five dialects, preauth integrity, encryption,
  compression, and signing negotiate contexts
  ([c3a2e43](https://github.com/vdavid/smb2/commit/c3a2e43),
  [36428728](https://github.com/vdavid/smb2/commit/36428728))
- NTLM authentication (NTLMv2 with MIC) — full NEGOTIATE/CHALLENGE/AUTHENTICATE flow, session key exchange, known-answer
  test vectors from MS-NLMP section 4.2.4
  ([60c4163](https://github.com/vdavid/smb2/commit/60c4163))
- Wire format pack/unpack for all 19 SMB2 commands — header, negotiate, session setup, tree connect, create, close,
  read, write, flush, lock, ioctl, query directory, change notify, query info, set info, echo, cancel, logoff, oplock
  break, transform header, compression header
  ([c3a2e43](https://github.com/vdavid/smb2/commit/c3a2e43))
- Binary serialization primitives — `ReadCursor`/`WriteCursor` with LE primitives, UTF-16LE, alignment, backpatching,
  `Pack`/`Unpack` traits, `Guid` with mixed-endian layout, `FileTime` with Windows epoch conversion
  ([8be0549](https://github.com/vdavid/smb2/commit/8be0549))
- Newtypes for all protocol IDs: `SessionId`, `MessageId`, `TreeId`, `CreditCharge`, `FileId` with sentinel constants
  ([8be0549](https://github.com/vdavid/smb2/commit/8be0549))
- TCP transport with split send/receive traits (avoids deadlock in pipeline's `select!` loop), correct framing (0x00 +
  3-byte BE length), 16 MB max frame, Nagle disabled
  ([5ae8027](https://github.com/vdavid/smb2/commit/5ae8027))
- MockTransport for TDD — FIFO response queue, message recording, assertion helpers
  ([5ae8027](https://github.com/vdavid/smb2/commit/5ae8027))
- SMB 3.x signing: HMAC-SHA256 (2.0.2/2.1), AES-128-CMAC (3.0/3.0.2), AES-256-GMAC (3.1.1)
  ([a7080f3](https://github.com/vdavid/smb2/commit/a7080f3))
- SMB 3.x encryption: AES-128/256-CCM and AES-128/256-GCM with monotonic nonce generator
  ([a7080f3](https://github.com/vdavid/smb2/commit/a7080f3))
- SP800-108 key derivation for SMB 3.0/3.0.2 (legacy labels) and 3.1.1 (preauth hash context)
  ([a7080f3](https://github.com/vdavid/smb2/commit/a7080f3))
- LZ4 compression via `lz4_flex` (pure Rust, zero C deps)
  ([a7080f3](https://github.com/vdavid/smb2/commit/a7080f3))
- Connection layer: negotiate, credit management, message ID sequencing, preauth hash tracking, signing integration
  ([36428728](https://github.com/vdavid/smb2/commit/36428728))
- Session layer: multi-round-trip SESSION_SETUP with NTLM, key derivation per dialect, signing activation
  ([36428728](https://github.com/vdavid/smb2/commit/36428728))
- Tree layer: TREE_CONNECT with UNC path, directory listing, file reading
  ([36428728](https://github.com/vdavid/smb2/commit/36428728))
- RPC module: DCE/RPC PDU encoding, NDR encoding for `NetShareEnumAll`
  ([36428728](https://github.com/vdavid/smb2/commit/36428728))
- Structured logging via `log` crate — info for lifecycle, debug for protocol, trace for bytes, never logs secrets
  ([1d7273a](https://github.com/vdavid/smb2/commit/1d7273a))
- Error types with `is_retryable()`, `status()`, `Auth`, `Timeout`, `Disconnected`, `SessionExpired` variants
  ([5ae8027](https://github.com/vdavid/smb2/commit/5ae8027))
- `MAX_UNPACK_BUFFER` (16 MB) allocation cap to prevent OOM from malicious packets
  ([073452c](https://github.com/vdavid/smb2/commit/073452c))
- 512 unit tests, 10 integration tests against real hardware, zero clippy warnings
