# Busy or dead: what the server's silence means

How a connection decides that a silent server is gone. The code is `Inner::judge_silence` and `send_in_time` in `connection.rs`; each case below is pinned in `busy_server_tests.rs`, and the silence limit in `silence_limit_tests.rs`, at the default settings on a paused clock. The probe itself is in `CLAUDE.md` § Liveness.

A silent server is either gone or busy, and the connection can't see which. It can see two things on its own side: whether it asked for a sign of life, and whether its own data still leaves. Those decide.

## What counts

- **Silence** runs from the later of two moments: the server's last byte, and the oldest unanswered request reaching the socket. It means nothing before 15 s (three keepalive intervals).
- **A probe** is an SMB2 ECHO, sent after 5 s of silence. It counts from the moment the socket took its last byte, ❌ never from when it was queued, and it has 5 s to be answered.
- **Still draining** means that bytes of ours are waiting, and the socket took at least one in the last 15 s. The send timeout asks the same about the frame going out, with its own value instead of the 15 s if that's shorter, and it takes a word from the server in that time just as well.
- **A byte the socket took** is a byte the operating system accepted. It isn't proof that the server read it, or that it left this machine: the system buffers up to a few megabytes. With a backlog that buffer is full, so it takes more only as the other end takes some off. That's why draining needs a backlog: without one, the buffer accepts bytes for a dead host too.
- **A socket that takes nothing** isn't proof of the opposite. macOS grows its buffer to 4 MiB, takes that much at once, and then nothing until most of it is delivered: 40 s at 100 KB/s, with the server answering one WRITE after another (measured 2026-12-23 against a throttled Samba). ❌ So the send timeout doesn't go by bytes alone.

## The cases

Times are at the defaults: 30 s response timeout, 20 s send timeout, 5 s keepalive. "Ends" means the connection is torn down and every request hears of it.

- **A probe on the wire, unanswered.** Ends with `ServerUnresponsive` 30 s after the request went out. If the probe got out late, it still gets its 5 s first.
- **A probe stuck in our own queue, bytes still leaving.** Nobody asked the server yet, so the request waits on. It ends when the probe has been out for 5 s without an answer, or when bytes stop leaving, and after 3 minutes of silence at the latest.
- **A probe stuck in our own queue, nothing leaving.** The frame ahead of it ends the connection with `SendTimeout`, 20 s after it started, or 15 s after the socket's last byte or the server's last word if that's later. With the send timeout off, `ServerUnresponsive` after 30 s.
- **No credit for a probe.** With nothing of ours waiting, everything is with the server and it answers none of it: `ServerUnresponsive` after 30 s. With a backlog, once that is out or stops moving, and after 3 minutes at the latest.
- **A server that reads nothing for minutes, waiting for its disk.** From here it looks exactly like a dead one, and it ends the same way: after 30 s if everything was sent, after at most 20 s if a frame is stuck. Nothing the socket says can tell the two apart; only a second connection could. That's what the silence limit and `probe_server` below are for.
- **A dead server, or a cable pulled.** The same: 30 s, or at most 20 s after its last byte in the middle of an upload.
- **A server that restarted.** Its reset or hang-up ends the connection with `Disconnected` at once. If none arrives, it's a dead server.
- **A laptop back from sleep.** The time asleep is taken off every clock here, the frame going out and the probe included (`forgive_scheduling_stall`). If the connection didn't survive, it ends within what was left of the 30 s, or of the 20 s for a frame half sent (15 s if less was left).
- **One frame on a very slow link.** It gets more than its 20 s as long as the socket takes bytes or the server answers earlier requests, and 2 minutes in all.
- **A server that answers while our socket takes nothing.** 2 minutes, then `SendTimeout`: it's alive, but this connection doesn't work.
- **A request waiting for a credit.** It hasn't been sent, so it has its own limit: `CreditStarvation` after 30 s (`set_credit_wait_timeout`), and the connection stays. Sooner if the connection ends first (`Disconnected`), or once no answer is on its way and the credits left can't cover it (`CreditStarvation`, within 250 ms).

Every wait has an end while the timeouts and the keepalive are on: a request 3 minutes after the last sign of life for it, a frame 2 minutes after it started, both later with a silence limit. ❌ Don't drop either ceiling: a CHANGE_NOTIFY has no deadline of its own, and a socket can take a byte now and then forever.

With the keepalive off there's no probe and no verdict: a request ends with `Timeout`, and the connection stays. A CHANGE_NOTIFY then waits for as long as it takes, which was always so.

**Waiting isn't sleeping.** The sleep correction goes by whether the connection's loops still tick, so the keepalive loop ticks on while its probe is stuck, at the pace `set_keepalive` asks for right now. ❌ Without that, one stuck frame made the connection take its own waits for sleep and put the send timeout off again and again. A `set_keepalive` call made while a probe was stuck did the same, since the loop kept its old pace. And a correction never moves a clock past now.

## The silence limit

`Connection::set_silence_limit` is the consumer's word that this server may be silent for that long. `None` by default, and then none of this applies.

- **It only adds time.** `judge_silence` answers `WithinLimit` until the limit is up, and from then on what it says above. So a verdict comes at the limit, or at the usual time if that's later.
- **A stuck frame and a wait for a credit wait along**, or the limit would hold for downloads and not for the uploads it's meant for. `send_in_time` looks at the same limit, with the later of the socket's last byte and the server's last word as the last sign of life. The credit wait stands still while the answer is `WithinLimit`.
- **A silence that's over doesn't count against the requests in it** (`Waiter::in_silence`, `FrameGoingOut::in_silence`). They went out together and the server gets to them one by one, so without this the last ones would be past the 3 minutes the moment it's back. Capped at the limit in all, so every wait still ends. ❌ Only silences past 15 s count, or a server that answers nothing but probes would never be done with a request it forgot.
- **A response timeout shorter than those 15 s waits along too**, if the server has said nothing since the request went out (`asked_into_silence`). One that spoke since answers others, and that request gets the response timeout's time.
- **A stuck frame can be the only sign of a silence**: every request answered, and the next one doesn't get out. `quiet_for` doesn't see that, so with a limit `liveness()` and the credit wait go by the frame (`stuck_frame_silence`), or a consumer who watches `liveness()` would read `Idle` and never ask.
- **No long-poll refresh during a silence.** The count starts from the oldest request still waiting, so a replacement starts it over: with a limit above the 10 minutes of `set_long_poll_refresh`, a watch on a dead server never ended. It happens once the server speaks.
- **A consumer who drops every request and sends new ones starts the count over as well**, which was always so. A watch, or any request left waiting, keeps it going.
- **It's read anew every second** by every wait, since it may change during a transfer. ❌ Never sleep until it's up.
- **A handshake ignores it** (`Inner::silence_limit`): a reconnect to a dead server would spend its whole budget on the first attempt.
- **With the keepalive off it does nothing**, like every verdict here.
- **With a timeout off, it's the only limit on a silence**: a request without a response timeout ends with `ServerUnresponsive` at the limit, a frame without a send timeout with `SendTimeout`.

**`probe_server`** (`probe.rs`) is the second connection: one NEGOTIATE on a socket of its own. It shares nothing with the quiet connection, so it can't disturb it or count as a sign of life there. Any SMB2 answer is a yes, a refusal too.

**Decision (David, 2026-12-27)**: one number and a question to ask, and no callback that decides each time. **Why**: it's less to learn, and nothing of the consumer's runs inside the liveness check.

**It works on a real server**: with the one `smbd` process serving an upload suspended for 50 s, Samba 4.20 answered `probe_server` meanwhile. The upload died after 30 s without a limit, and finished with one (2026-12-27, `docker exec … kill -STOP`).

## The evidence

`Connection::last_unresponsive()` (also in the diagnostics, and in the `warn` line) says what a verdict rested on: what became of the probe, bytes unsent, when the socket last took one, and requests outstanding.

**Decision:** it's not in `Error::ServerUnresponsive`. **Why:** `Error` is `#[non_exhaustive]`, but that variant isn't, so a new field breaks every `ServerUnresponsive { silent_for }` pattern and every place that builds one. A new variant would slip past code that reconnects on the old one.

## Known limits

- **The wait for a credit isn't corrected for sleep.** On a system whose clock runs on during sleep, a request that waited for one as the laptop went to sleep fails with `CreditStarvation` right after waking. It was never sent, so a retry is safe.
- **A probe the operating system buffered counts as sent**, though the server may not have it yet. On a slow link with several megabytes buffered, a server that would answer can still be declared dead. ❌ Don't let draining overrule a probe that's out: a host whose SMB service hangs still takes data for a while, and it would be noticed later than it is now.
- **Frames bigger than the link moves in about 15 s, on macOS**: the system takes a few megabytes whole and then nothing, and the server can't answer before it has all of one. So neither sign comes, and an upload with 2 MiB frames at 100 KB/s still ends after 20 s (1 MiB ones get through; on Linux, 3 MiB ones do too; all measured 2026-12-23). The crate's own uploads stay far below that (512 KiB each, and `Connection::quick_write_limit` for the one-frame kind); a `with_chunk_size` of several megabytes doesn't. Telling the two apart takes the system's own count of undelivered bytes (`SO_NWRITE`, `SIOCOUTQ`), which needs `unsafe` or a new dependency.
- **A server that takes our data and never answers is noticed later than one that takes nothing**, for as long as a backlog holds the probe back.
- **A transport that doesn't publish byte counts** (`TransportSend::send_progress`) is only seen to move when a whole frame is out, so it gets the send timeout per frame, whatever the server says meanwhile.
