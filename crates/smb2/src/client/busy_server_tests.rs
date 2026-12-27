//! Busy or dead: what a connection concludes when the server goes quiet,
//! judged by what our side of the wire managed to send.
//!
//! The case list, with every outcome and time, is in `LIVENESS.md` beside this file; each
//! test here pins one row. They run at the shipping defaults on tokio's paused
//! clock, so a three-minute wait costs nothing and a slow machine changes
//! nothing. [`Socket`] is the wire: it takes bytes at a rate a test can change
//! at any moment, and publishes each piece the way `TcpTransport` does.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{advance, sleep, timeout, Instant};

use crate::client::connection::{pack_message, Connection, SessionReviver};
use crate::client::diagnostics::{Liveness, ProbeEvidence};
use crate::error::{Error, Result};
use crate::msg::change_notify::ChangeNotifyRequest;
use crate::msg::echo::EchoResponse;
use crate::msg::header::Header;
use crate::msg::write::{WriteRequest, WriteResponse};
use crate::pack::{ReadCursor, Unpack};
use crate::transport::{SendProgress, TransportReceive, TransportSend};
use crate::types::{Command, FileId, MessageId, TreeId};

pub(super) const KIB: usize = 1024;
/// How often the socket takes a piece of a frame.
const PIECE_EVERY: Duration = Duration::from_millis(500);

/// A wire with nobody answering on the far end, unless a test says so.
pub(super) struct Socket {
    /// Bytes per second it takes, `None` for "all at once", 0 for stuck.
    rate: Mutex<Option<usize>>,
    /// A transport that can't see inside a frame doesn't publish this.
    progress: Option<Arc<SendProgress>>,
    pub(super) answers_echo: AtomicBool,
    /// Get stuck once the frame going out is taken.
    stick_next: AtomicBool,
    inbox: Mutex<Vec<Vec<u8>>>,
    arrived: Notify,
    /// Frames taken whole: command, id, and when.
    taken: Mutex<Vec<(Command, MessageId, Instant)>>,
}

impl Socket {
    pub(super) fn new() -> Arc<Self> {
        Self::build(Some(Arc::new(SendProgress::new())))
    }

    fn build(progress: Option<Arc<SendProgress>>) -> Arc<Self> {
        Arc::new(Self {
            rate: Mutex::new(None),
            progress,
            answers_echo: AtomicBool::new(false),
            stick_next: AtomicBool::new(false),
            inbox: Mutex::default(),
            arrived: Notify::new(),
            taken: Mutex::default(),
        })
    }

    pub(super) fn connect(self: &Arc<Self>) -> Connection {
        let conn = Connection::from_transport(
            Box::new(Arc::clone(self)),
            Box::new(Arc::clone(self)),
            "busy-server",
        );
        conn.set_credits(512);
        conn
    }

    /// From now on, take `rate` bytes a second.
    pub(super) fn slow_to(&self, rate: usize) {
        *self.rate.lock().unwrap() = Some(rate);
    }

    /// Finish the frame going out, and take nothing after it.
    fn stick_after_this_frame(&self) {
        self.stick_next.store(true, Ordering::Relaxed);
        self.slow_to(100 * KIB);
    }

    pub(super) fn stick(&self) {
        self.slow_to(0);
    }

    pub(super) fn answer(&self, command: Command, id: MessageId) {
        let mut header = Header::new_request(command);
        header.flags.set_response();
        header.credits = 1;
        header.message_id = id;
        self.deliver(match command {
            Command::Echo => pack_message(&header, &EchoResponse),
            _ => pack_message(
                &header,
                &WriteResponse {
                    count: 1,
                    remaining: 0,
                    write_channel_info_offset: 0,
                    write_channel_info_length: 0,
                },
            ),
        });
    }

    /// Put a frame on the wire to the client.
    pub(super) fn deliver(&self, frame: Vec<u8>) {
        self.inbox.lock().unwrap().push(frame);
        self.arrived.notify_one();
    }

    /// How many frames it took, of any command.
    pub(super) fn all_taken(&self) -> usize {
        self.taken.lock().unwrap().len()
    }

    pub(super) fn taken(&self, command: Command) -> Vec<(MessageId, Instant)> {
        let taken = self.taken.lock().unwrap();
        let of = taken.iter().filter(|(c, ..)| *c == command);
        of.map(|&(_, id, at)| (id, at)).collect()
    }
}

#[async_trait]
impl TransportSend for Socket {
    async fn send(&self, data: &[u8]) -> Result<()> {
        let mut left = data.len();
        while left > 0 {
            let rate = *self.rate.lock().unwrap();
            let n = match rate {
                None => left,
                Some(rate) => {
                    sleep(PIECE_EVERY).await;
                    // Read again: it may have changed meanwhile.
                    let rate = self.rate.lock().unwrap().unwrap_or(rate);
                    left.min(rate / 2)
                }
            };
            if n > 0 {
                left -= n;
                if let Some(progress) = &self.progress {
                    progress.record(n);
                }
            }
        }
        if self.stick_next.swap(false, Ordering::Relaxed) {
            self.stick();
        }
        let header = Header::unpack(&mut ReadCursor::new(data)).unwrap();
        let entry = (header.command, header.message_id, Instant::now());
        self.taken.lock().unwrap().push(entry);
        if header.command == Command::Echo && self.answers_echo.load(Ordering::Relaxed) {
            self.answer(Command::Echo, header.message_id);
        }
        Ok(())
    }

    fn send_progress(&self) -> Option<Arc<SendProgress>> {
        self.progress.clone()
    }
}

#[async_trait]
impl TransportReceive for Socket {
    async fn receive(&self) -> Result<Vec<u8>> {
        loop {
            let next = self.inbox.lock().unwrap().pop();
            if let Some(frame) = next {
                return Ok(frame);
            }
            self.arrived.notified().await;
        }
    }
}

/// Brings a connection back on this socket.
pub(super) struct Dials(pub(super) Arc<Socket>);

#[async_trait]
impl SessionReviver for Dials {
    async fn dial(&self) -> Result<(Box<dyn TransportSend>, Box<dyn TransportReceive>)> {
        Ok((Box::new(Arc::clone(&self.0)), Box::new(Arc::clone(&self.0))))
    }

    async fn reauthenticate(&self, _conn: &mut Connection) -> Result<()> {
        Ok(())
    }
}

/// How a request ended, and how long after it was started.
pub(super) type Ended = (Result<()>, Duration);

pub(super) fn write_of(conn: &Connection, len: usize) -> JoinHandle<Ended> {
    let conn = conn.clone();
    tokio::spawn(async move {
        let body = WriteRequest {
            data_offset: 0x70,
            offset: 0,
            file_id: FileId {
                persistent: 1,
                volatile: 2,
            },
            channel: 0,
            remaining_bytes: 0,
            write_channel_info_offset: 0,
            write_channel_info_length: 0,
            flags: 0,
            data: vec![7; len],
        };
        let started = Instant::now();
        let result = conn.execute(Command::Write, &body, Some(TreeId(1))).await;
        (result.map(|_| ()), started.elapsed())
    })
}

/// Wait for a request, for at most an hour of the paused clock.
pub(super) async fn end_of(request: JoinHandle<Ended>) -> Ended {
    timeout(Duration::from_secs(3600), request)
        .await
        .expect("a request must not hang")
        .unwrap()
}

#[track_caller]
pub(super) fn assert_took(took: Duration, from: u64, to: u64) {
    let range = Duration::from_secs(from)..=Duration::from_secs(to);
    assert!(range.contains(&took), "took {took:?}, expected {range:?}");
}

#[track_caller]
pub(super) fn assert_unresponsive(result: &Result<()>) {
    assert!(
        matches!(result, Err(Error::ServerUnresponsive { .. })),
        "expected the server to be declared unresponsive, got {result:?}"
    );
}

// ── Dead: as fast as ever ──────────────────────────────────────────────

/// A dead server, or a cable pulled, with nothing of ours in line: the
/// probe is out, nobody answers, and 30 seconds end it.
#[tokio::test(start_paused = true)]
async fn an_unanswered_probe_ends_the_session_at_the_response_deadline() {
    let socket = Socket::new();
    let conn = socket.connect();

    let (result, took) = end_of(write_of(&conn, KIB)).await;

    assert_unresponsive(&result);
    assert_took(took, 30, 31);
    let evidence = conn.last_unresponsive().expect("the verdict left evidence");
    assert!(
        matches!(result, Err(Error::ServerUnresponsive { silent_for })
        if silent_for == evidence.silent_for)
    );
    match evidence.probe {
        ProbeEvidence::Unanswered { sent_ago } => assert_took(sent_ago, 23, 25),
        other => panic!("a probe went out, got {other:?}"),
    }
    assert_eq!(evidence.unsent_bytes, 0);
    assert_eq!(evidence.outstanding_requests, 1);
    assert_took(evidence.since_last_byte_sent.unwrap(), 0, 5);
}

/// No credit left, so there's no way to ask. Everything we have is with the
/// server, it answers none of it, and the session ends as it always did.
#[tokio::test(start_paused = true)]
async fn a_session_with_no_credit_to_probe_with_still_ends() {
    let socket = Socket::new();
    let conn = socket.connect();
    conn.set_credits(1);

    let (result, took) = end_of(write_of(&conn, KIB)).await;

    assert_unresponsive(&result);
    assert_took(took, 30, 31);
    assert!(socket.taken(Command::Echo).is_empty());
    let evidence = conn.last_unresponsive().unwrap();
    assert_eq!(evidence.probe, ProbeEvidence::NoCredit);
}

/// A socket that takes nothing more ends the session after the send timeout.
#[tokio::test(start_paused = true)]
async fn a_socket_that_takes_nothing_ends_the_session_at_the_send_timeout() {
    let socket = Socket::new();
    let conn = socket.connect();
    let answered_late = write_of(&conn, KIB);
    sleep(Duration::from_secs(1)).await;
    socket.stick();

    let (stuck, took) = end_of(write_of(&conn, KIB)).await;

    assert!(matches!(stuck, Err(Error::SendTimeout { .. })), "{stuck:?}");
    assert_took(took, 20, 21);
    let (behind, _) = end_of(answered_late).await;
    assert!(matches!(behind, Err(Error::Disconnected)), "{behind:?}");
    assert!(conn.is_disconnected());
}

/// The same socket with the send timeout switched off: the stuck probe is no
/// question the server got, but nothing leaves either, so waiting for it is
/// pointless and the response deadline ends it.
#[tokio::test(start_paused = true)]
async fn a_probe_stuck_behind_a_socket_that_takes_nothing_does_not_buy_time() {
    let socket = Socket::new();
    let conn = socket.connect();
    conn.set_send_timeout(None);
    let first = write_of(&conn, KIB);
    sleep(Duration::from_secs(1)).await;
    socket.stick();
    let stuck = write_of(&conn, 64 * KIB);

    let (result, took) = end_of(first).await;

    assert_unresponsive(&result);
    assert_took(took, 30, 31);
    let evidence = conn.last_unresponsive().unwrap();
    match evidence.probe {
        ProbeEvidence::Queued { queued_for } => assert_took(queued_for, 23, 26),
        other => panic!("the probe never left our queue, got {other:?}"),
    }
    assert!(evidence.unsent_bytes > 64 * KIB as u64);
    assert_eq!(evidence.outstanding_requests, 2);
    // Never sent whole, so the server's silence isn't its story.
    let (never_sent, _) = end_of(stuck).await;
    assert!(
        matches!(never_sent, Err(Error::Disconnected)),
        "{never_sent:?}"
    );
}

/// The host dies in the middle of a busy upload, and bytes stop leaving. The
/// frame going out gets what's left of its send timeout, or 15 seconds if
/// that's more, so never longer than a frame that starts as the host dies.
#[tokio::test(start_paused = true)]
async fn a_server_that_dies_mid_upload_is_noticed_within_one_send_timeout() {
    // Frames start every 10.5 s here.
    for (dies_at, from, to) in [(11, 19, 21), (14, 16, 17), (20, 14, 16)] {
        let socket = Socket::new();
        let conn = socket.connect();
        socket.slow_to(100 * KIB);
        let uploads: Vec<_> = (0..8).map(|_| write_of(&conn, 1024 * KIB)).collect();
        sleep(Duration::from_secs(dies_at)).await;
        socket.stick();
        let died = Instant::now();

        for upload in uploads {
            assert!(end_of(upload).await.0.is_err());
        }

        assert_took(died.elapsed(), from, to);
    }
}

// ── Busy: not declared dead ────────────────────────────────────────────

/// Issue #67. The probe is in line behind megabytes that are still leaving,
/// so nobody has asked the server anything yet. The session lives, and the
/// answer that comes later counts.
#[tokio::test(start_paused = true)]
async fn a_probe_waiting_behind_data_that_still_leaves_is_no_evidence() {
    let socket = Socket::new();
    let conn = socket.connect();
    let first = write_of(&conn, KIB);
    sleep(Duration::from_secs(1)).await;
    socket.slow_to(100 * KIB);
    // 60 s of data at this rate, with the probe behind it.
    let uploads: Vec<_> = (0..6).map(|_| write_of(&conn, 1000 * KIB)).collect();

    sleep(Duration::from_secs(45)).await;
    assert!(socket.taken(Command::Echo).is_empty());
    assert!(!conn.is_disconnected(), "a busy session was declared dead");
    assert!(
        matches!(conn.liveness(), Liveness::Quiet { .. }),
        "nobody asked yet, so nothing is proven: {:?}",
        conn.liveness()
    );
    assert!(!first.is_finished());

    socket.answers_echo.store(true, Ordering::Relaxed);
    for (id, _) in socket.taken(Command::Write) {
        socket.answer(Command::Write, id);
    }
    assert!(end_of(first).await.0.is_ok());
    assert!(!conn.is_disconnected());
    assert_eq!(conn.last_unresponsive(), None);
    uploads.iter().for_each(JoinHandle::abort);
}

/// Once the probe is out, it gets its five seconds, and then it counts.
#[tokio::test(start_paused = true)]
async fn a_probe_that_gets_out_late_gets_its_full_answer_window() {
    let socket = Socket::new();
    let conn = socket.connect();
    let first = write_of(&conn, KIB);
    sleep(Duration::from_secs(1)).await;
    socket.slow_to(100 * KIB);
    let _uploads: Vec<_> = (0..4).map(|_| write_of(&conn, 1000 * KIB)).collect();

    let (result, _) = end_of(first).await;

    assert_unresponsive(&result);
    let (_, probe_out) = socket.taken(Command::Echo)[0];
    assert_took(probe_out.elapsed(), 5, 7);
}

/// With no credit for a probe, a backlog on its way out buys time too, and
/// only until it's out.
#[tokio::test(start_paused = true)]
async fn a_session_with_no_credit_waits_for_its_own_backlog_only() {
    let socket = Socket::new();
    let conn = socket.connect();
    conn.set_credits(4);
    let first = write_of(&conn, KIB);
    sleep(Duration::from_secs(1)).await;
    socket.slow_to(50 * KIB);
    // 60 s of data at this rate.
    let _uploads: Vec<_> = (0..3).map(|_| write_of(&conn, 1000 * KIB)).collect();

    let (result, took) = end_of(first).await;

    assert_unresponsive(&result);
    assert_took(took, 61, 63);
    let evidence = conn.last_unresponsive().unwrap();
    assert_eq!(evidence.probe, ProbeEvidence::NoCredit);
    assert_eq!(evidence.unsent_bytes, 0);
    assert_eq!(evidence.outstanding_requests, 4);
}

/// Patience has an end: a server that says nothing for three minutes while
/// data keeps leaving ends the request, and a watch along with it.
#[tokio::test(start_paused = true)]
async fn data_that_never_stops_leaving_buys_three_minutes_and_no_more() {
    let socket = Socket::new();
    let conn = socket.connect();
    let first = write_of(&conn, KIB);
    let watching = {
        let conn = conn.clone();
        tokio::spawn(async move {
            let body = ChangeNotifyRequest {
                flags: 0,
                output_buffer_length: 1024,
                file_id: FileId {
                    persistent: 1,
                    volatile: 2,
                },
                completion_filter: 1,
            };
            let started = Instant::now();
            let result = conn
                .execute(Command::ChangeNotify, &body, Some(TreeId(1)))
                .await;
            (result.map(|_| ()), started.elapsed())
        })
    };
    sleep(Duration::from_secs(1)).await;
    socket.slow_to(10 * KIB);
    let _uploads: Vec<_> = (0..8).map(|_| write_of(&conn, 1000 * KIB)).collect();

    let (result, took) = end_of(first).await;
    assert_unresponsive(&result);
    assert_took(took, 180, 182);
    let (result, took) = end_of(watching).await;
    assert_unresponsive(&result);
    assert_took(took, 180, 182);
}

// ── The send timeout ───────────────────────────────────────────────────

/// A frame may take longer than the send timeout while the socket still
/// takes bytes.
#[tokio::test(start_paused = true)]
async fn a_slow_frame_that_keeps_leaving_outlives_the_send_timeout() {
    let socket = Socket::new();
    let conn = socket.connect();
    socket.slow_to(20 * KIB);
    let upload = write_of(&conn, 1000 * KIB);

    sleep(Duration::from_secs(55)).await;

    let taken = socket.taken(Command::Write);
    assert_eq!(taken.len(), 1, "a frame still leaving was cut off");
    socket.answer(Command::Write, taken[0].0);
    let (result, _) = end_of(upload).await;
    assert!(result.is_ok(), "{result:?}");
}

/// And it has an end too, or a socket taking a byte now and then would hold
/// a request for good.
#[tokio::test(start_paused = true)]
async fn a_frame_that_only_trickles_out_ends_after_six_send_timeouts() {
    let socket = Socket::new();
    let conn = socket.connect();
    socket.slow_to(2);

    let (result, took) = end_of(write_of(&conn, 1000 * KIB)).await;

    assert!(
        matches!(result, Err(Error::SendTimeout { .. })),
        "{result:?}"
    );
    assert_took(took, 120, 121);
}

/// The operating system can swallow megabytes at once and then take nothing
/// for as long as it needs to deliver them (macOS, 4 MiB, 40 s at 100 KB/s).
/// The answers to what it does deliver say that the link works.
#[tokio::test(start_paused = true)]
async fn a_full_socket_buffer_is_not_a_stuck_socket_while_the_server_answers() {
    let socket = Socket::new();
    let conn = socket.connect();
    let buffered: Vec<_> = (0..4).map(|_| write_of(&conn, 1000 * KIB)).collect();
    sleep(Duration::from_secs(1)).await;
    socket.stick();
    let waiting = write_of(&conn, 1000 * KIB);

    for (id, _) in socket.taken(Command::Write) {
        sleep(Duration::from_secs(10)).await;
        socket.answer(Command::Write, id);
    }
    sleep(Duration::from_secs(1)).await;
    for write in buffered {
        let (result, _) = end_of(write).await;
        assert!(result.is_ok(), "{result:?}");
    }

    // And then the server dies: 15 s after its last word, that's that.
    let (result, took) = end_of(waiting).await;
    assert!(
        matches!(result, Err(Error::SendTimeout { .. })),
        "{result:?}"
    );
    assert_took(took, 54, 57);
}

/// Answers buy a stuck frame time, and no more than bytes would.
#[tokio::test(start_paused = true)]
async fn a_server_that_answers_but_takes_nothing_ends_after_six_send_timeouts() {
    let socket = Socket::new();
    let conn = socket.connect();
    let _asked: Vec<_> = (0..30).map(|_| write_of(&conn, KIB)).collect();
    sleep(Duration::from_secs(1)).await;
    socket.stick();
    let stuck = write_of(&conn, 1000 * KIB);
    let answering = {
        let socket = Arc::clone(&socket);
        tokio::spawn(async move {
            for (id, _) in socket.taken(Command::Write) {
                sleep(Duration::from_secs(5)).await;
                socket.answer(Command::Write, id);
            }
        })
    };

    let (result, took) = end_of(stuck).await;

    assert!(
        matches!(result, Err(Error::SendTimeout { .. })),
        "{result:?}"
    );
    assert_took(took, 120, 121);
    answering.abort();
}

/// Answers that come just before the patience runs out, every time, with a
/// queue behind the stuck frame: still two minutes, and everybody hears at
/// once.
#[tokio::test(start_paused = true)]
async fn answers_just_in_time_do_not_move_the_ceiling_for_a_whole_queue() {
    for keepalive in [Some(Duration::from_secs(5)), None] {
        let socket = Socket::new();
        let conn = socket.connect();
        conn.set_keepalive(keepalive);
        let _asked: Vec<_> = (0..30).map(|_| write_of(&conn, KIB)).collect();
        sleep(Duration::from_secs(1)).await;
        socket.stick();
        let stuck = write_of(&conn, 1000 * KIB);
        let behind: Vec<_> = (0..200).map(|_| write_of(&conn, KIB)).collect();
        let answering = {
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                for (id, _) in socket.taken(Command::Write) {
                    sleep(Duration::from_millis(14_900)).await;
                    socket.answer(Command::Write, id);
                }
            })
        };

        let (result, took) = end_of(stuck).await;

        assert!(
            matches!(result, Err(Error::SendTimeout { .. })),
            "{result:?}"
        );
        assert_took(took, 120, 121);
        for request in behind {
            let (result, took) = end_of(request).await;
            assert!(matches!(result, Err(Error::Disconnected)), "{result:?}");
            assert_took(took, 120, 121);
        }
        answering.abort();
    }
}

/// What the old session's server said buys the new socket nothing.
#[tokio::test(start_paused = true)]
async fn after_a_reconnect_a_stuck_frame_gets_the_plain_send_timeout() {
    let (old, new) = (Socket::new(), Socket::new());
    let conn = old.connect();
    conn.set_reviver(Some(Arc::new(Dials(Arc::clone(&new)))));
    let first = write_of(&conn, KIB);
    sleep(Duration::from_secs(1)).await;
    old.stick();
    let cut_off = write_of(&conn, 1000 * KIB);
    sleep(Duration::from_secs(1)).await;
    old.answer(Command::Write, old.taken(Command::Write)[0].0);
    assert!(end_of(first).await.0.is_ok());
    conn.mark_dead();
    conn.reconnect_if_needed().await.unwrap();
    conn.set_credits(512);
    assert!(end_of(cut_off).await.0.is_err());
    new.stick();

    let stuck = write_of(&conn, 1000 * KIB);
    // The dead socket may go on delivering; nobody listens to it.
    old.answer(Command::Write, MessageId(1));
    let (result, took) = end_of(stuck).await;

    assert!(
        matches!(result, Err(Error::SendTimeout { .. })),
        "{result:?}"
    );
    assert_took(took, 20, 21);
}

/// A transport that can't see inside a frame keeps the timeout it had.
#[tokio::test(start_paused = true)]
async fn without_byte_counts_the_send_timeout_is_per_frame() {
    let socket = Socket::build(None);
    let conn = socket.connect();
    socket.slow_to(20 * KIB);

    let (result, took) = end_of(write_of(&conn, 1000 * KIB)).await;

    assert!(
        matches!(result, Err(Error::SendTimeout { .. })),
        "{result:?}"
    );
    assert_took(took, 20, 21);
}

// ── Waiting for a credit ───────────────────────────────────────────────

/// A request with no credit left for it hasn't been sent, so none of the
/// clocks above are its own. It still ends: with the connection, or after its
/// own 30 seconds.
#[tokio::test(start_paused = true)]
async fn a_request_waiting_for_a_credit_ends_whatever_the_server_does() {
    /// Uses up `credits` with one small WRITE and, for the second credit, a
    /// big one, then sends one more that has to wait.
    async fn one_too_many(
        socket: &Arc<Socket>,
        credits: u16,
        after_the_first: impl FnOnce(&Connection),
    ) -> (Connection, Ended) {
        let conn = socket.connect();
        conn.set_credits(credits);
        let _first = write_of(&conn, KIB);
        sleep(Duration::from_secs(1)).await;
        after_the_first(&conn);
        let _second = (credits > 1).then(|| write_of(&conn, 1000 * KIB));
        sleep(Duration::from_millis(10)).await;
        assert_eq!(conn.credits(), 0);
        let ended = end_of(write_of(&conn, KIB)).await;
        (conn, ended)
    }

    // The server is dead: the verdict on it ends the wait too.
    let (conn, (result, took)) = one_too_many(&Socket::new(), 1, |_| {}).await;
    assert!(matches!(result, Err(Error::Disconnected)), "{result:?}");
    assert_took(took, 28, 30);
    assert!(conn.is_disconnected());

    // The socket is stuck: so does the send timeout.
    let socket = Socket::new();
    let (conn, (result, took)) = one_too_many(&socket, 2, |_| socket.stick()).await;
    assert!(matches!(result, Err(Error::Disconnected)), "{result:?}");
    assert_took(took, 19, 21);
    assert!(conn.is_disconnected());

    // Our own data still leaves: the connection lives on, the wait doesn't.
    let socket = Socket::new();
    let slow = |_: &Connection| socket.slow_to(20 * KIB);
    let (conn, (result, took)) = one_too_many(&socket, 2, slow).await;
    assert!(
        matches!(result, Err(Error::CreditStarvation { .. })),
        "{result:?}"
    );
    assert_took(took, 30, 31);
    assert!(!conn.is_disconnected());

    // No keepalive, so nobody ever declares the server dead.
    let quiet = |conn: &Connection| conn.set_keepalive(None);
    let (conn, (result, took)) = one_too_many(&Socket::new(), 1, quiet).await;
    assert!(
        matches!(result, Err(Error::CreditStarvation { .. })),
        "{result:?}"
    );
    assert_took(took, 30, 31);
    assert!(!conn.is_disconnected());
}

// ── A laptop back from sleep ───────────────────────────────────────────

/// Neither a probe in line nor a half-sent frame aged while nobody ran.
#[tokio::test(start_paused = true)]
async fn a_sleep_ages_neither_the_probe_nor_the_frame_going_out() {
    let socket = Socket::new();
    let conn = socket.connect();
    socket.slow_to(100 * KIB);
    let upload = write_of(&conn, 1000 * KIB);
    sleep(Duration::from_millis(4100)).await;

    advance(Duration::from_secs(3600)).await;
    sleep(Duration::from_secs(8)).await;

    assert!(!conn.is_disconnected(), "slept through, not timed out");
    let taken = socket.taken(Command::Write);
    socket.answer(Command::Write, taken[0].0);
    assert!(end_of(upload).await.0.is_ok());
}

/// If the socket died meanwhile, the wake-up costs one send timeout.
#[tokio::test(start_paused = true)]
async fn a_socket_that_died_during_a_sleep_is_noticed_after_it() {
    let socket = Socket::new();
    let conn = socket.connect();
    socket.slow_to(100 * KIB);
    let upload = write_of(&conn, 1000 * KIB);
    sleep(Duration::from_millis(4100)).await;
    socket.stick();

    advance(Duration::from_secs(3600)).await;
    let woke = Instant::now();
    let (result, _) = end_of(upload).await;

    assert!(result.is_err());
    assert_took(woke.elapsed(), 14, 21);
}

/// The time asleep comes off what aged during it, never off what started
/// after it. The writer may well be the first task to run after a wake-up,
/// and a frame stamped into the future would never time out.
#[tokio::test(start_paused = true)]
async fn a_frame_started_right_after_a_sleep_gets_the_plain_send_timeout() {
    let socket = Socket::new();
    let conn = socket.connect();
    socket.slow_to(100 * KIB);
    // Out in 2.5 s, which is during the sleep: the writer goes straight on to
    // the second frame, before anything has corrected the clocks.
    let _first = write_of(&conn, 250 * KIB);
    let second = write_of(&conn, 1000 * KIB);
    sleep(Duration::from_millis(2400)).await;
    socket.stick_after_this_frame();

    advance(Duration::from_secs(600)).await;
    let woke = Instant::now();
    let (result, _) = end_of(second).await;

    assert!(
        matches!(result, Err(Error::SendTimeout { .. })),
        "{result:?}"
    );
    assert_took(woke.elapsed(), 19, 22);
}

// ── Waiting isn't sleeping ─────────────────────────────────────────────

/// The keepalive's probe can sit behind a stuck frame for as long as that
/// takes. The connection keeps ticking meanwhile, or it would mistake its own
/// waits for sleep and put the send timeout off again and again.
#[tokio::test(start_paused = true)]
async fn a_waiting_probe_does_not_put_off_the_send_timeout() {
    for (keepalive, response_timeout) in [
        (Duration::from_secs(5), None),
        (Duration::from_millis(500), Some(Duration::from_secs(300))),
        (Duration::from_millis(100), Some(Duration::from_secs(300))),
    ] {
        let socket = Socket::new();
        let conn = socket.connect();
        conn.set_keepalive(Some(keepalive));
        conn.set_response_timeout(response_timeout);
        let _waiting = write_of(&conn, KIB);
        sleep(Duration::from_secs(2)).await;
        socket.stick();
        let stalls = conn.diagnostics().metrics.scheduling_stalls;

        let (result, took) = end_of(write_of(&conn, 1000 * KIB)).await;

        assert!(
            matches!(result, Err(Error::SendTimeout { .. })),
            "{result:?}"
        );
        assert_took(took, 20, 21);
        assert_eq!(conn.diagnostics().metrics.scheduling_stalls, stalls);
    }
}

/// The same when the keepalive is made quicker while its probe is stuck. The
/// loop then has to tick at the new pace: at the old one, each of its own
/// ticks looked like a sleep, and the send timeout moved on with the clock.
#[tokio::test(start_paused = true)]
async fn a_quicker_keepalive_behind_a_stuck_frame_does_not_put_off_the_send_timeout() {
    let socket = Socket::new();
    let conn = socket.connect();
    conn.set_response_timeout(Some(Duration::from_secs(300)));
    let _waiting = write_of(&conn, KIB);
    sleep(Duration::from_secs(1)).await;
    socket.stick();
    let stuck = write_of(&conn, 1000 * KIB);
    sleep(Duration::from_secs(10)).await;

    conn.set_keepalive(Some(Duration::from_millis(500)));
    let (result, took) = end_of(stuck).await;

    assert!(
        matches!(result, Err(Error::SendTimeout { .. })),
        "{result:?}"
    );
    assert_took(took, 20, 22);
}

/// However short the timeout, a frame the socket takes at once goes out.
#[tokio::test(start_paused = true)]
async fn a_zero_send_timeout_still_tries() {
    let socket = Socket::new();
    let conn = socket.connect();
    conn.set_send_timeout(Some(Duration::ZERO));

    let _request = write_of(&conn, KIB);
    sleep(Duration::from_millis(10)).await;

    assert_eq!(socket.taken(Command::Write).len(), 1);
    assert!(!conn.is_disconnected());
}
