//! `Connection::set_silence_limit` and `probe_server`: how long a silent
//! server is waited for, and how to ask whether it's still there.
//!
//! On the paused clock, at the shipping defaults, over the scripted wire from
//! `busy_server_tests.rs`. The rules are in `LIVENESS.md`.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::{advance, sleep, timeout, Instant};

use super::busy_server_tests::{
    assert_took, assert_unresponsive, end_of, write_of, Dials, Ended, Socket, KIB,
};
use super::probe::{ask, probe_server};
use crate::client::connection::{pack_message, Connection};
use crate::client::diagnostics::Liveness;
use crate::client::tree::Tree;
use crate::client::watcher::{WatchOptions, Watcher};
use crate::error::{Error, ErrorKind};
use crate::msg::change_notify::ChangeNotifyRequest;
use crate::msg::header::{ErrorResponse, Header};
use crate::msg::read::ReadRequest;
use crate::pack::Pack;
use crate::types::status::NtStatus;
use crate::types::{Command, FileId, MessageId, SessionId, TreeId};

const FILE: FileId = FileId {
    persistent: 1,
    volatile: 2,
};

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// A connection with a silence limit of 5 minutes.
fn patient() -> (Arc<Socket>, Connection) {
    let socket = Socket::new();
    let conn = socket.connect();
    conn.set_silence_limit(Some(secs(300)));
    (socket, conn)
}

fn request(conn: &Connection, command: Command, body: impl Pack + 'static) -> JoinHandle<Ended> {
    let conn = conn.clone();
    tokio::spawn(async move {
        let started = Instant::now();
        let result = conn.execute(command, &body, Some(TreeId(1))).await;
        (result.map(|_| ()), started.elapsed())
    })
}

fn read_of(conn: &Connection) -> JoinHandle<Ended> {
    let body = ReadRequest {
        padding: 0x50,
        flags: 0,
        length: 1024,
        offset: 0,
        file_id: FILE,
        minimum_count: 0,
        channel: 0,
        remaining_bytes: 0,
        read_channel_info: vec![],
    };
    request(conn, Command::Read, body)
}

fn watch_of(conn: &Connection) -> JoinHandle<Ended> {
    let body = ChangeNotifyRequest {
        flags: 0,
        output_buffer_length: 1024,
        file_id: FILE,
        completion_filter: 1,
    };
    request(conn, Command::ChangeNotify, body)
}

fn a_share() -> Tree {
    Tree {
        pin: None,
        tree_id: TreeId(1),
        share_name: "test".to_string(),
        server: "busy-server".to_string(),
        is_dfs: false,
        encrypt_data: false,
        dfs_origin: None,
    }
}

/// Answer everything of `command` the server has.
fn answer_all(socket: &Socket, command: Command) {
    for (id, _) in socket.taken(command) {
        socket.answer(command, id);
    }
}

// ── The default ────────────────────────────────────────────────────────

/// Nobody set a limit, so nothing waits longer than it used to. The cases in
/// `busy_server_tests.rs` pin the rest.
#[tokio::test(start_paused = true)]
async fn there_is_no_silence_limit_by_default() {
    let socket = Socket::new();
    let conn = socket.connect();
    assert_eq!(conn.silence_limit(), None);

    let (result, took) = end_of(read_of(&conn)).await;

    assert_unresponsive(&result);
    assert_took(took, 30, 31);
}

// ── Shorter and longer than the limit ──────────────────────────────────

#[tokio::test(start_paused = true)]
async fn a_server_silent_for_less_than_the_limit_keeps_its_requests() {
    for command in [Command::Write, Command::Read] {
        let (socket, conn) = patient();
        let waiting = match command {
            Command::Write => write_of(&conn, KIB),
            _ => read_of(&conn),
        };

        sleep(secs(290)).await;
        assert!(!waiting.is_finished(), "{command:?} was given up on");
        assert!(
            matches!(conn.liveness(), Liveness::Quiet { silent_for } if silent_for > secs(280))
        );
        answer_all(&socket, command);

        let (result, _) = end_of(waiting).await;
        assert!(result.is_ok(), "{command:?}: {result:?}");
        assert!(!conn.is_disconnected());
        assert_eq!(conn.last_unresponsive(), None);
    }
}

#[tokio::test(start_paused = true)]
async fn a_server_silent_for_longer_than_the_limit_ends_the_connection() {
    for command in [Command::Write, Command::Read] {
        let (_socket, conn) = patient();
        let waiting = match command {
            Command::Write => write_of(&conn, KIB),
            _ => read_of(&conn),
        };

        let (result, took) = end_of(waiting).await;

        assert_unresponsive(&result);
        assert_took(took, 300, 301);
        assert!(conn.is_disconnected());
        let evidence = conn.last_unresponsive().unwrap();
        assert_took(evidence.silent_for, 300, 301);
    }
}

/// The upload case: the server reads nothing, so its receive window and our
/// socket are full, and a frame is stuck halfway.
#[tokio::test(start_paused = true)]
async fn a_frame_the_server_does_not_read_waits_for_the_limit_too() {
    let (socket, conn) = patient();
    let first = write_of(&conn, KIB);
    sleep(secs(1)).await;
    socket.stick();
    let stuck = write_of(&conn, 1000 * KIB);

    // The server gets back to work, over a slow link: 50 s for the frame.
    sleep(secs(280)).await;
    socket.slow_to(20 * KIB);
    answer_all(&socket, Command::Write);
    sleep(secs(55)).await;
    let taken = socket.taken(Command::Write);
    assert_eq!(taken.len(), 2, "the stuck frame was cut off");
    socket.answer(Command::Write, taken[1].0);

    assert!(end_of(first).await.0.is_ok());
    let (result, _) = end_of(stuck).await;
    assert!(result.is_ok(), "{result:?}");
}

/// Whether or not anything else is waiting for an answer.
#[tokio::test(start_paused = true)]
async fn a_frame_stuck_for_longer_than_the_limit_ends_the_connection() {
    for others_waiting in [false, true] {
        let (socket, conn) = patient();
        let _first = others_waiting.then(|| write_of(&conn, KIB));
        sleep(secs(1)).await;
        socket.stick();

        let (result, took) = end_of(write_of(&conn, 1000 * KIB)).await;

        assert!(result.is_err());
        assert_took(took, 299, 301);
        assert!(conn.is_disconnected());
    }
}

/// A server back from a long silence has a pile of requests to get through,
/// and the silence isn't held against the ones at the end of it.
#[tokio::test(start_paused = true)]
async fn requests_the_server_gets_to_after_a_silence_are_not_cut_off() {
    let (socket, conn) = patient();
    let waiting: Vec<_> = (0..12).map(|_| write_of(&conn, KIB)).collect();
    sleep(secs(290)).await;

    for (id, _) in socket.taken(Command::Write) {
        socket.answer(Command::Write, id);
        sleep(secs(10)).await;
    }

    for write in waiting {
        let (result, took) = end_of(write).await;
        assert!(result.is_ok(), "after {took:?}: {result:?}");
    }
}

/// The limit is about a server that says nothing. One that answers, only not
/// this request, gets the response timeout's three minutes as before.
#[tokio::test(start_paused = true)]
async fn the_limit_does_not_keep_a_request_a_talking_server_ignores() {
    let (socket, conn) = patient();
    socket.answers_echo.store(true, Ordering::Relaxed);

    let (result, took) = end_of(read_of(&conn)).await;

    assert!(matches!(result, Err(Error::Timeout)), "{result:?}");
    assert_took(took, 180, 182);
    assert!(!conn.is_disconnected());
}

/// It only adds patience, so a small one can't cut a request short.
#[tokio::test(start_paused = true)]
async fn a_limit_below_the_response_timeout_changes_nothing() {
    let socket = Socket::new();
    let conn = socket.connect();
    conn.set_silence_limit(Some(secs(1)));

    let (result, took) = end_of(read_of(&conn)).await;

    assert_unresponsive(&result);
    assert_took(took, 30, 31);
}

// ── Together with the other settings ───────────────────────────────────

/// Requests that wait for a credit sit in the same silence.
#[tokio::test(start_paused = true)]
async fn a_request_waiting_for_a_credit_waits_out_the_silence() {
    let (socket, conn) = patient();
    conn.set_credits(1);
    let first = write_of(&conn, KIB);
    sleep(secs(1)).await;
    let next = write_of(&conn, KIB);

    sleep(secs(280)).await;
    assert!(
        !next.is_finished(),
        "gave up on a credit during the silence"
    );
    answer_all(&socket, Command::Write);
    sleep(secs(1)).await;
    socket.answer(Command::Write, socket.taken(Command::Write)[1].0);

    assert!(end_of(first).await.0.is_ok());
    assert!(end_of(next).await.0.is_ok());
}

/// With the response timeout off, the limit is what ends a silence, and
/// nothing ends a request on a server that talks.
#[tokio::test(start_paused = true)]
async fn the_limit_holds_with_the_response_timeout_off() {
    let (_socket, conn) = patient();
    conn.set_response_timeout(None);
    let watching = watch_of(&conn);

    let (result, took) = end_of(read_of(&conn)).await;

    assert_unresponsive(&result);
    assert_took(took, 300, 301);
    assert_unresponsive(&end_of(watching).await.0);

    let (socket, conn) = patient();
    conn.set_response_timeout(None);
    socket.answers_echo.store(true, Ordering::Relaxed);
    let reading = read_of(&conn);
    sleep(secs(1000)).await;
    assert!(!reading.is_finished());
}

#[tokio::test(start_paused = true)]
async fn the_limit_holds_with_the_send_timeout_off() {
    let (socket, conn) = patient();
    conn.set_send_timeout(None);
    socket.stick();

    let (result, took) = end_of(write_of(&conn, KIB)).await;

    assert!(
        matches!(result, Err(Error::SendTimeout { .. })),
        "{result:?}"
    );
    assert_took(took, 300, 301);
}

/// A watch has no time limit of its own, and ends with the connection.
#[tokio::test(start_paused = true)]
async fn a_watch_waits_for_the_limit() {
    let (_socket, conn) = patient();

    let (result, took) = end_of(watch_of(&conn)).await;

    assert_unresponsive(&result);
    assert_took(took, 300, 301);
}

/// A `Watcher` replaces its request every 10 minutes, and a new request starts
/// the count of the silence over. With a limit longer than that, a dead server
/// was never noticed.
#[tokio::test(start_paused = true)]
async fn a_watcher_that_would_refresh_its_request_still_notices_a_dead_server() {
    for spoke_first in [false, true] {
        let (socket, mut conn) = patient();
        conn.set_session_id(SessionId(7));
        conn.set_silence_limit(Some(secs(900)));
        let mut watcher = Watcher::new(a_share(), conn.clone(), FILE, WatchOptions::new());
        let watching = tokio::spawn(async move { watcher.next_events().await.map(|_| ()) });
        sleep(secs(300)).await;
        if spoke_first {
            socket.answer(Command::Echo, MessageId(9999));
        }
        let from = if spoke_first { 900 } else { 600 };

        let silent_since = Instant::now();
        let result = timeout(secs(3600), watching)
            .await
            .expect("the watcher must not wait forever")
            .unwrap();

        assert_unresponsive(&result);
        assert_took(silent_since.elapsed(), from, from + 1);
        assert_eq!(conn.diagnostics().metrics.long_poll_refreshes, 0);
    }
}

/// Once the server speaks again, the refresh that was due happens.
#[tokio::test(start_paused = true)]
async fn a_watcher_refreshes_its_request_after_the_silence() {
    let (socket, mut conn) = patient();
    conn.set_session_id(SessionId(7));
    conn.set_silence_limit(Some(secs(900)));
    let mut watcher = Watcher::new(a_share(), conn.clone(), FILE, WatchOptions::new());
    let watching = tokio::spawn(async move { watcher.next_events().await.map(|_| ()) });

    sleep(secs(800)).await;
    assert_eq!(conn.diagnostics().metrics.long_poll_refreshes, 0);
    socket.answers_echo.store(true, Ordering::Relaxed);
    socket.answer(Command::Echo, MessageId(9999));
    sleep(secs(2)).await;

    assert_eq!(conn.diagnostics().metrics.long_poll_refreshes, 1);
    assert!(!watching.is_finished());
}

/// A response timeout that runs out before a silence counts as one (15 s, or
/// longer with a slower keepalive) doesn't cut it short either.
#[tokio::test(start_paused = true)]
async fn a_short_response_timeout_does_not_end_a_silence_the_limit_allows() {
    for (response_timeout, keepalive) in [(10, 5), (2, 5), (30, 20)] {
        let (_socket, conn) = patient();
        conn.set_response_timeout(Some(secs(response_timeout)));
        conn.set_keepalive(Some(secs(keepalive)));

        let (result, took) = end_of(read_of(&conn)).await;

        assert_unresponsive(&result);
        assert_took(took, 300, 301);
    }

    // It still ends a request that a talking server ignores, at six times.
    let (socket, conn) = patient();
    conn.set_response_timeout(Some(secs(10)));
    socket.answers_echo.store(true, Ordering::Relaxed);
    let (result, took) = end_of(read_of(&conn)).await;
    assert!(matches!(result, Err(Error::Timeout)), "{result:?}");
    assert_took(took, 60, 62);
}

/// The server took nothing of the frame, and nothing else waits for an answer,
/// so only the frame shows the silence. Whoever watches `liveness` to know when
/// to ask has to see it, and a request without a credit has to wait along.
#[tokio::test(start_paused = true)]
async fn a_silence_only_a_stuck_frame_shows_counts_as_one() {
    let (socket, conn) = patient();
    conn.set_credits(1);
    socket.stick();
    let stuck = write_of(&conn, 1000 * KIB);
    sleep(secs(1)).await;
    let no_credit = write_of(&conn, KIB);

    sleep(secs(280)).await;

    let liveness = conn.liveness();
    assert!(
        matches!(liveness, Liveness::Quiet { silent_for } if silent_for > secs(275)),
        "{liveness:?}"
    );
    assert!(!no_credit.is_finished() && !stuck.is_finished());
    assert!(end_of(stuck).await.0.is_err());
    assert!(end_of(no_credit).await.0.is_err());
    assert_eq!(conn.liveness(), Liveness::Disconnected);

    // Without a limit it reads as it always did.
    let socket = Socket::new();
    let conn = socket.connect();
    socket.stick();
    let _stuck = write_of(&conn, 1000 * KIB);
    sleep(secs(18)).await;
    assert_eq!(conn.liveness(), Liveness::Idle);
}

/// A laptop that sleeps through part of the silence: the time asleep doesn't
/// count, and the rest does.
#[tokio::test(start_paused = true)]
async fn time_asleep_does_not_count_toward_the_limit() {
    let (_socket, conn) = patient();
    let reading = read_of(&conn);
    sleep(secs(100)).await;

    advance(secs(3600)).await;

    let awake = Instant::now();
    let (result, _) = end_of(reading).await;
    assert_unresponsive(&result);
    assert_took(awake.elapsed(), 195, 206);
}

/// Zero adds nothing, and the longest one there is never runs out. Giving up
/// by hand still ends everything at once.
#[tokio::test(start_paused = true)]
async fn the_smallest_and_the_largest_limit() {
    for (limit, waits) in [(Duration::ZERO, false), (Duration::MAX, true)] {
        let (socket, conn) = patient();
        conn.set_silence_limit(Some(limit));
        let reading = read_of(&conn);
        sleep(secs(1)).await;
        socket.stick();
        let stuck = write_of(&conn, 100 * KIB);
        sleep(secs(31)).await;
        assert_eq!(reading.is_finished(), !waits);
        assert_eq!(stuck.is_finished(), !waits);

        sleep(secs(3000)).await;
        assert_eq!(reading.is_finished(), !waits);
        conn.mark_dead();
        sleep(Duration::from_millis(10)).await;
        assert!(reading.is_finished() && stuck.is_finished());
    }
}

/// Without probes nobody asks the server, so its silence means nothing, and
/// the limit has nothing to go by.
#[tokio::test(start_paused = true)]
async fn the_limit_does_nothing_with_the_keepalive_off() {
    let (_socket, conn) = patient();
    conn.set_keepalive(None);

    let (result, took) = end_of(read_of(&conn)).await;

    assert!(matches!(result, Err(Error::Timeout)), "{result:?}");
    assert_took(took, 30, 31);

    let (socket, conn) = patient();
    conn.set_keepalive(None);
    socket.stick();
    let (result, took) = end_of(write_of(&conn, KIB)).await;
    assert!(
        matches!(result, Err(Error::SendTimeout { .. })),
        "{result:?}"
    );
    assert_took(took, 20, 21);
}

#[tokio::test(start_paused = true)]
async fn the_limit_survives_a_reconnect() {
    let (socket, conn) = patient();
    conn.set_reviver(Some(Arc::new(Dials(Arc::clone(&socket)))));
    conn.mark_dead();
    conn.reconnect_if_needed().await.unwrap();
    conn.set_credits(16);
    assert_eq!(conn.silence_limit(), Some(secs(300)));

    let (result, took) = end_of(read_of(&conn)).await;

    assert_unresponsive(&result);
    assert_took(took, 300, 301);
}

/// Signing in keeps its own time, or a reconnect to a dead server would wait
/// out the limit at every step.
#[tokio::test(start_paused = true)]
async fn the_limit_does_not_stretch_a_handshake() {
    let (_socket, mut conn) = patient();
    let started = Instant::now();

    let result = conn.negotiate().await;

    assert_unresponsive(&result);
    assert_took(started.elapsed(), 30, 31);
}

/// With no timeout and no limit, waiting is not an event: nothing is counted.
#[tokio::test(start_paused = true)]
async fn without_a_timeout_or_a_limit_a_request_waits_for_good() {
    let socket = Socket::new();
    let conn = socket.connect();
    conn.set_response_timeout(None);
    conn.set_send_timeout(None);
    let waiting = [read_of(&conn), watch_of(&conn)];
    sleep(secs(1)).await;
    socket.stick();
    let stuck = write_of(&conn, KIB);

    sleep(secs(3000)).await;

    assert!(!stuck.is_finished() && waiting.iter().all(|w| !w.is_finished()));
    let metrics = conn.diagnostics().metrics;
    assert_eq!(metrics.response_deadline_extensions, 0);
    assert_eq!(metrics.scheduling_stalls, 0);
}

// ── Changed while requests wait ────────────────────────────────────────

/// Raising it saves what is already waiting, in the queue and on the wire.
#[tokio::test(start_paused = true)]
async fn a_limit_set_during_a_silence_counts_for_the_requests_in_it() {
    let socket = Socket::new();
    let conn = socket.connect();
    let first = write_of(&conn, KIB);
    sleep(secs(1)).await;
    socket.stick();
    let stuck = write_of(&conn, 64 * KIB);
    sleep(secs(15)).await;

    conn.set_silence_limit(Some(secs(300)));
    sleep(secs(200)).await;
    assert!(!first.is_finished() && !stuck.is_finished());

    // And lowering it ends the wait for all of them.
    conn.set_silence_limit(Some(secs(60)));
    let lowered = Instant::now();
    assert!(end_of(first).await.0.is_err());
    assert!(end_of(stuck).await.0.is_err());
    assert_took(lowered.elapsed(), 0, 1);
    assert!(conn.is_disconnected());
}

/// The same for a frame with nothing else in flight, which only the writer
/// task watches.
#[tokio::test(start_paused = true)]
async fn a_stuck_frame_notices_a_lowered_limit() {
    let (socket, conn) = patient();
    socket.stick();
    let stuck = write_of(&conn, 64 * KIB);
    sleep(secs(100)).await;
    assert!(!stuck.is_finished());

    conn.set_silence_limit(Some(secs(60)));
    let lowered = Instant::now();

    assert!(end_of(stuck).await.0.is_err());
    assert_took(lowered.elapsed(), 0, 1);
}

/// Taking it away puts the usual limits back, for requests under way too.
#[tokio::test(start_paused = true)]
async fn a_limit_taken_away_during_a_silence_ends_it() {
    for response_timeout in [Some(secs(30)), None] {
        let (_socket, conn) = patient();
        conn.set_response_timeout(response_timeout);
        let reading = read_of(&conn);
        sleep(secs(100)).await;
        assert!(!reading.is_finished());

        conn.set_silence_limit(None);
        sleep(secs(2)).await;

        assert_eq!(reading.is_finished(), response_timeout.is_some());
    }
}

// ── Asking the server ──────────────────────────────────────────────────

/// What a server says to a NEGOTIATE it refuses.
fn refusal() -> Vec<u8> {
    let mut header = Header::new_request(Command::Negotiate);
    header.flags.set_response();
    header.credits = 1;
    header.message_id = MessageId(0);
    header.status = NtStatus::INSUFFICIENT_RESOURCES;
    pack_message(
        &header,
        &ErrorResponse {
            error_context_count: 0,
            error_data: vec![],
        },
    )
}

/// Any answer proves that the server is there, and the question is one
/// NEGOTIATE on a connection that closes after.
#[tokio::test(start_paused = true)]
async fn a_probe_hears_from_a_healthy_server() {
    for answer in [super::tests::build_negotiate_response(), refusal()] {
        let socket = Socket::new();
        let conn = socket.connect();
        let probe = tokio::spawn(ask(conn.clone(), secs(5)));
        sleep(secs(2)).await;
        socket.deliver(answer);

        probe.await.unwrap().expect("the server answered");

        assert_eq!(socket.taken(Command::Negotiate).len(), 1);
        assert_eq!(socket.all_taken(), 1, "nothing else was asked");
        assert!(conn.is_disconnected());
    }
}

/// The probe's own connection is the only one it touches. A request stuck on
/// another one runs out of time as if nobody had asked.
#[tokio::test(start_paused = true)]
async fn a_probe_is_no_progress_for_a_request_that_is_stuck() {
    let (busy, conn) = patient();
    let stuck = read_of(&conn);
    for _ in 0..29 {
        sleep(secs(10)).await;
        let fresh = Socket::new();
        fresh.deliver(super::tests::build_negotiate_response());
        ask(fresh.connect(), secs(5)).await.expect("alive");
    }
    assert!(matches!(conn.liveness(), Liveness::Quiet { silent_for } if silent_for > secs(285)));
    assert!(busy.taken(Command::Negotiate).is_empty());

    let (result, took) = end_of(stuck).await;

    assert_unresponsive(&result);
    assert_took(took, 300, 301);
}

/// A server that takes the connection and says nothing, and one that doesn't
/// even take the question: both end on time.
#[tokio::test(start_paused = true)]
async fn a_probe_of_a_dead_server_ends_on_time() {
    for stuck in [false, true] {
        let socket = Socket::new();
        if stuck {
            socket.stick();
        }
        let conn = socket.connect();
        let started = Instant::now();

        let result = ask(conn.clone(), secs(45)).await;

        assert!(matches!(result, Err(Error::Timeout)), "{result:?}");
        assert_took(started.elapsed(), 45, 45);
        assert!(conn.is_disconnected());
    }
}

/// Dropping it halfway closes its connection too.
#[tokio::test(start_paused = true)]
async fn a_dropped_probe_leaves_nothing_open() {
    let conn = Socket::new().connect();
    let probe = tokio::spawn(ask(conn.clone(), secs(45)));
    sleep(secs(1)).await;

    probe.abort();
    sleep(secs(1)).await;

    assert!(conn.is_disconnected());
}

/// Nothing listens there.
#[tokio::test]
async fn a_probe_of_a_closed_port_says_so() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    drop(listener);

    let err = probe_server(&addr, secs(5)).await.unwrap_err();

    assert_eq!(err.kind(), ErrorKind::ConnectionLost, "{err:?}");
    assert!(matches!(err, Error::ConnectFailed { .. }), "{err:?}");
}

/// Something that isn't an SMB server answers: that's no yes.
#[tokio::test(start_paused = true)]
async fn a_probe_of_something_else_is_no_yes() {
    let socket = Socket::new();
    socket.deliver(b"HTTP/1.1 400 Bad Request\r\n\r\n".repeat(4));

    let result = ask(socket.connect(), secs(5)).await;

    assert!(matches!(result, Err(Error::Disconnected)), "{result:?}");
}

/// Somebody hangs up without a word: not an SMB2 server.
#[tokio::test]
async fn a_probe_of_a_server_that_hangs_up_says_so() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move { while listener.accept().await.is_ok() {} });

    let err = probe_server(&addr, secs(5)).await.unwrap_err();

    assert_eq!(err.kind(), ErrorKind::ConnectionLost, "{err:?}");
}
