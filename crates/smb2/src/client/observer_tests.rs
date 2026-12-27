//! What a [`RequestSample`] says, when one comes, and what the observer costs.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;

use crate::client::connection::Connection;
use crate::client::observer::{ObserverSlot, RequestOutcome, RequestSample};
use crate::client::test_helpers::*;
use crate::client::tree::Tree;
use crate::msg::echo::{EchoRequest, EchoResponse};
use crate::msg::header::Header;
use crate::transport::{MockTransport, TransportSend};
use crate::types::status::NtStatus;
use crate::types::{Command, FileId, TreeId};
use crate::Error;

const FID: FileId = FileId {
    persistent: 0xAA,
    volatile: 0xBB,
};

fn tree() -> Tree {
    Tree {
        pin: None,
        tree_id: TreeId(10),
        share_name: "share".to_string(),
        server: "server".to_string(),
        is_dfs: false,
        encrypt_data: false,
        dfs_origin: None,
    }
}

type Samples = Arc<Mutex<Vec<RequestSample>>>;

/// Everything the observer hears on `conn` from here on.
fn watch(conn: &Connection) -> Samples {
    let samples = Samples::default();
    let into = Arc::clone(&samples);
    conn.on_request(Some(Arc::new(move |sample| {
        into.lock().unwrap().push(sample)
    })));
    samples
}

fn heard(samples: &Samples) -> Vec<(Command, RequestOutcome)> {
    let samples = samples.lock().unwrap();
    samples.iter().map(|s| (s.command, s.outcome)).collect()
}

const OK: RequestOutcome = RequestOutcome::Answered(NtStatus::SUCCESS);

fn echo_answer() -> Vec<u8> {
    let mut answer = Header::new_request(Command::Echo);
    answer.flags.set_response();
    answer.credits = 1;
    crate::client::connection::pack_message(&answer, &EchoResponse)
}

async fn echo(conn: &Connection) -> crate::Result<()> {
    conn.execute(Command::Echo, &EchoRequest, None)
        .await
        .map(drop)
}

#[tokio::test]
async fn every_part_of_a_frame_gets_a_sample_before_its_caller_hears() {
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    let samples = watch(&conn);
    mock.queue_response(build_compound_response_frame(&[
        build_create_response(FID, 0),
        build_write_error_response(NtStatus::DISK_FULL),
        build_flush_error_response(NtStatus::DISK_FULL),
    ]));
    mock.queue_response(build_close_response());

    let data = [7u8; 1000];
    let failed = tree().write_file_compound(&mut conn, "f", &data).await;
    assert!(failed.is_err());

    let full = RequestOutcome::Answered(NtStatus::DISK_FULL);
    assert_eq!(
        heard(&samples),
        [
            (Command::Create, OK),
            (Command::Write, full),
            (Command::Flush, full),
            (Command::Close, OK),
        ]
    );
    let samples = samples.lock().unwrap();
    // The SMB header, the WRITE's own 48 bytes, and the data.
    assert_eq!(samples[1].request_bytes, 64 + 48 + 1000);
    assert!(samples[0].response_bytes > 64);
    assert!(samples.iter().all(|s| s.response_time.is_some()));
}

/// A transport that takes two seconds to get a frame out.
struct SlowSend(Arc<MockTransport>);

#[async_trait]
impl TransportSend for SlowSend {
    async fn send(&self, data: &[u8]) -> crate::Result<()> {
        tokio::time::sleep(Duration::from_secs(2)).await;
        self.0.send(data).await
    }
}

/// The two waits a consumer has to tell apart: ours, and the server's.
#[tokio::test(start_paused = true)]
async fn the_wait_to_go_out_and_the_wait_for_the_answer_are_apart() {
    let mock = Arc::new(MockTransport::new());
    mock.enable_auto_rewrite_msg_id();
    let conn = Connection::from_transport(
        Box::new(SlowSend(Arc::clone(&mock))),
        Box::new(Arc::clone(&mock)),
        "test-server",
    );
    conn.set_credits(10);
    let samples = watch(&conn);
    let answer = async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        mock.queue_response(echo_answer());
    };
    let (result, ()) = tokio::join!(echo(&conn), answer);
    result.unwrap();

    let sample = samples.lock().unwrap()[0];
    assert_eq!(sample.queued, Duration::from_secs(2));
    assert_eq!(sample.response_time, Some(Duration::from_secs(3)));
}

#[tokio::test]
async fn a_request_that_ran_out_of_time_is_reported_once() {
    let mock = Arc::new(MockTransport::new());
    let conn = setup_connection(&mock);
    conn.set_response_timeout(Some(Duration::from_millis(30)));
    let samples = watch(&conn);

    assert!(matches!(echo(&conn).await, Err(Error::Timeout)));
    assert_eq!(heard(&samples), [(Command::Echo, RequestOutcome::TimedOut)]);

    // Its late answer isn't a second end.
    mock.queue_response(echo_answer());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(samples.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_lost_connection_ends_every_request_on_it() {
    let mock = Arc::new(MockTransport::new());
    let conn = setup_connection(&mock);
    let samples = watch(&conn);
    let hang_up = async {
        while mock.sent_count() < 2 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        mock.close();
    };
    let (a, b, ()) = tokio::join!(echo(&conn), echo(&conn), hang_up);
    assert!(a.is_err() && b.is_err());
    let failed = (Command::Echo, RequestOutcome::Failed);
    assert_eq!(heard(&samples), [failed, failed]);
}

#[tokio::test]
async fn nobody_hears_of_a_dropped_request_or_after_the_observer_is_gone() {
    let mock = Arc::new(MockTransport::new());
    let conn = setup_connection(&mock);
    let samples = watch(&conn);
    let dropped = tokio::time::timeout(Duration::from_millis(20), echo(&conn)).await;
    assert!(dropped.is_err());
    mock.queue_response(echo_answer());
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(samples.lock().unwrap().is_empty());

    conn.on_request(None);
    mock.queue_response(echo_answer());
    echo(&conn).await.unwrap();
    assert!(samples.lock().unwrap().is_empty());
    assert_eq!(Arc::strong_count(&samples), 1, "the observer is let go of");
}

/// Under any of the connection's locks, one of these calls would wait for
/// itself forever. So it runs on a thread that a failure can leave behind.
#[test]
fn the_observer_may_call_back_into_the_connection_however_a_request_ends() {
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            for ending in ["answer", "timeout", "hang-up"] {
                let mock = Arc::new(MockTransport::new());
                let conn = setup_connection(&mock);
                conn.set_response_timeout(Some(Duration::from_millis(30)));
                let calls = Arc::new(Mutex::new(0));
                let (inside, counted) = (conn.clone(), Arc::clone(&calls));
                conn.on_request(Some(Arc::new(move |_| {
                    inside.set_write_budget(1 << 20);
                    let _ = inside.outstanding_requests();
                    let _ = inside.diagnostics();
                    inside.mark_dead();
                    // Drops this very observer, and its clone with it.
                    inside.on_request(None);
                    *counted.lock().unwrap() += 1;
                })));
                match ending {
                    "answer" => mock.queue_response(echo_answer()),
                    "hang-up" => mock.close(),
                    _ => {}
                }
                let _ = echo(&conn).await;
                assert_eq!(*calls.lock().unwrap(), 1, "{ending}");
            }
        });
        done.send(()).unwrap();
    });
    finished
        .recv_timeout(Duration::from_secs(20))
        .expect("the observer deadlocked, or an assertion above failed");
}

#[tokio::test]
async fn an_observer_that_panics_is_removed_and_the_connection_goes_on() {
    let mock = Arc::new(MockTransport::new());
    let conn = setup_connection(&mock);
    let calls = Arc::new(Mutex::new(0));
    let counted = Arc::clone(&calls);
    conn.on_request(Some(Arc::new(move |_| {
        *counted.lock().unwrap() += 1;
        panic!("a bug in the consumer's code");
    })));
    for _ in 0..2 {
        mock.queue_response(echo_answer());
        echo(&conn).await.unwrap();
    }
    assert!(calls.is_poisoned() || *calls.lock().unwrap() == 1);
    assert_eq!(Arc::strong_count(&calls), 1, "it was removed");
}

/// Two requests under way, each heard by the observer that was set when it
/// started, and only then answered.
async fn answer_two(conn: &Connection, mock: &MockTransport, meanwhile: impl FnOnce()) {
    let answers = async {
        while mock.sent_count() < 2 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        meanwhile();
        mock.queue_responses(vec![echo_answer(), echo_answer()]);
    };
    let (a, b, ()) = tokio::join!(echo(conn), echo(conn), answers);
    a.unwrap();
    b.unwrap();
}

/// The panic is the old one's, so it can't cost the consumer the new one.
#[tokio::test]
async fn an_observer_that_panics_after_it_was_replaced_leaves_the_new_one() {
    let mock = Arc::new(MockTransport::new());
    let conn = setup_connection(&mock);
    conn.on_request(Some(Arc::new(|_| panic!("a bug in the consumer's code"))));
    let mut samples = Samples::default();
    answer_two(&conn, &mock, || samples = watch(&conn)).await;
    assert!(samples.lock().unwrap().is_empty());

    mock.queue_response(echo_answer());
    echo(&conn).await.unwrap();
    assert_eq!(heard(&samples), [(Command::Echo, OK)]);
}

/// Removed means it isn't called again, for what was already under way too.
#[tokio::test]
async fn an_observer_that_panicked_is_never_called_again() {
    let mock = Arc::new(MockTransport::new());
    let conn = setup_connection(&mock);
    let calls = Arc::new(AtomicU32::new(0));
    let counted = Arc::clone(&calls);
    conn.on_request(Some(Arc::new(move |_| {
        counted.fetch_add(1, Ordering::Relaxed);
        panic!("a bug in the consumer's code");
    })));
    answer_two(&conn, &mock, || ()).await;
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

struct PanicsOnDrop;

impl Drop for PanicsOnDrop {
    fn drop(&mut self) {
        panic!("a bug in the consumer's destructor");
    }
}

/// Letting go of an observer runs the consumer's code as well, on whatever
/// task had it last, and so does letting go of what it panicked with.
#[tokio::test]
async fn an_observer_that_panics_as_it_goes_harms_nobody() {
    let mock = Arc::new(MockTransport::new());
    let conn = setup_connection(&mock);
    let captured = PanicsOnDrop;
    conn.on_request(Some(Arc::new(move |_| {
        let _ = &captured;
        std::panic::panic_any(PanicsOnDrop);
    })));
    answer_two(&conn, &mock, || ()).await;

    let captured = PanicsOnDrop;
    conn.on_request(Some(Arc::new(move |_| {
        let _ = &captured;
    })));
    answer_two_more(&conn, &mock).await;
    assert!(!conn.is_disconnected());
}

/// Replaced while its last request is out, so a task of ours lets go of it.
async fn answer_two_more(conn: &Connection, mock: &MockTransport) {
    mock.clear_sent();
    answer_two(conn, mock, || conn.on_request(None)).await;
}

/// An expired session's refusal is an answer like any other, with its size.
#[tokio::test]
async fn an_expired_session_is_an_answer_with_its_own_size() {
    let mock = Arc::new(MockTransport::new());
    let conn = setup_connection(&mock);
    let samples = watch(&conn);
    let expired = build_write_error_response(NtStatus::NETWORK_SESSION_EXPIRED);
    let size = expired.len() as u64;
    mock.queue_response(expired);
    assert!(matches!(echo(&conn).await, Err(Error::SessionExpired)));
    let sample = samples.lock().unwrap()[0];
    assert_eq!(
        sample.outcome,
        RequestOutcome::Answered(NtStatus::NETWORK_SESSION_EXPIRED)
    );
    assert_eq!(sample.response_bytes, size);
}

/// The time one round trip through the mock takes, the best of many rounds.
async fn best_round_trip(conn: &Connection, mock: &MockTransport) -> f64 {
    const REQUESTS: u32 = 2_000;
    let answer = echo_answer();
    let mut best = f64::MAX;
    for _ in 0..60 {
        mock.queue_responses(vec![answer.clone(); REQUESTS as usize]);
        let start = std::time::Instant::now();
        for _ in 0..REQUESTS {
            conn.execute(Command::Echo, &EchoRequest, None)
                .await
                .unwrap();
        }
        best = best.min(start.elapsed().as_nanos() as f64 / f64::from(REQUESTS));
        mock.clear_sent();
    }
    best
}

/// Not a check, a measurement: `cargo test --release -p smb2 --lib
/// what_the_observer_costs -- --ignored --nocapture`.
#[tokio::test]
#[ignore]
async fn what_the_observer_costs() {
    let mock = Arc::new(MockTransport::new());
    let conn = setup_connection(&mock);
    for _ in 0..3 {
        println!(
            "unset: {:.0} ns per request",
            best_round_trip(&conn, &mock).await
        );
        let last = Arc::new(Mutex::new(None));
        conn.on_request(Some(Arc::new(move |sample| {
            *last.lock().unwrap() = Some(sample)
        })));
        println!(
            "set:   {:.0} ns per request",
            best_round_trip(&conn, &mock).await
        );
        conn.on_request(None);
    }
    // A round trip is microseconds and jitters by more than an observer adds,
    // so this is the part every request pays, on its own.
    const CHECKS: u32 = 50_000_000;
    let slot = Arc::new(ObserverSlot::default());
    let mut best = f64::MAX;
    for _ in 0..5 {
        let start = std::time::Instant::now();
        for _ in 0..CHECKS {
            std::hint::black_box(std::hint::black_box(&slot).start(Command::Write));
        }
        best = best.min(start.elapsed().as_nanos() as f64 / f64::from(CHECKS));
    }
    println!("the check with no observer: {best:.2} ns");
}
