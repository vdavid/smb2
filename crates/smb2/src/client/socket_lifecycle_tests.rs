//! When a connection's socket closes: as soon as the connection is finished
//! with, never "whenever the server gets around to it".
//!
//! Each test holds the server end of a real loopback socket and watches for
//! the client's FIN, because that is the only portable way to see whether the
//! client closed its file descriptor. A mock transport can't show it: the bugs
//! these pin are a transport kept alive by the crate's own tasks, and a mock
//! has no socket to leave open.
//!
//! The servers here never speak SMB. None of these tests needs a session, and
//! a connection with nothing outstanding sends nothing (the keepalive only
//! probes a connection that has work in flight), so the wire stays quiet
//! until the client closes it.
//!
//! **Every wait is bounded.** An open socket shows up as a timeout, never as
//! a hang.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::client::connection::Connection;

/// How long the client gets to close its end. Closing is immediate once
/// nothing holds the transport, so this is only slack for a loaded machine.
const CLOSE_BUDGET: Duration = Duration::from_secs(5);

/// A connected client, and the server's end of its socket.
async fn loopback() -> (Connection, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (conn, accepted) = tokio::join!(
        Connection::connect(&addr, Duration::from_secs(5)),
        listener.accept()
    );
    (conn.unwrap(), accepted.unwrap().0)
}

/// Whether the client closed its end within `budget`, read from the server's
/// side: EOF (or a reset) means the client's fd is gone.
async fn client_closed<R: AsyncReadExt + Unpin>(server: &mut R, budget: Duration) -> bool {
    let mut buf = [0u8; 64];
    match tokio::time::timeout(budget, server.read(&mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => true,
        Ok(Ok(n)) => panic!("the client sent {n} bytes nobody asked for"),
        Err(_) => false,
    }
}

/// Dropping every clone must close the socket, whatever the server does.
///
/// The receiver task used to hold a strong reference to the connection's
/// state, and only that state's `Drop` could stop the receiver task, so the
/// two kept each other alive. The socket stayed open until the server hung
/// up, and a server that never reaps idle sessions (Samba's default) never
/// does. A file manager that mounted and unmounted a share ~60 times held 78
/// such sockets, each with a keepalive timer firing once a second.
#[tokio::test]
async fn dropping_the_last_clone_closes_the_socket() {
    let (conn, mut server) = loopback().await;
    let clone = conn.clone();

    drop(conn);
    assert!(
        !client_closed(&mut server, Duration::from_millis(200)).await,
        "a clone is still alive, so the socket must stay open"
    );

    drop(clone);
    assert!(
        client_closed(&mut server, CLOSE_BUDGET).await,
        "every clone is gone, so the socket must close without waiting for the server"
    );
}

/// A server that hangs up must get the socket closed back, even while the
/// consumer keeps the dead connection around.
///
/// The receiver task noticed the hang-up and exited, but the writer task,
/// which shares the transport, stayed parked waiting for a frame that would
/// never come. The socket sat in `CLOSE_WAIT` for as long as the `Connection`
/// lived, and a consumer that keeps a dead session until its next operation
/// fails can hold it for a long time.
///
/// The server half-closes rather than closing outright, so it can still read
/// and see the client's FIN arrive.
#[tokio::test]
async fn a_server_hang_up_closes_the_socket_on_our_side_too() {
    let (conn, server) = loopback().await;
    let (mut server_read, mut server_write) = server.into_split();
    server_write.shutdown().await.unwrap();

    tokio::time::timeout(CLOSE_BUDGET, async {
        while !conn.is_disconnected() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the connection should notice the hang-up");

    assert!(
        client_closed(&mut server_read, CLOSE_BUDGET).await,
        "the connection is dead, so its socket must close while the consumer still holds it"
    );
    drop(conn);
}

/// `mark_dead` is a consumer saying "this connection is finished", so the
/// socket has to go with it, not linger until the last clone drops.
#[tokio::test]
async fn marking_a_connection_dead_closes_the_socket() {
    let (conn, mut server) = loopback().await;

    conn.mark_dead();

    assert!(conn.is_disconnected());
    assert!(
        client_closed(&mut server, CLOSE_BUDGET).await,
        "a connection marked dead must close its socket while the consumer still holds it"
    );
}

/// A request body of this many bytes.
struct Body(usize);

impl crate::pack::Pack for Body {
    fn pack(&self, cursor: &mut crate::pack::WriteCursor) {
        cursor.write_bytes(&vec![0xAB; self.0]);
    }
}

/// How many whole frames `wire` holds, reading each one's length off its
/// 4-byte transport header. A server runs a request only once it has all of it.
fn whole_frames(mut wire: &[u8]) -> usize {
    let mut whole = 0;
    while let Some((header, rest)) = wire.split_first_chunk::<4>() {
        let len = u32::from_be_bytes(*header) as usize;
        if rest.len() < len {
            break;
        }
        wire = &rest[len..];
        whole += 1;
    }
    whole
}

/// Everything else the client sent, up to the close.
async fn read_until_closed(server: &mut TcpStream, wire: &mut Vec<u8>) {
    // A reset instead of an EOF is a closed socket too.
    let _ = tokio::time::timeout(CLOSE_BUDGET, server.read_to_end(wire))
        .await
        .expect("the socket closes at once");
}

/// Declaring a connection dead ends the write the socket has no room for, and
/// closes the socket. The server gets the frames the writer had finished, and
/// never the whole of the one it was in the middle of.
///
/// The writer used to finish that frame first, which here takes forever.
///
/// How many it had finished is up to the system. Linux and macOS take only
/// what fits their buffers, so the first frame is already stuck. Windows takes
/// a whole frame of any size while its send buffer isn't full, and delivers it
/// after the close, so it takes a few frames to get one stuck there.
#[tokio::test]
async fn a_write_cut_off_by_a_dead_connection_never_reaches_the_server_whole() {
    /// More than a loopback socket buffers when nobody reads.
    const PAYLOAD: usize = 15 * 1024 * 1024;
    const REQUESTS: usize = 4;

    let (conn, mut server) = loopback().await;
    conn.set_credits(64);
    conn.set_send_timeout(None);
    let writes: Vec<_> = (0..REQUESTS)
        .map(|_| {
            let sender = conn.clone();
            tokio::spawn(async move {
                sender
                    .execute(crate::types::Command::Write, &Body(PAYLOAD), None)
                    .await
            })
        })
        .collect();
    // The writer is in the middle of a frame once the first bytes arrive, and
    // stuck there once it stops finishing them.
    let mut wire = vec![0u8; 4];
    server.read_exact(&mut wire).await.unwrap();
    let mut finished = conn.metrics().wire_bytes_sent;
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let now = conn.metrics().wire_bytes_sent;
        if now == finished {
            break;
        }
        finished = now;
    }

    conn.mark_dead();

    for write in writes {
        let outcome = tokio::time::timeout(CLOSE_BUDGET, write)
            .await
            .expect("a dead connection must not hold its caller")
            .unwrap();
        assert!(
            matches!(outcome, Err(crate::Error::Disconnected)),
            "got {outcome:?}"
        );
    }
    // Read only now: with every caller back, no more frames can count as sent.
    let frame_len = u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize;
    let sent = conn.metrics().wire_bytes_sent as usize / frame_len;
    read_until_closed(&mut server, &mut wire).await;

    assert_eq!(
        whole_frames(&wire),
        sent,
        "the server has to get the frames the writer finished, and no other"
    );
    assert!(
        sent < REQUESTS,
        "no write was cut off, so this proved nothing"
    );
    #[cfg(not(windows))]
    assert_eq!(
        sent, 0,
        "the first frame doesn't fit the socket, so the server can't have it whole"
    );
}

/// `Disconnected` doesn't mean the server never ran the request: one that went
/// out whole and wasn't answered gets it too, on every system. So nothing may
/// repeat a rename, a delete, or a create because of it.
#[tokio::test]
async fn a_request_the_server_got_whole_can_still_end_in_disconnected() {
    let (conn, mut server) = loopback().await;
    conn.set_credits(1);
    let sender = conn.clone();
    let request = tokio::spawn(async move {
        sender
            .execute(crate::types::Command::SetInfo, &Body(100), None)
            .await
    });
    tokio::time::timeout(CLOSE_BUDGET, async {
        while !matches!(conn.outstanding_requests().as_slice(), [r] if r.sent_age.is_some()) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the request goes out");

    conn.mark_dead();

    let outcome = request.await.unwrap();
    assert!(
        matches!(outcome, Err(crate::Error::Disconnected)),
        "got {outcome:?}"
    );
    let mut wire = Vec::new();
    read_until_closed(&mut server, &mut wire).await;
    assert_eq!(whole_frames(&wire), 1, "the server has all of it");
}

/// Callers that go away while the socket is in the middle of their frame, or
/// before it got there, don't tear it: the server gets every frame whole and
/// in order, and the connection goes on. `TcpTransport` writes a frame in
/// pieces, so this is what keeps another one from starting between two.
#[tokio::test]
async fn cancelled_callers_leave_every_frame_whole_and_in_order() {
    const SIZES: [usize; 4] = [15 * 1024 * 1024, 700_000, 300_000, 5_000];
    let (conn, mut server) = loopback().await;
    conn.set_credits(64);
    let mut writes = Vec::new();
    for (queued, size) in SIZES.into_iter().enumerate() {
        let sender = conn.clone();
        writes.push(tokio::spawn(async move {
            let _ = sender
                .execute(crate::types::Command::Write, &Body(size), None)
                .await;
        }));
        tokio::time::timeout(CLOSE_BUDGET, async {
            while conn.diagnostics().credits.send_queue_depth <= queued {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the frame is queued");
    }
    // Partway into the first frame, past a few pieces of it.
    let mut wire = vec![0u8; 600 * 1024];
    server.read_exact(&mut wire).await.unwrap();
    writes.iter().for_each(tokio::task::JoinHandle::abort);

    let last = conn.clone();
    let last = tokio::spawn(async move {
        let _ = last
            .execute(crate::types::Command::Echo, &Body(4), None)
            .await;
    });
    // Every body is `Body`'s fill behind a 64-byte header.
    let expected: usize = SIZES.into_iter().chain([4]).map(|size| 4 + 64 + size).sum();
    let mut rest = vec![0u8; expected - wire.len()];
    tokio::time::timeout(CLOSE_BUDGET, server.read_exact(&mut rest))
        .await
        .expect("all of it arrives")
        .unwrap();
    wire.extend(rest);

    let mut left = &wire[..];
    for size in SIZES.into_iter().chain([4]) {
        let (header, rest) = left.split_first_chunk::<4>().unwrap();
        assert_eq!(u32::from_be_bytes(*header) as usize, 64 + size);
        assert_eq!(&rest[..4], b"\xfeSMB");
        assert!(rest[64..64 + size].iter().all(|&byte| byte == 0xAB));
        left = &rest[64 + size..];
    }
    assert!(!conn.is_disconnected());
    last.abort();
}
