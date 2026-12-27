//! The small writes that keep the handle after their first frame, against the
//! mock: the rename that follows, what each failure says, and that the handle
//! never stays open or closes twice.
//!
//! The plain ones (`write_file_compound` and its exclusive twin) have their
//! frame-shape tests in `tree.rs`.

use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::client::connection::pack_message;
use crate::client::test_helpers::*;
use crate::msg::header::{ErrorResponse, Header};
use crate::transport::MockTransport;
use crate::types::TreeId;
use crate::ErrorKind;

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

/// An answer carrying only `status`.
fn refused(command: Command, status: NtStatus) -> Vec<u8> {
    let mut h = Header::new_request(command);
    h.flags.set_response();
    h.credits = 32;
    h.status = status;
    pack_message(
        &h,
        &ErrorResponse {
            error_context_count: 0,
            error_data: vec![],
        },
    )
}

/// A successful WRITE answer whose body is cut off.
fn unreadable_write() -> Vec<u8> {
    let mut answer = build_write_response(3);
    answer.truncate(Header::SIZE + 2);
    answer
}

/// The answers to CREATE + WRITE + FLUSH when all three worked, for 3 bytes.
fn written() -> Vec<u8> {
    build_compound_response_frame(&[
        build_create_response(FID, 0),
        build_write_response(3),
        build_flush_response(),
    ])
}

/// Every request in every frame sent: its command, and its body.
fn sent(mock: &MockTransport) -> Vec<Vec<(Command, Vec<u8>)>> {
    mock.sent_messages()
        .iter()
        .map(|frame| {
            let mut requests = Vec::new();
            let mut at = 0;
            loop {
                let header = Header::unpack(&mut ReadCursor::new(&frame[at..])).unwrap();
                let next = header.next_command as usize;
                let end = if next == 0 { frame.len() } else { at + next };
                requests.push((header.command, frame[at + Header::SIZE..end].to_vec()));
                if next == 0 {
                    return requests;
                }
                at = end;
            }
        })
        .collect()
}

fn commands(mock: &MockTransport) -> Vec<Vec<Command>> {
    sent(mock)
        .iter()
        .map(|frame| frame.iter().map(|(command, _)| *command).collect())
        .collect()
}

const FIRST: [Command; 3] = [Command::Create, Command::Write, Command::Flush];
const SECOND: [Command; 2] = [Command::SetInfo, Command::Close];

async fn wait_until(mut f: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !f() {
        assert!(std::time::Instant::now() < deadline, "never happened in 5s");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The outcome and the source of a failed write-then-rename.
fn failure(result: Result<u64>) -> (WriteThenRenameOutcome, Error) {
    match result {
        Err(Error::WriteThenRenameFailed { outcome, source }) => (outcome, *source),
        other => panic!("expected WriteThenRenameFailed, got {other:?}"),
    }
}

async fn write_then_rename(conn: &mut Connection) -> Result<u64> {
    tree()
        .write_file_then_rename(conn, "dir/f.tmp", "other/f", b"abc")
        .await
}

#[tokio::test]
async fn a_file_is_written_flushed_and_then_renamed_through_its_own_handle() {
    // Also with `one_frame_small_writes`: the handle has to outlive the FLUSH.
    for one_frame in [false, true] {
        let mock = Arc::new(MockTransport::new());
        let mut conn = setup_connection(&mock);
        conn.set_one_frame_small_writes(one_frame);
        mock.queue_response(written());
        mock.queue_response(build_compound_response_frame(&[
            build_set_info_response(),
            build_close_response(),
        ]));

        assert_eq!(write_then_rename(&mut conn).await.unwrap(), 3);

        // Nothing after the FLUSH in its frame, and nothing after the CLOSE.
        assert_eq!(commands(&mock), [&FIRST[..], &SECOND[..]]);
        let sent = sent(&mock);
        let create = CreateRequest::unpack(&mut ReadCursor::new(&sent[0][0].1)).unwrap();
        assert_eq!(create.name, r"dir\f.tmp");
        assert_eq!(create.create_disposition, CreateDisposition::FileCreate);
        assert_eq!(create.share_access, ShareAccess(0));
        assert!(create.desired_access.contains(FileAccessMask::DELETE));
        let rename = SetInfoRequest::unpack(&mut ReadCursor::new(&sent[1][0].1)).unwrap();
        assert_eq!(rename.file_id, FID);
        assert_eq!(rename.file_info_class, FILE_RENAME_INFORMATION);
        assert_eq!(rename.buffer[0], 0, "a taken name is never replaced");
        let name: Vec<u8> = r"other\f"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(rename.buffer[20..], name);
        let close = CloseRequest::unpack(&mut ReadCursor::new(&sent[1][1].1)).unwrap();
        assert_eq!(close.file_id, FileId::SENTINEL);
    }
}

/// The rename may only go out once the bytes are safe, and each failure
/// before it leaves no handle open.
#[tokio::test]
async fn nothing_is_renamed_unless_the_data_was_written_and_flushed() {
    let create = || build_create_response(FID, 0);
    let full = NtStatus::DISK_FULL;
    let cases = [
        (
            "a refused WRITE",
            build_write_error_response(full),
            refused(Command::Flush, full),
            ErrorKind::DiskFull,
        ),
        (
            "a refused FLUSH",
            build_write_response(3),
            refused(Command::Flush, full),
            ErrorKind::DiskFull,
        ),
        (
            "a short WRITE",
            build_write_response(2),
            build_flush_response(),
            ErrorKind::InvalidData,
        ),
        (
            "an unreadable WRITE answer",
            unreadable_write(),
            build_flush_response(),
            ErrorKind::InvalidData,
        ),
    ];
    for (what, write, flush, kind) in cases {
        let mock = Arc::new(MockTransport::new());
        let mut conn = setup_connection(&mock);
        mock.queue_response(build_compound_response_frame(&[create(), write, flush]));
        mock.queue_response(build_close_response());

        let (outcome, source) = failure(write_then_rename(&mut conn).await);

        assert_eq!(outcome, WriteThenRenameOutcome::BeforeRename, "{what}");
        assert_eq!(source.kind(), kind, "{what}: {source}");
        assert_eq!(
            commands(&mock),
            [&FIRST[..], &[Command::Close]],
            "{what}: the handle closes and nothing is renamed"
        );
    }
}

/// Both names can be taken, and they mean opposite things for the cleanup.
#[tokio::test]
async fn a_taken_name_says_which_of_the_two_it_was() {
    let taken = NtStatus::OBJECT_NAME_COLLISION;

    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    mock.queue_response(build_compound_response_frame(&[
        refused(Command::Create, taken),
        refused(Command::Write, taken),
        refused(Command::Flush, taken),
    ]));
    let (outcome, source) = failure(write_then_rename(&mut conn).await);
    assert_eq!(outcome, WriteThenRenameOutcome::BeforeRename);
    assert!(
        matches!(
            source,
            Error::Protocol {
                command: Command::Create,
                ..
            }
        ),
        "the temporary file is someone else's: {source:?}"
    );
    assert_eq!(commands(&mock), [&FIRST[..]], "no handle, so nothing more");

    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    mock.queue_response(written());
    mock.queue_response(build_compound_response_frame(&[
        refused(Command::SetInfo, taken),
        build_close_response(),
    ]));
    let error = write_then_rename(&mut conn).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AlreadyExists);
    assert_eq!(error.status(), Some(taken));
    let (outcome, _) = failure(Err(error));
    assert_eq!(outcome, WriteThenRenameOutcome::NameTaken);
    assert_eq!(commands(&mock), [&FIRST[..], &SECOND[..]]);
}

#[tokio::test]
async fn any_other_refusal_of_the_rename_closes_what_the_server_left_open() {
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    let denied = NtStatus::ACCESS_DENIED;
    mock.queue_response(written());
    mock.queue_response(build_compound_response_frame(&[
        refused(Command::SetInfo, denied),
        refused(Command::Close, denied),
    ]));
    mock.queue_response(build_close_response());

    let (outcome, source) = failure(write_then_rename(&mut conn).await);

    assert_eq!(outcome, WriteThenRenameOutcome::RenameRefused);
    assert_eq!(source.kind(), ErrorKind::AccessDenied);
    assert_eq!(
        commands(&mock),
        [&FIRST[..], &SECOND[..], &[Command::Close]]
    );
    let close = CloseRequest::unpack(&mut ReadCursor::new(&sent(&mock)[2][0].1)).unwrap();
    assert_eq!(close.file_id, FID);
}

/// The rename is done whatever became of the CLOSE.
#[tokio::test]
async fn a_refused_close_does_not_undo_a_rename() {
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    mock.queue_response(written());
    mock.queue_response(build_compound_response_frame(&[
        build_set_info_response(),
        build_close_error_response(NtStatus::UNSUCCESSFUL),
    ]));
    mock.queue_response(build_close_response());

    assert_eq!(write_then_rename(&mut conn).await.unwrap(), 3);
    assert_eq!(
        commands(&mock),
        [&FIRST[..], &SECOND[..], &[Command::Close]]
    );
}

#[tokio::test]
async fn a_connection_lost_under_the_rename_leaves_it_unanswered() {
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    mock.queue_response(written());
    let write = write_then_rename(&mut conn);
    let hang_up = async {
        wait_until(|| mock.sent_count() == 2).await;
        mock.close();
    };
    let (result, ()) = tokio::join!(write, hang_up);

    let error = result.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionLost);
    assert!(error.is_retryable());
    let (outcome, _) = failure(Err(error));
    assert_eq!(outcome, WriteThenRenameOutcome::RenameUnanswered);
}

/// An unanswered rename keeps its one CLOSE: the server may have run it, and
/// may have given the file id to a new open since.
#[tokio::test]
async fn a_rename_that_ran_out_of_time_is_unanswered_and_closes_once() {
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    conn.set_response_timeout(Some(Duration::from_millis(50)));
    mock.queue_response(written());

    let (outcome, source) = failure(write_then_rename(&mut conn).await);

    assert_eq!(outcome, WriteThenRenameOutcome::RenameUnanswered);
    assert!(matches!(source, Error::Timeout), "{source:?}");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(commands(&mock), [&FIRST[..], &SECOND[..]]);
}

/// Lost before the second frame, the rename can't have happened, and the
/// caller shouldn't have to wonder.
#[tokio::test]
async fn a_connection_lost_before_the_rename_says_it_never_went_out() {
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    let write = write_then_rename(&mut conn);
    let hang_up = async {
        wait_until(|| mock.sent_count() == 1).await;
        mock.close();
    };
    let (result, ()) = tokio::join!(write, hang_up);
    let (outcome, source) = failure(result);
    assert_eq!(outcome, WriteThenRenameOutcome::BeforeRename);
    assert_eq!(source.kind(), ErrorKind::ConnectionLost);
}

/// A first frame that spends every credit, answered with `granted`, so the
/// second frame (two credits) has to wait for more.
async fn short_of_credits(mock: &Arc<MockTransport>, granted: u16) -> Connection {
    let conn = setup_connection(mock);
    conn.set_credits(3);
    let mut answers = [
        build_create_response(FID, 0),
        build_write_response(3),
        build_flush_response(),
    ];
    for (i, answer) in answers.iter_mut().enumerate() {
        // CreditResponse, MS-SMB2 § 2.2.1.2.
        let credits = if i == 0 { granted } else { 0 };
        answer[14..16].copy_from_slice(&credits.to_le_bytes());
    }
    mock.queue_response(build_compound_response_frame(&answers));
    conn
}

#[tokio::test]
async fn a_rename_the_client_never_sent_did_not_happen_and_the_handle_closes() {
    let mock = Arc::new(MockTransport::new());
    let mut conn = short_of_credits(&mock, 1).await;
    conn.set_credit_wait_timeout(Duration::from_millis(50));

    let (outcome, source) = failure(write_then_rename(&mut conn).await);

    assert_eq!(outcome, WriteThenRenameOutcome::BeforeRename);
    assert!(
        matches!(source, Error::CreditStarvation { .. }),
        "{source:?}"
    );
    wait_until(|| commands(&mock) == [&FIRST[..], &[Command::Close]]).await;
}

/// Dropped at each await: exactly one CLOSE goes out.
#[tokio::test]
async fn a_dropped_write_then_rename_closes_its_handle_once() {
    // Before the first frame is answered.
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    let dropped =
        tokio::time::timeout(Duration::from_millis(50), write_then_rename(&mut conn)).await;
    assert!(dropped.is_err());
    mock.queue_response(written());
    wait_until(|| commands(&mock) == [&FIRST[..], &[Command::Close]]).await;

    // While the second frame waits, answered never: its own CLOSE is out.
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    mock.queue_response(written());
    let dropped =
        tokio::time::timeout(Duration::from_millis(50), write_then_rename(&mut conn)).await;
    assert!(dropped.is_err());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(commands(&mock), [&FIRST[..], &SECOND[..]]);
}
