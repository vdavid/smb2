//! The small writes that keep the handle after their first frame, against the
//! mock: the rename that follows, what each failure says, and that the handle
//! never stays open or closes twice.
//!
//! The plain ones (`write_file_compound` and its exclusive twin) have their
//! frame-shape tests in `tree.rs`.

use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::client::connection::{pack_message, EncryptionKeys};
use crate::client::test_helpers::*;
use crate::client::tree::FILE_DISPOSITION_INFORMATION;
use crate::crypto::encryption::Cipher;
use crate::error::Leftover;
use crate::msg::create::CreateAction;
use crate::msg::header::{ErrorResponse, Header};
use crate::transport::{MockTransport, TransportSend};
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

/// The answer to a CREATE that made a new file.
fn created() -> Vec<u8> {
    build_create_response_with_action(FID, 0, CreateAction::FileCreated)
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
    build_compound_response_frame(&[created(), build_write_response(3), build_flush_response()])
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

/// Windows refuses a rename buffer under 24 bytes, so a one-character name at
/// the share's root is padded, and its length says so.
#[tokio::test]
async fn a_final_name_of_one_character_is_padded() {
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    mock.queue_response(written());
    mock.queue_response(removal(build_set_info_response(), build_close_response()));

    tree()
        .write_file_then_rename(&mut conn, "tmp", "x", b"abc")
        .await
        .unwrap();

    let sent = sent(&mock);
    let rename = SetInfoRequest::unpack(&mut ReadCursor::new(&sent[1][0].1)).unwrap();
    assert_eq!(rename.buffer.len(), 24);
    assert_eq!(rename.buffer[16..], [2, 0, 0, 0, b'x', 0, 0, 0]);
}

/// The rename may only go out once the bytes are safe: what follows a failure
/// is the removal.
#[tokio::test]
async fn nothing_is_renamed_unless_the_data_was_written_and_flushed() {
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
        mock.queue_response(build_compound_response_frame(&[created(), write, flush]));
        mock.queue_response(removal(build_set_info_response(), build_close_response()));

        let (outcome, source) = failure(write_then_rename(&mut conn).await);

        assert_eq!(outcome, WriteThenRenameOutcome::BeforeRename, "{what}");
        let info = &sent(&mock)[1][0].1;
        let info = SetInfoRequest::unpack(&mut ReadCursor::new(info)).unwrap();
        assert_eq!(info.file_info_class, FILE_DISPOSITION_INFORMATION, "{what}");
        assert_eq!(source.kind(), kind, "{what}: {source}");
        assert_eq!(
            commands(&mock),
            [&FIRST[..], &SECOND[..]],
            "{what}: the file is removed, so nothing is renamed"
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
    let mut answers = [created(), build_write_response(3), build_flush_response()];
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

// ── What a failed small write leaves behind ───────────────────────────

/// The two calls: the one that may replace a file, and the one that can't.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Call {
    Replacing,
    Exclusive,
}

impl Call {
    async fn run(self, conn: &mut Connection) -> Result<u64> {
        match self {
            Call::Replacing => tree().write_file_compound(conn, "f", b"abc").await,
            Call::Exclusive => {
                tree()
                    .write_file_compound_exclusive(conn, "f", b"abc")
                    .await
            }
        }
    }
}

fn leftover(result: Result<u64>) -> (Leftover, Error) {
    match result {
        Err(Error::CompoundWriteFailed { leftover, source }) => (leftover, *source),
        other => panic!("expected CompoundWriteFailed, got {other:?}"),
    }
}

/// The answers to CREATE + WRITE + FLUSH when the disk was full.
fn disk_full() -> Vec<u8> {
    build_compound_response_frame(&[
        created(),
        build_write_error_response(NtStatus::DISK_FULL),
        refused(Command::Flush, NtStatus::DISK_FULL),
    ])
}

/// SET_INFO + CLOSE, answered.
fn removal(set_info: Vec<u8>, close: Vec<u8>) -> Vec<u8> {
    build_compound_response_frame(&[set_info, close])
}

fn asked_for_delete(mock: &MockTransport, frame: usize) -> bool {
    CreateRequest::unpack(&mut ReadCursor::new(&sent(mock)[frame][0].1))
        .unwrap()
        .desired_access
        .contains(FileAccessMask::DELETE)
}

/// Every way to fail after the CREATE: a file only this call can have made
/// goes, through its handle, and one it may have replaced stays.
#[tokio::test]
async fn a_failed_write_removes_only_a_file_it_must_have_created() {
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
        for call in [Call::Replacing, Call::Exclusive] {
            let mock = Arc::new(MockTransport::new());
            let mut conn = setup_connection(&mock);
            mock.queue_response(build_compound_response_frame(&[
                created(),
                write.clone(),
                flush.clone(),
            ]));
            mock.queue_response(match call {
                Call::Replacing => build_close_response(),
                Call::Exclusive => removal(build_set_info_response(), build_close_response()),
            });

            let error = call.run(&mut conn).await.unwrap_err();

            assert_eq!(error.kind(), kind, "{what}, {call:?}: {error}");
            assert_eq!(asked_for_delete(&mock, 0), call == Call::Exclusive);
            let source = match call {
                // Nothing to say about the file: it stays, always. So the
                // error is the plain one that a big write gets too.
                Call::Replacing => {
                    assert_eq!(commands(&mock), [&FIRST[..], &[Command::Close]], "{what}");
                    error
                }
                Call::Exclusive => {
                    let (left, source) = leftover(Err(error));
                    assert_eq!(left, Leftover::Removed, "{what}");
                    assert_eq!(commands(&mock), [&FIRST[..], &SECOND[..]], "{what}");
                    let sent = sent(&mock);
                    let set = SetInfoRequest::unpack(&mut ReadCursor::new(&sent[1][0].1)).unwrap();
                    assert_eq!(set.file_id, FID);
                    assert_eq!(set.file_info_class, FILE_DISPOSITION_INFORMATION);
                    assert_eq!(set.buffer, [1]);
                    source
                }
            };
            let short = matches!(
                source,
                Error::ShortWrite {
                    written: 2,
                    sent: 3
                }
            );
            assert_eq!(short, what == "a short WRITE", "{call:?}: {source:?}");
            assert!(
                !matches!(source, Error::CompoundWriteFailed { .. }),
                "{what}, {call:?}: {source:?}"
            );
        }
    }
}

/// `FileCreate` can't open a file that was there, but a server that says it
/// did gets no delete: its word is enough to leave a file alone.
#[tokio::test]
async fn a_file_the_server_says_it_found_there_is_never_removed() {
    for action in [
        CreateAction::FileOpened,
        CreateAction::FileOverwritten,
        CreateAction::FileSuperseded,
    ] {
        for renaming in [false, true] {
            let mock = Arc::new(MockTransport::new());
            let mut conn = setup_connection(&mock);
            mock.queue_response(build_compound_response_frame(&[
                build_create_response_with_action(FID, 0, action),
                build_write_error_response(NtStatus::DISK_FULL),
                refused(Command::Flush, NtStatus::DISK_FULL),
            ]));
            mock.queue_response(build_close_response());

            let result = if renaming {
                Err(failure(write_then_rename(&mut conn).await).1)
            } else {
                Call::Exclusive.run(&mut conn).await
            };

            // ❌ Not `Kept`: a caller may delete that by name.
            assert_eq!(leftover(result).0, Leftover::Unknown, "{action:?}");
            assert_eq!(commands(&mock), [&FIRST[..], &[Command::Close]]);
        }
    }
}

#[tokio::test]
async fn a_refused_removal_says_what_it_knows_and_closes_the_handle() {
    let denied = NtStatus::ACCESS_DENIED;
    for (what, answer, left, closes_again) in [
        (
            "a refused SET_INFO that took the CLOSE down",
            removal(
                refused(Command::SetInfo, denied),
                build_close_error_response(denied),
            ),
            Leftover::Kept,
            true,
        ),
        (
            "a refused SET_INFO",
            removal(refused(Command::SetInfo, denied), build_close_response()),
            Leftover::Kept,
            false,
        ),
        // The server had taken the delete. A QNAP with its recycle bin on can
        // answer this and keep the file, and nothing says the next one does.
        (
            "a refused CLOSE",
            removal(
                build_set_info_response(),
                build_close_error_response(NtStatus::UNSUCCESSFUL),
            ),
            Leftover::Unknown,
            true,
        ),
    ] {
        let mock = Arc::new(MockTransport::new());
        let mut conn = setup_connection(&mock);
        mock.queue_response(disk_full());
        mock.queue_response(answer);
        mock.queue_response(build_close_response());

        let error = Call::Exclusive.run(&mut conn).await.unwrap_err();

        assert_eq!(error.status(), Some(NtStatus::DISK_FULL), "{what}");
        assert_eq!(leftover(Err(error)).0, left, "{what}");
        let mut expected = vec![FIRST.to_vec(), SECOND.to_vec()];
        if closes_again {
            expected.push(vec![Command::Close]);
        }
        assert_eq!(commands(&mock), expected, "{what}");
    }
}

/// A folder may let people add files and not delete them, and a small write
/// that worked there has to go on working.
#[tokio::test]
async fn a_folder_that_refuses_delete_access_still_takes_a_new_file() {
    let denied = build_compound_response_frame(&[
        build_create_error_response(NtStatus::ACCESS_DENIED),
        build_write_error_response(NtStatus::ACCESS_DENIED),
        refused(Command::Flush, NtStatus::ACCESS_DENIED),
    ]);

    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    mock.queue_response(denied.clone());
    mock.queue_response(written());
    mock.queue_response(build_close_response());
    assert_eq!(Call::Exclusive.run(&mut conn).await.unwrap(), 3);
    assert_eq!(commands(&mock), [&FIRST[..], &FIRST[..], &[Command::Close]]);
    assert!(asked_for_delete(&mock, 0));
    assert!(!asked_for_delete(&mock, 1));

    // Then there's no right to remove what a failure leaves.
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    mock.queue_response(denied.clone());
    mock.queue_response(disk_full());
    mock.queue_response(build_close_response());
    let (left, source) = leftover(Call::Exclusive.run(&mut conn).await);
    assert_eq!(left, Leftover::Kept);
    assert_eq!(source.kind(), ErrorKind::DiskFull);
    assert_eq!(commands(&mock), [&FIRST[..], &FIRST[..], &[Command::Close]]);

    // No right to write there at all: asked twice, never a third time.
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    mock.queue_response(denied.clone());
    mock.queue_response(denied);
    let error = Call::Exclusive.run(&mut conn).await.unwrap_err();
    assert!(
        matches!(
            error,
            Error::Protocol {
                status: NtStatus::ACCESS_DENIED,
                command: Command::Create,
            }
        ),
        "{error:?}"
    );
    assert_eq!(commands(&mock), [&FIRST[..], &FIRST[..]]);
}

/// The chain's own CLOSE can beat the failure. There's no handle left to
/// delete through then, and a delete by name could take someone else's file.
#[tokio::test]
async fn a_handle_the_one_frame_write_already_closed_deletes_nothing() {
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    conn.set_one_frame_small_writes(true);
    mock.queue_response(build_compound_response_frame(&[
        created(),
        build_write_response(2),
        build_flush_response(),
        build_close_response(),
    ]));

    assert_eq!(
        leftover(Call::Exclusive.run(&mut conn).await).0,
        Leftover::Kept
    );
    assert_eq!(mock.sent_count(), 1);
}

/// A refused CLOSE can still have let go of the handle, and then the file id
/// may already be another open's. Good enough for one more CLOSE, never for a
/// delete.
#[tokio::test]
async fn a_handle_whose_close_was_refused_is_never_deleted_through() {
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    conn.set_one_frame_small_writes(true);
    let full = NtStatus::DISK_FULL;
    mock.queue_response(build_compound_response_frame(&[
        created(),
        build_write_error_response(full),
        refused(Command::Flush, full),
        build_close_error_response(full),
    ]));
    mock.queue_response(build_close_response());

    let (left, _) = leftover(Call::Exclusive.run(&mut conn).await);

    assert_eq!(left, Leftover::Kept);
    let first = [&FIRST[..], &[Command::Close]].concat();
    assert_eq!(commands(&mock), [&first[..], &[Command::Close]]);
}

/// Nobody knows then whether the file is there, and why the write failed is
/// still worth hearing: the lost connection shows up at the next call.
#[tokio::test]
async fn an_unanswered_removal_is_unknown_and_keeps_the_reason() {
    // Out of time, on a connection that goes on.
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    conn.set_response_timeout(Some(Duration::from_millis(50)));
    mock.queue_response(disk_full());
    let (left, source) = leftover(Call::Exclusive.run(&mut conn).await);
    assert_eq!(left, Leftover::Unknown);
    assert_eq!(source.kind(), ErrorKind::DiskFull);

    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    mock.queue_response(disk_full());
    let write = Call::Exclusive.run(&mut conn);
    let hang_up = async {
        wait_until(|| mock.sent_count() == 2).await;
        mock.close();
    };
    let (result, ()) = tokio::join!(write, hang_up);
    let (left, source) = leftover(result);
    assert_eq!(left, Leftover::Unknown);
    assert_eq!(source.kind(), ErrorKind::DiskFull);
}

/// How the second frame's send goes wrong.
#[derive(Clone, Copy, Debug, PartialEq)]
enum BadSend {
    /// The socket takes no more bytes.
    Stuck,
    /// The socket is gone.
    Broken,
}

/// Sends the first frame, and then never a whole one again.
struct SecondSendFails(Arc<MockTransport>, BadSend);

#[async_trait::async_trait]
impl TransportSend for SecondSendFails {
    async fn send(&self, data: &[u8]) -> Result<()> {
        match self.1 {
            _ if self.0.sent_count() == 0 => self.0.send(data).await,
            BadSend::Stuck => std::future::pending().await,
            BadSend::Broken => Err(Error::Io(std::io::ErrorKind::BrokenPipe.into())),
        }
    }
}

/// The server never had the whole frame, so it can't have run any of it.
#[tokio::test]
async fn a_second_frame_that_never_got_out_whole_changed_nothing() {
    for bad in [BadSend::Stuck, BadSend::Broken] {
        for first in [written(), disk_full()] {
            let mock = Arc::new(MockTransport::new());
            mock.enable_auto_rewrite_msg_id();
            let mut conn = Connection::from_transport(
                Box::new(SecondSendFails(Arc::clone(&mock), bad)),
                Box::new(Arc::clone(&mock)),
                "test-server",
            );
            conn.set_session_id(crate::types::SessionId(0x1234));
            conn.set_credits(64);
            conn.set_send_timeout(Some(Duration::from_millis(50)));
            mock.queue_response(first.clone());

            let (outcome, source) = failure(write_then_rename(&mut conn).await);

            assert_eq!(outcome, WriteThenRenameOutcome::BeforeRename, "{bad:?}");
            if first == written() {
                assert_eq!(
                    matches!(source, Error::SendTimeout { .. }),
                    bad == BadSend::Stuck,
                    "{source:?}"
                );
                assert_eq!(
                    matches!(source, Error::SendFailed { .. }),
                    bad == BadSend::Broken,
                    "{source:?}"
                );
            } else {
                let (left, source) = leftover(Err(source));
                assert_eq!(left, Leftover::Kept, "{bad:?}");
                assert_eq!(source.kind(), ErrorKind::DiskFull);
            }
        }
    }
}

/// Dropped while the removal waits for credits, it hasn't gone out, so the
/// handle still needs its CLOSE. Dropped after, the CLOSE is in that frame.
#[tokio::test]
async fn a_write_dropped_during_its_removal_leaves_no_handle_open() {
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    mock.queue_response(disk_full());
    let dropped =
        tokio::time::timeout(Duration::from_millis(50), Call::Exclusive.run(&mut conn)).await;
    assert!(dropped.is_err());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(commands(&mock), [&FIRST[..], &SECOND[..]]);

    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    conn.set_credits(4);
    let mut answers = [
        created(),
        build_write_error_response(NtStatus::DISK_FULL),
        refused(Command::Flush, NtStatus::DISK_FULL),
    ];
    for (answer, credits) in answers.iter_mut().zip([1u16, 0, 0]) {
        answer[14..16].copy_from_slice(&credits.to_le_bytes());
    }
    let other = conn.clone();
    let answer = async {
        wait_until(|| mock.sent_count() == 1).await;
        // Takes the last credit and is never answered, so the removal's two
        // credits are worth waiting for once the first frame brings one back.
        let flush = FlushRequest { file_id: FID };
        let _unanswered = other
            .dispatch(Command::Flush, &flush, Some(TreeId(10)))
            .await
            .unwrap();
        mock.queue_response(build_compound_response_frame(&answers));
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    tokio::select! {
        result = Call::Exclusive.run(&mut conn) => panic!("it had to wait: {result:?}"),
        () = answer => {}
    }
    wait_until(|| commands(&mock) == [&FIRST[..], &[Command::Flush], &[Command::Close]]).await;
}

/// The same frame, the same cleanup: a temporary file that failed goes too.
#[tokio::test]
async fn a_failed_temporary_file_is_removed_as_well() {
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    mock.queue_response(disk_full());
    mock.queue_response(removal(build_set_info_response(), build_close_response()));

    let (outcome, source) = failure(write_then_rename(&mut conn).await);

    assert_eq!(outcome, WriteThenRenameOutcome::BeforeRename);
    let (left, source) = leftover(Err(source));
    assert_eq!(left, Leftover::Removed);
    assert_eq!(source.kind(), ErrorKind::DiskFull);
}

// ── How big one frame gets ────────────────────────────────────────────

/// Every write that goes by `compound_write_limit`, on `name`.
#[derive(Clone, Copy, Debug)]
enum Write {
    Plain,
    Exclusive,
    ThenRename,
    Stream,
}

/// The first frame `write` puts on the wire for `len` bytes.
async fn first_frame(
    write: Write,
    (max_write, encrypted, one_frame): (u32, bool, bool),
    name: &str,
    len: u64,
) -> Vec<u8> {
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    let mut params = conn.params().unwrap();
    params.max_write_size = max_write;
    conn.set_test_params(params);
    conn.set_one_frame_small_writes(one_frame);
    if encrypted {
        let keys = EncryptionKeys {
            encryption_key: vec![1; 16],
            decryption_key: vec![2; 16],
            cipher: Cipher::Aes128Gcm,
        };
        conn.install_encryption(Some(keys), true);
    }
    let (name, data) = (name.to_string(), vec![0u8; len as usize]);
    let task = tokio::spawn(async move {
        let (tree, conn) = (tree(), &mut conn);
        match write {
            Write::Plain => drop(tree.write_file(conn, &name, &data).await),
            Write::Exclusive => {
                drop(tree.write_file_compound_exclusive(conn, &name, &data).await);
            }
            Write::ThenRename => {
                drop(tree.write_file_then_rename(conn, &name, "f", &data).await);
            }
            // The stream's name is part of the longest name.
            Write::Stream => {
                let name = name.strip_suffix(":s").unwrap_or(&name);
                drop(tree.write_stream_unprobed(conn, name, "s", &data).await);
            }
        }
    });
    wait_until(|| mock.sent_count() > 0).await;
    task.abort();
    mock.sent_message(0).unwrap()
}

/// A Windows server drops the connection on a frame a little bigger than its
/// MaxWriteSize, whatever the WRITE in it carries (Windows 10, 2026-12-27:
/// 8 MiB + 304 bytes went through, 8 MiB + 312 didn't). So the limit is for
/// the frame, not for the data.
#[tokio::test]
async fn a_frame_at_the_compound_write_limit_fits_the_servers_max_write() {
    for (max_write, longest) in [(65536u32, 8192), (1 << 20, 32767), (8 << 20, 32767)] {
        let long = format!("{}:s", "n".repeat(longest - 2));
        for (encrypted, one_frame) in [(false, false), (true, false), (false, true), (true, true)] {
            let server = (max_write, encrypted, one_frame);
            let mock = Arc::new(MockTransport::new());
            let mut conn = setup_connection(&mock);
            let mut params = conn.params().unwrap();
            params.max_write_size = max_write;
            conn.set_test_params(params);
            conn.set_one_frame_small_writes(one_frame);
            let limit = conn.compound_write_limit();
            assert!(limit >= u64::from(max_write) / 2, "still worth it");

            for name in ["e", &long] {
                for write in [
                    Write::Plain,
                    Write::Exclusive,
                    Write::ThenRename,
                    Write::Stream,
                ] {
                    let what = format!("{write:?} {server:?}, a name of {}", name.len());
                    let frame = first_frame(write, server, name, limit).await;
                    assert!(frame.len() as u64 > limit, "{what}: one frame has it all");
                    assert!(
                        frame.len() <= max_write as usize,
                        "{what}: the frame is {} bytes",
                        frame.len()
                    );
                }
                // Past it, the pipelined path opens the file on its own.
                for write in [Write::Plain, Write::Stream] {
                    for len in [limit + 1, u64::from(max_write)] {
                        let frame = first_frame(write, server, name, len).await;
                        assert!(
                            (frame.len() as u64) < limit,
                            "{write:?} {server:?}, {len} bytes: only a CREATE"
                        );
                    }
                }
            }
        }
    }
}
