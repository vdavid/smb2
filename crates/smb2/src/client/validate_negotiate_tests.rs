//! A connection below SMB 3.1.1 proves its NEGOTIATE with a signed
//! `FSCTL_VALIDATE_NEGOTIATE_INFO` after its first tree connect (MS-SMB2
//! § 3.2.5.5, § 3.2.5.14.12), and anything short of a matching, signed answer
//! (or a signed "not implemented") tears it down.
//!
//! Each test scripts a server on a signed 3.0.2 session: the TREE_CONNECT
//! answer (message 0), then the IOCTL answer (message 1), both signed the way
//! a server signs unless the test says otherwise.

use std::sync::Arc;

use crate::client::connection::{pack_message, Connection, NegotiatedParams};
use crate::client::test_helpers::{build_ioctl_error_response, build_tree_connect_response};
use crate::client::tree::Tree;
use crate::crypto::signing::{self, SigningAlgorithm};
use crate::error::Error;
use crate::msg::header::Header;
use crate::msg::ioctl::{
    IoctlRequest, IoctlResponse, ValidateNegotiateInfoResponse, FSCTL_VALIDATE_NEGOTIATE_INFO,
    SMB2_0_IOCTL_IS_FSCTL,
};
use crate::msg::tree_connect::ShareType;
use crate::pack::{Guid, Pack, ReadCursor, Unpack, WriteCursor};
use crate::transport::MockTransport;
use crate::types::flags::{Capabilities, SecurityMode};
use crate::types::status::NtStatus;
use crate::types::{Command, Dialect, FileId, SessionId, TreeId};
use crate::ErrorKind;

const KEY: [u8; 16] = [0x5A; 16];
const SESSION: SessionId = SessionId(0x77);
const TREE: TreeId = TreeId(9);
const SERVER_GUID: Guid = Guid {
    data1: 0x1122_3344,
    data2: 0x5566,
    data3: 0x7788,
    data4: [1, 2, 3, 4, 5, 6, 7, 8],
};
const SERVER_CAPS: Capabilities = Capabilities::new(Capabilities::DFS | Capabilities::LARGE_MTU);
const SERVER_MODE: SecurityMode = SecurityMode::new(SecurityMode::SIGNING_ENABLED);

/// What NEGOTIATE told the client, and so what a genuine answer repeats.
fn genuine() -> ValidateNegotiateInfoResponse {
    ValidateNegotiateInfoResponse {
        capabilities: SERVER_CAPS,
        guid: SERVER_GUID,
        security_mode: SERVER_MODE,
        dialect: 0x0302,
    }
}

/// A connection that negotiated `dialect` and, with `signing`, has a session
/// that signs.
fn connection(dialect: Dialect, signing: bool) -> (Arc<MockTransport>, Connection) {
    let mock = Arc::new(MockTransport::new());
    mock.enable_auto_rewrite_msg_id();
    let mut conn = Connection::from_transport(
        Box::new(mock.clone()),
        Box::new(mock.clone()),
        "test-server",
    );
    conn.set_test_params(NegotiatedParams {
        dialect,
        max_read_size: 65536,
        max_write_size: 65536,
        max_transact_size: 65536,
        server_guid: SERVER_GUID,
        signing_required: false,
        security_mode: SERVER_MODE,
        capabilities: SERVER_CAPS,
        signing_algorithm: SigningAlgorithm::AesCmac,
        cipher: None,
        compression_supported: false,
    });
    conn.set_session_id(SESSION);
    if signing {
        conn.activate_signing(KEY.to_vec(), SigningAlgorithm::AesCmac);
    }
    conn.set_credits(512);
    (mock, conn)
}

/// `frame`, as message `id` of the session, signed by the session key.
fn signed(mut frame: Vec<u8>, id: u64) -> Vec<u8> {
    frame[24..32].copy_from_slice(&id.to_le_bytes());
    frame[40..48].copy_from_slice(&SESSION.0.to_le_bytes());
    let flags = u32::from_le_bytes(frame[16..20].try_into().unwrap()) | 0x0000_0008;
    frame[16..20].copy_from_slice(&flags.to_le_bytes());
    signing::sign_message_as_server(&mut frame, &KEY, SigningAlgorithm::AesCmac, id, false)
        .unwrap();
    frame
}

fn tree_connected(id: u64) -> Vec<u8> {
    signed(build_tree_connect_response(TREE, ShareType::Disk), id)
}

/// An IOCTL answer with `status` and, on success, `answer` as its output.
fn ioctl_answer(status: NtStatus, answer: Option<ValidateNegotiateInfoResponse>) -> Vec<u8> {
    let mut h = Header::new_request(Command::Ioctl);
    h.flags.set_response();
    h.credits = 32;
    h.status = status;
    h.tree_id = Some(TREE);
    match answer {
        Some(answer) => {
            let mut out = WriteCursor::new();
            answer.pack(&mut out);
            let body = IoctlResponse {
                ctl_code: FSCTL_VALIDATE_NEGOTIATE_INFO,
                file_id: FileId::SENTINEL,
                flags: 0,
                output_data: out.into_inner(),
            };
            pack_message(&h, &body)
        }
        None => build_ioctl_error_response(status),
    }
}

/// Connect a share on `conn` and return what came back.
async fn connect(conn: &mut Connection) -> crate::Result<Tree> {
    Tree::connect(conn, "share").await
}

fn assert_refused(result: crate::Result<Tree>, conn: &Connection, what: &str) {
    match result {
        Err(e @ Error::NegotiateValidationFailed { .. }) => {
            assert_eq!(e.kind(), ErrorKind::NegotiateValidationFailed);
            assert!(!e.is_retryable());
        }
        other => panic!("{what}: expected NegotiateValidationFailed, got {other:?}"),
    }
    assert!(conn.is_disconnected(), "{what}: the connection must go");
}

/// Our own request sent back is signed with the right key, and proves nothing.
#[tokio::test]
async fn a_reflected_request_tears_the_connection_down() {
    let (mock, mut conn) = connection(Dialect::Smb3_0_2, true);
    mock.queue_response(tree_connected(0));
    let (result, ()) = tokio::join!(connect(&mut conn), async {
        while mock.sent_count() < 2 {
            tokio::task::yield_now().await;
        }
        mock.queue_response(mock.sent_message(1).unwrap());
    });
    assert_refused(result, &conn, "a reflected request");
    assert_eq!(conn.metrics().signature_failures, 1, "refused unread");
}

#[tokio::test]
async fn a_matching_answer_validates_and_is_asked_for_once() {
    let (mock, mut conn) = connection(Dialect::Smb3_0_2, true);
    mock.queue_response(tree_connected(0));
    mock.queue_response(signed(ioctl_answer(NtStatus::SUCCESS, Some(genuine())), 1));
    mock.queue_response(tree_connected(2));

    connect(&mut conn)
        .await
        .expect("a genuine answer validates");

    // The request repeats what NEGOTIATE sent, on the tree just connected.
    let sent = mock.sent_message(1).expect("the validation went out");
    let header = Header::unpack(&mut ReadCursor::new(&sent)).unwrap();
    assert_eq!(header.command, Command::Ioctl);
    assert_eq!(header.tree_id, Some(TREE));
    assert!(header.flags.is_signed(), "the request is signed");
    let request = IoctlRequest::unpack(&mut ReadCursor::new(&sent[Header::SIZE..])).unwrap();
    assert_eq!(request.ctl_code, FSCTL_VALIDATE_NEGOTIATE_INFO);
    assert_eq!(request.file_id, FileId::SENTINEL);
    assert_eq!(request.flags, SMB2_0_IOCTL_IS_FSCTL);
    assert_eq!(request.max_output_response, 24);
    let mut expected = WriteCursor::new();
    expected.write_u32_le(
        Capabilities::DFS
            | Capabilities::LEASING
            | Capabilities::LARGE_MTU
            | Capabilities::ENCRYPTION,
    );
    conn.client_guid().pack(&mut expected);
    expected.write_u16_le(SecurityMode::SIGNING_ENABLED);
    expected.write_u16_le(5);
    for d in [0x0202u16, 0x0210, 0x0300, 0x0302, 0x0311] {
        expected.write_u16_le(d);
    }
    assert_eq!(request.input_data, expected.into_inner());

    // A second share on the same connection asks nothing more.
    connect(&mut conn).await.expect("the second share connects");
    assert_eq!(
        mock.sent_count(),
        3,
        "only the second TREE_CONNECT went out"
    );
    assert!(!conn.is_disconnected());
}

#[tokio::test]
async fn an_answer_that_differs_in_any_field_drops_the_connection() {
    type Tamper = fn(&mut ValidateNegotiateInfoResponse);
    let cases: [(&str, Tamper); 4] = [
        ("dialect", |a| a.dialect = 0x0210),
        ("server GUID", |a| a.guid = Guid::ZERO),
        ("security mode", |a| {
            a.security_mode = SecurityMode::new(SecurityMode::SIGNING_REQUIRED)
        }),
        ("capabilities", |a| {
            a.capabilities = Capabilities::new(SERVER_CAPS.bits() | Capabilities::ENCRYPTION)
        }),
    ];
    for (field, tamper) in cases {
        let (mock, mut conn) = connection(Dialect::Smb3_0_2, true);
        let mut answer = genuine();
        tamper(&mut answer);
        mock.queue_response(tree_connected(0));
        mock.queue_response(signed(ioctl_answer(NtStatus::SUCCESS, Some(answer)), 1));

        let result = connect(&mut conn).await;
        if let Err(Error::NegotiateValidationFailed { reason }) = &result {
            assert!(reason.contains(field), "{field}: reason was {reason:?}");
        }
        assert_refused(result, &conn, field);
    }
}

#[tokio::test]
async fn access_denied_drops_the_connection() {
    let (mock, mut conn) = connection(Dialect::Smb3_0_2, true);
    mock.queue_response(tree_connected(0));
    mock.queue_response(signed(ioctl_answer(NtStatus::ACCESS_DENIED, None), 1));
    assert_refused(connect(&mut conn).await, &conn, "ACCESS_DENIED");
}

#[tokio::test]
async fn an_unsigned_answer_drops_the_connection_even_if_it_matches() {
    let (mock, mut conn) = connection(Dialect::Smb3_0_2, true);
    mock.queue_response(tree_connected(0));
    let mut unsigned = ioctl_answer(NtStatus::SUCCESS, Some(genuine()));
    unsigned[24..32].copy_from_slice(&1u64.to_le_bytes());
    mock.queue_response(unsigned);
    assert_refused(connect(&mut conn).await, &conn, "unsigned");
}

#[tokio::test]
async fn a_server_that_hangs_up_on_the_question_fails_the_connect() {
    let (mock, mut conn) = connection(Dialect::Smb3_0_2, true);
    mock.queue_response(tree_connected(0));
    // What Samba does when what we say we sent isn't what it received.
    mock.close();
    let result = connect(&mut conn).await;
    assert!(
        matches!(result, Err(Error::NegotiateValidationFailed { .. })),
        "got {result:?}"
    );
}

#[tokio::test]
async fn a_signed_not_implemented_is_accepted_and_remembered() {
    for status in [
        NtStatus::NOT_SUPPORTED,
        NtStatus::INVALID_DEVICE_REQUEST,
        NtStatus::FILE_CLOSED,
    ] {
        let (mock, mut conn) = connection(Dialect::Smb3_0, true);
        mock.queue_response(tree_connected(0));
        mock.queue_response(signed(ioctl_answer(status, None), 1));
        mock.queue_response(tree_connected(2));

        connect(&mut conn)
            .await
            .unwrap_or_else(|e| panic!("{status:?}: {e}"));
        connect(&mut conn).await.unwrap();
        assert_eq!(mock.sent_count(), 3, "{status:?}: asked once");
    }
}

#[tokio::test]
async fn any_other_refusal_fails_closed() {
    let (mock, mut conn) = connection(Dialect::Smb3_0_2, true);
    mock.queue_response(tree_connected(0));
    mock.queue_response(signed(ioctl_answer(NtStatus::INVALID_PARAMETER, None), 1));
    assert_refused(connect(&mut conn).await, &conn, "INVALID_PARAMETER");
}

#[tokio::test]
async fn a_2x_dialect_is_validated_too() {
    // The downgrade to 2.1 is one of the two the check exists for.
    let (mock, mut conn) = connection(Dialect::Smb2_1, true);
    mock.queue_response(tree_connected(0));
    let mut answer = genuine();
    answer.dialect = 0x0210;
    mock.queue_response(signed(ioctl_answer(NtStatus::SUCCESS, Some(answer)), 1));
    connect(&mut conn).await.expect("validates on 2.1");
    assert_eq!(mock.sent_count(), 2);
}

#[tokio::test]
async fn smb_3_1_1_sends_nothing() {
    let (mock, mut conn) = connection(Dialect::Smb3_1_1, true);
    mock.queue_response(tree_connected(0));
    connect(&mut conn).await.unwrap();
    assert_eq!(
        mock.sent_count(),
        1,
        "the preauth hash already covers 3.1.1"
    );
}

#[tokio::test]
async fn a_session_that_does_not_sign_waits_for_one_that_does() {
    let (mock, mut conn) = connection(Dialect::Smb3_0_2, false);
    let mut guest_tree = build_tree_connect_response(TREE, ShareType::Disk);
    guest_tree[24..32].copy_from_slice(&0u64.to_le_bytes());
    mock.queue_response(guest_tree);
    connect(&mut conn).await.unwrap();
    assert_eq!(
        mock.sent_count(),
        1,
        "a guest session can't sign the question"
    );

    // A signing session set up afterwards validates at its first share.
    conn.activate_signing(KEY.to_vec(), SigningAlgorithm::AesCmac);
    mock.queue_response(tree_connected(1));
    mock.queue_response(signed(ioctl_answer(NtStatus::SUCCESS, Some(genuine())), 2));
    connect(&mut conn).await.unwrap();
    assert_eq!(mock.sent_count(), 3);
}

/// On a share that asks for encryption, the validation itself goes out
/// encrypted (MS-SMB2 § 3.2.4.1.8 encrypts everything on such a tree), and an
/// encrypted answer validates: the AEAD vouches for it the way a signature
/// would. Validating first in the clear would be refused by a server that
/// enforces the share's flag, and read as a failed validation (#35).
#[tokio::test]
async fn on_an_encrypting_share_the_validation_goes_out_encrypted() {
    use crate::client::connection::EncryptionKeys;
    use crate::crypto::encryption::{self, Cipher};

    const DECRYPT: [u8; 16] = [0x3C; 16];
    let (mock, mut conn) = connection(Dialect::Smb3_0_2, true);
    let mut params = conn.params().unwrap();
    params.cipher = Some(Cipher::Aes128Ccm);
    conn.set_test_params(params);
    conn.install_encryption(
        Some(EncryptionKeys {
            cipher: Cipher::Aes128Ccm,
            encryption_key: vec![0x2B; 16],
            decryption_key: DECRYPT.to_vec(),
        }),
        false,
    );

    let tree = crate::client::test_helpers::build_encrypting_tree_connect_response(TREE);
    mock.queue_response(signed(tree, 0));
    // The server encrypts its answer with the key the client decrypts with.
    let mut answer = ioctl_answer(NtStatus::SUCCESS, Some(genuine()));
    answer[24..32].copy_from_slice(&1u64.to_le_bytes());
    answer[40..48].copy_from_slice(&SESSION.0.to_le_bytes());
    let (mut wire, ciphertext) =
        encryption::encrypt_message(&answer, &DECRYPT, Cipher::Aes128Ccm, &[7; 16], SESSION.0)
            .unwrap();
    wire.extend_from_slice(&ciphertext);

    // The mock can't pair an encrypted frame with its request, so it's queued
    // only once the request is out; queued earlier, it arrives first and is
    // dropped as unasked-for.
    let mut connecting = conn.clone();
    let task = tokio::spawn(async move { connect(&mut connecting).await });
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while mock.sent_count() < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the validation never went out"
        );
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    mock.queue_response(wire);
    let tree = task.await.unwrap().expect("the share connects");

    assert!(tree.encrypt_data);
    assert!(conn.should_encrypt());
    let validation = mock.sent_message(1).expect("the validation went out");
    assert_eq!(&validation[..4], b"\xFDSMB", "encrypted on the wire");
    assert!(!conn.is_disconnected());
}

/// Bring `conn` back the way a reconnect does, on a session that signs like
/// the first one, and return its server.
async fn revive(conn: &Connection) -> Arc<MockTransport> {
    use crate::client::connection::SessionReviver;
    use crate::transport::{TransportReceive, TransportSend};

    struct Reviver {
        params: NegotiatedParams,
        mock: Arc<MockTransport>,
    }

    #[async_trait::async_trait]
    impl SessionReviver for Reviver {
        async fn dial(&self) -> crate::Result<(Box<dyn TransportSend>, Box<dyn TransportReceive>)> {
            Ok((
                Box::new(Arc::clone(&self.mock)),
                Box::new(Arc::clone(&self.mock)),
            ))
        }

        async fn reauthenticate(&self, conn: &mut Connection) -> crate::Result<()> {
            conn.set_test_params(self.params.clone());
            conn.set_session_id(SESSION);
            conn.activate_signing(KEY.to_vec(), SigningAlgorithm::AesCmac);
            conn.set_credits(512);
            Ok(())
        }
    }

    let mock = Arc::new(MockTransport::new());
    mock.enable_auto_rewrite_msg_id();
    conn.set_reviver(Some(Arc::new(Reviver {
        params: conn.params().unwrap(),
        mock: Arc::clone(&mock),
    })));
    conn.mark_dead();
    conn.reconnect_if_needed().await.expect("the revival");
    mock
}

/// Another task can give up on the connection while validation waits for the
/// answer. That is a lost connection, not a server that failed to confirm the
/// negotiation, and it must stay retryable.
#[tokio::test]
async fn a_connection_marked_dead_during_validation_is_not_a_tampered_negotiation() {
    let (mock, conn) = connection(Dialect::Smb3_0_2, true);
    mock.queue_response(tree_connected(0));
    let mut first = conn.clone();
    let mut connecting = Box::pin(connect(&mut first));
    while mock.sent_count() < 2 {
        assert!(futures_util::poll!(connecting.as_mut()).is_pending());
        tokio::task::yield_now().await;
    }

    conn.mark_dead();
    let result = connecting.await;

    assert!(
        matches!(result, Err(Error::Disconnected)),
        "expected a lost connection, got {result:?}"
    );
}

/// Hanging up is how Samba answers a rewritten NEGOTIATE, and everyone else on
/// the connection hears it too: they mark it dead and reconnect, often before
/// the validating caller gets its turn. ❌ That mustn't turn the server's
/// verdict into a lost connection worth another try.
#[tokio::test]
async fn a_hang_up_stays_a_failed_validation_whoever_reacts_to_it_first() {
    for what in ["marked dead", "marked dead and reconnected"] {
        let (mock, conn) = connection(Dialect::Smb3_0_2, true);
        mock.queue_response(tree_connected(0));
        let mut first = conn.clone();
        let mut connecting = Box::pin(connect(&mut first));
        while mock.sent_count() < 2 {
            assert!(futures_util::poll!(connecting.as_mut()).is_pending());
            tokio::task::yield_now().await;
        }

        mock.close();
        while !conn.is_disconnected() {
            tokio::task::yield_now().await;
        }
        if what == "marked dead" {
            conn.mark_dead();
        } else {
            revive(&conn).await;
        }
        let result = connecting.await;

        assert!(
            matches!(result, Err(Error::NegotiateValidationFailed { .. })),
            "{what}: got {result:?}"
        );
        assert_eq!(
            conn.is_disconnected(),
            what == "marked dead",
            "{what}: a verdict on the old socket leaves the new one alone"
        );
    }
}

/// Two shares connecting at once both ask. The one whose answer doesn't match
/// takes the connection down, and the other hears of it as a lost connection,
/// which it isn't.
#[tokio::test]
async fn a_failed_validation_fails_the_ones_beside_it_too() {
    let (mock, conn) = connection(Dialect::Smb3_0_2, true);
    mock.queue_response(tree_connected(0));
    mock.queue_response(tree_connected(1));
    let (mut one, mut two) = (conn.clone(), conn.clone());
    let mut one = Box::pin(connect(&mut one));
    let mut two = Box::pin(connect(&mut two));
    while mock.sent_count() < 4 {
        assert!(futures_util::poll!(one.as_mut()).is_pending());
        assert!(futures_util::poll!(two.as_mut()).is_pending());
        tokio::task::yield_now().await;
    }

    let mut tampered = genuine();
    tampered.dialect = 0x0210;
    mock.queue_response(signed(ioctl_answer(NtStatus::SUCCESS, Some(tampered)), 2));
    let (one, two) = tokio::join!(one, two);

    assert_refused(one, &conn, "the one that was answered");
    assert_refused(two, &conn, "the one beside it");
}

/// Our own send timeout ends the socket as much as `mark_dead` does: the
/// question was still waiting behind a frame the socket never took, so the
/// server hasn't refused anything.
#[tokio::test(start_paused = true)]
async fn a_send_timeout_during_validation_is_not_a_tampered_negotiation() {
    use crate::transport::TransportSend;

    /// Takes the first frame, then nothing more.
    struct TakesOneFrame(Arc<MockTransport>);

    #[async_trait::async_trait]
    impl TransportSend for TakesOneFrame {
        async fn send(&self, data: &[u8]) -> crate::Result<()> {
            if self.0.sent_count() > 0 {
                std::future::pending::<()>().await;
            }
            self.0.send(data).await
        }
    }

    let mock = Arc::new(MockTransport::new());
    mock.enable_auto_rewrite_msg_id();
    let (_, template) = connection(Dialect::Smb3_0_2, true);
    let mut conn = Connection::from_transport(
        Box::new(TakesOneFrame(mock.clone())),
        Box::new(mock.clone()),
        "test-server",
    );
    conn.set_test_params(template.params().unwrap());
    conn.set_session_id(SESSION);
    conn.activate_signing(KEY.to_vec(), SigningAlgorithm::AesCmac);
    conn.set_credits(512);

    let mut first = conn.clone();
    let connecting = tokio::spawn(async move { connect(&mut first).await });
    while mock.sent_count() < 1 {
        tokio::task::yield_now().await;
    }
    // Somebody else's frame gets stuck first, and the validation queues up
    // behind it.
    let other = conn.clone();
    let stuck = tokio::spawn(async move {
        other
            .execute(Command::Echo, &crate::msg::echo::EchoRequest, None)
            .await
    });
    while conn.outstanding_requests().len() < 2 {
        tokio::task::yield_now().await;
    }
    mock.queue_response(tree_connected(0));

    let stuck = stuck.await.unwrap();
    assert!(
        matches!(stuck, Err(Error::SendTimeout { .. })),
        "got {stuck:?}"
    );
    let result = connecting.await.unwrap();
    assert!(
        matches!(result, Err(Error::Disconnected)),
        "expected a lost connection, got {result:?}"
    );
}

/// What a validation learned is about the socket it ran on. When a reconnect
/// gets there before the caller hears the answer, that answer must neither
/// vouch for the new negotiation nor bring the new connection down.
#[tokio::test]
async fn an_answer_heard_after_a_reconnect_says_nothing_about_the_new_connection() {
    let mut tampered = genuine();
    tampered.dialect = 0x0210;
    let answers = [
        ("a match", Some(genuine())),
        ("a mismatch", Some(tampered)),
        ("a lost connection", None),
    ];
    for (what, answer) in answers {
        let (mock, mut conn) = connection(Dialect::Smb3_0_2, true);
        mock.queue_response(tree_connected(0));
        let mut first = conn.clone();
        let mut connecting = Box::pin(connect(&mut first));
        while mock.sent_count() < 2 {
            assert!(futures_util::poll!(connecting.as_mut()).is_pending());
            tokio::task::yield_now().await;
        }
        // The answer lands, and the reconnect comes before the caller's turn.
        if let Some(answer) = answer {
            // The caller waits for the write to be acknowledged first.
            tokio::task::yield_now().await;
            assert!(futures_util::poll!(connecting.as_mut()).is_pending());
            mock.queue_response(signed(ioctl_answer(NtStatus::SUCCESS, Some(answer)), 1));
            while !conn.outstanding_requests().is_empty() {
                tokio::task::yield_now().await;
            }
        }
        let revived = revive(&conn).await;
        let result = connecting.await;

        assert!(
            !conn.is_disconnected(),
            "{what}: the new connection is fine"
        );
        match (what, result) {
            ("a mismatch", Err(Error::NegotiateValidationFailed { .. })) => {}
            // Whoever reconnected closed that socket, not a server that found
            // a mismatch: worth another try, and no alarm.
            ("a lost connection", Err(e)) => assert!(e.is_retryable(), "{what}: got {e:?}"),
            ("a match", _) => {}
            (_, result) => panic!("{what}: got {result:?}"),
        }

        // The new connection still has its own negotiation to prove.
        revived.queue_response(tree_connected(0));
        revived.queue_response(signed(ioctl_answer(NtStatus::SUCCESS, Some(genuine())), 1));
        tokio::time::timeout(std::time::Duration::from_secs(5), connect(&mut conn))
            .await
            .unwrap_or_else(|_| panic!("{what}: the new session never answered"))
            .expect("the new session connects");
        assert_eq!(revived.sent_count(), 2, "{what}: it has to ask again");
    }
}
