//! `security.rs` against known bytes, the mock, and generated descriptors.

use std::sync::Arc;

use proptest::prelude::*;

use super::*;
use crate::client::connection::pack_message;
use crate::client::test_helpers::{
    build_close_response, build_compound_response_frame, build_create_error_response,
    build_create_response, build_query_info_error_response, build_query_info_response,
    build_set_info_response, setup_connection,
};
use crate::msg::header::{ErrorResponse, Header};
use crate::transport::MockTransport;
use crate::types::TreeId;
use crate::ErrorKind;

const ALLOW: u8 = ACCESS_ALLOWED_ACE;
const DENY: u8 = ACCESS_DENIED_ACE;
const FULL: u32 = 0x001F_01FF;
const READ: u32 = 0x0012_0089;

/// `S-1-5-21-1-2-3-<rid>`.
fn sid(rid: u32) -> Vec<u8> {
    let mut out = vec![1, 5, 0, 0, 0, 0, 0, 5];
    for part in [21, 1, 2, 3, rid] {
        out.extend_from_slice(&u32::to_le_bytes(part));
    }
    out
}

fn ace_of(kind: u8, flags: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, flags];
    out.extend_from_slice(&((ACE_HEADER + body.len()) as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}

fn ace(kind: u8, flags: u8, mask: u32, rid: u32) -> Vec<u8> {
    ace_of(kind, flags, &[&mask.to_le_bytes()[..], &sid(rid)].concat())
}

fn acl(aces: &[Vec<u8>]) -> Vec<u8> {
    let body = aces.concat();
    let mut out = vec![2, 0];
    out.extend_from_slice(&((ACL_HEADER + body.len()) as u16).to_le_bytes());
    out.extend_from_slice(&(aces.len() as u16).to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&body);
    out
}

/// Owner 1000, group 1001, then `acl`, the order Samba writes them in.
fn descriptor(control: u16, acl: Option<&[u8]>) -> Vec<u8> {
    let (owner, group) = (sid(1000), sid(1001));
    let group_at = DESCRIPTOR_HEADER + owner.len();
    let dacl_at = acl.map_or(0, |_| group_at + group.len());
    let mut out = vec![1, 0];
    out.extend_from_slice(&(control | SELF_RELATIVE).to_le_bytes());
    for at in [DESCRIPTOR_HEADER, group_at, 0, dacl_at] {
        out.extend_from_slice(&(at as u32).to_le_bytes());
    }
    out.extend_from_slice(&owner);
    out.extend_from_slice(&group);
    out.extend_from_slice(acl.unwrap_or_default());
    out
}

fn parsed(control: u16, aces: &[Vec<u8>]) -> SecurityDescriptor {
    let bytes = descriptor(control | DACL_PRESENT, Some(&acl(aces)));
    SecurityDescriptor::from_bytes(bytes).unwrap()
}

fn control_of(wire: &[u8]) -> u16 {
    u16::from_le_bytes([wire[2], wire[3]])
}

// ── Parsing ──────────────────────────────────────────────────────────

#[test]
fn known_bytes_from_the_spec_layout_parse() {
    // Everyone (S-1-1-0) may read, inherited; owned by SYSTEM (S-1-5-18).
    // Written out by hand from MS-DTYP § 2.4.6, § 2.4.5, and § 2.4.4.2, with
    // the DACL before the owner, the way Windows orders them.
    let bytes: Vec<u8> = vec![
        0x01, 0x00, 0x04, 0x84, // Revision, Sbz1, SR | DI | DP
        0x30, 0x00, 0x00, 0x00, // OffsetOwner = 48
        0x00, 0x00, 0x00, 0x00, // OffsetGroup
        0x00, 0x00, 0x00, 0x00, // OffsetSacl
        0x14, 0x00, 0x00, 0x00, // OffsetDacl = 20
        0x02, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x00, // ACL: 28 bytes, one entry
        0x00, 0x10, 0x14, 0x00, // Allow, INHERITED_ACE, 20 bytes
        0x89, 0x00, 0x12, 0x00, // Mask
        0x01, 0x01, 0, 0, 0, 0, 0, 0x01, 0, 0, 0, 0, // S-1-1-0
        0x01, 0x01, 0, 0, 0, 0, 0, 0x05, 0x12, 0, 0, 0, // S-1-5-18
    ];
    let sd = SecurityDescriptor::from_bytes(&bytes[..]).unwrap();
    assert_eq!(sd.as_bytes(), &bytes[..]);
    let dacl = sd.dacl().unwrap();
    assert!(!dacl.is_protected());
    assert!(!dacl.has_explicit_entries());

    // What setting it sends: the ACL alone, with DC beside DI.
    let mut wire = vec![1, 0, 0x04, 0x85];
    wire.extend_from_slice(&[0; 12]);
    wire.extend_from_slice(&[20, 0, 0, 0]);
    wire.extend_from_slice(&bytes[20..48]);
    assert_eq!(dacl.to_wire(), wire);
}

#[test]
fn a_descriptor_without_access_control_has_no_dacl() {
    for bytes in [
        descriptor(0, None),
        // The "NULL DACL": said to be present, but not there.
        descriptor(DACL_PRESENT, None),
        // Bytes at the offset, but not said to be present.
        descriptor(0, Some(&acl(&[ace(ALLOW, 0, FULL, 1)]))),
    ] {
        assert!(SecurityDescriptor::from_bytes(bytes)
            .unwrap()
            .dacl()
            .is_none());
    }
}

#[test]
fn an_empty_dacl_is_one_that_grants_nothing() {
    let empty = parsed(0, &[]);
    assert!(!empty.dacl().unwrap().has_explicit_entries());
    let none = SecurityDescriptor::from_bytes(descriptor(0, None)).unwrap();
    assert!(!empty.grants_same_access_as(&none), "nobody vs. everyone");
    assert!(!none.grants_same_access_as(&empty));
    assert!(none.grants_same_access_as(&none));
}

#[test]
fn the_questions_read_the_control_bits_and_the_inherited_flag() {
    let inherited = ace(ALLOW, INHERITED_ACE, READ, 1);
    let own = ace(ALLOW, 0, READ, 2);
    let sd = parsed(DACL_AUTO_INHERITED, std::slice::from_ref(&inherited));
    assert!(!sd.dacl().unwrap().has_explicit_entries());
    assert!(!sd.dacl().unwrap().is_protected());
    let sd = parsed(DACL_PROTECTED, &[own, inherited]);
    assert!(sd.dacl().unwrap().has_explicit_entries());
    assert!(sd.dacl().unwrap().is_protected());
}

fn assert_malformed(bytes: Vec<u8>, what: &str) {
    match SecurityDescriptor::from_bytes(bytes) {
        Err(e) => assert_eq!(e.kind(), ErrorKind::InvalidData, "{what}"),
        Ok(sd) => panic!("{what}: parsed as {sd:?}"),
    }
}

#[test]
fn malformed_descriptors_are_refused() {
    let list = acl(&[ace(DENY, 0, FULL, 1), ace(ALLOW, 0, READ, 2)]);
    let good = descriptor(DACL_PRESENT, Some(&list));
    let dacl_at = good.len() - list.len();
    let broken = |at: usize, with: &[u8]| {
        let mut bytes = good.clone();
        bytes[at..at + with.len()].copy_from_slice(with);
        bytes
    };
    assert!(SecurityDescriptor::from_bytes(good.clone()).is_ok());
    for len in 0..good.len() {
        assert_malformed(good[..len].to_vec(), "cut short");
    }
    assert_malformed(broken(0, &[2]), "revision");
    assert_malformed(broken(2, &DACL_PRESENT.to_le_bytes()), "absolute form");
    for field in [4, 8, 16] {
        assert_malformed(broken(field, &[4, 0, 0, 0]), "offset into the header");
        assert_malformed(broken(field, &[0xFF; 4]), "offset beyond the end");
    }
    assert_malformed(broken(DESCRIPTOR_HEADER, &[9]), "owner SID revision");
    assert_malformed(broken(DESCRIPTOR_HEADER + 1, &[16]), "16 sub-authorities");
    assert_malformed(broken(dacl_at, &[3]), "ACL revision");
    assert_malformed(broken(dacl_at + 2, &[7, 0]), "ACL shorter than its header");
    assert_malformed(broken(dacl_at + 2, &[0xFF, 0xFF]), "ACL past the end");
    assert_malformed(broken(dacl_at + 4, &[3, 0]), "more entries than fit");
    let entry = dacl_at + ACL_HEADER;
    assert_malformed(broken(entry + 2, &[0, 0]), "an entry of size 0");
    assert_malformed(broken(entry + 2, &[3, 0]), "an entry within its header");
    assert_malformed(broken(entry + 2, &[0xFF, 0]), "an entry past the ACL");
    assert_malformed(broken(entry + 2, &[8, 0]), "an entry with no SID");
    assert_malformed(broken(entry + 9, &[15]), "a SID past its entry");
}

// ── Comparing ────────────────────────────────────────────────────────

#[test]
fn the_same_list_grants_the_same_whoever_owns_the_file() {
    let list = acl(&[ace(ALLOW, 0, READ, 1)]);
    let a = descriptor(DACL_PRESENT, Some(&list));
    let mut b = a.clone();
    b[DESCRIPTOR_HEADER + 8 + 16] ^= 1; // another owner
    let (a, b) = (
        SecurityDescriptor::from_bytes(a).unwrap(),
        SecurityDescriptor::from_bytes(b).unwrap(),
    );
    assert_ne!(a.as_bytes(), b.as_bytes());
    assert!(a.grants_same_access_as(&b));
}

#[test]
fn anything_that_changes_access_or_inheritance_is_a_difference() {
    let (deny, allow) = (ace(DENY, 0, FULL, 1), ace(ALLOW, 0, READ, 2));
    let base = parsed(0, &[deny.clone(), allow.clone()]);
    for (what, other) in [
        ("order", parsed(0, &[allow.clone(), deny.clone()])),
        ("an entry less", parsed(0, std::slice::from_ref(&deny))),
        (
            "an entry more",
            parsed(0, &[deny.clone(), allow.clone(), ace(ALLOW, 0, READ, 3)]),
        ),
        ("mask", parsed(0, &[deny.clone(), ace(ALLOW, 0, FULL, 2)])),
        (
            "account",
            parsed(0, &[deny.clone(), ace(ALLOW, 0, READ, 3)]),
        ),
        (
            "allow vs. deny",
            parsed(0, &[deny.clone(), ace(DENY, 0, READ, 2)]),
        ),
        (
            "inherited",
            parsed(0, &[deny.clone(), ace(ALLOW, INHERITED_ACE, READ, 2)]),
        ),
        (
            "protected",
            parsed(DACL_PROTECTED, &[deny.clone(), allow.clone()]),
        ),
    ] {
        assert!(!base.grants_same_access_as(&other), "{what}");
        assert!(!other.grants_same_access_as(&base), "{what}");
    }
}

#[test]
fn padding_after_a_plain_entry_is_no_difference_but_another_kinds_data_is() {
    let body = [&READ.to_le_bytes()[..], &sid(2)].concat();
    let padded = [&body[..], &[0xAB; 4]].concat();
    for (kind, same) in [(ALLOW, true), (DENY, true), (0x09, false)] {
        let a = parsed(0, &[ace_of(kind, 0, &body)]);
        let b = parsed(0, &[ace_of(kind, 0, &padded)]);
        assert_eq!(a.grants_same_access_as(&b), same, "type {kind:#x}");
    }
}

#[test]
fn a_repeat_of_an_earlier_entry_is_no_difference_but_an_earlier_repeat_is() {
    let (deny, allow) = (ace(DENY, 0, READ, 1), ace(ALLOW, 0, FULL, 2));
    let base = parsed(0, &[deny.clone(), allow.clone()]);
    // What a Samba share without ACL storage adds to a DACL it's given.
    let repeated = parsed(
        0,
        &[deny.clone(), allow.clone(), deny.clone(), allow.clone()],
    );
    assert!(base.grants_same_access_as(&repeated));
    assert!(repeated.grants_same_access_as(&base));
    // Here the first `allow` comes before the `deny`, so the order did change.
    let moved = parsed(0, &[allow.clone(), deny, allow]);
    assert!(!base.grants_same_access_as(&moved));
}

// ── What a set sends ─────────────────────────────────────────────────

#[test]
fn the_control_bits_go_out_so_a_server_stores_what_was_read() {
    let sent = |control| control_of(&parsed(control, &[]).dacl().unwrap().to_wire());
    let base = SELF_RELATIVE | DACL_PRESENT;
    assert_eq!(sent(0), base);
    assert_eq!(sent(DACL_PROTECTED), base | DACL_PROTECTED);
    assert_eq!(
        sent(DACL_AUTO_INHERITED),
        base | DACL_AUTO_INHERITED | DACL_AUTO_INHERIT_REQUIRED,
        "DI alone is dropped by the server"
    );
    // SACL bits, defaulted bits, and a stray DC aren't the DACL's to carry.
    assert_eq!(sent(0x0A3B | DACL_AUTO_INHERIT_REQUIRED), base);
}

#[test]
fn debug_names_no_account() {
    let sd = parsed(DACL_PROTECTED, &[ace(ALLOW, 0, READ, 7)]);
    let shown = format!("{sd:?}");
    assert_eq!(
        shown,
        format!(
            "SecurityDescriptor {{ len: {}, dacl: Some(Dacl {{ entries: 1, protected: true, explicit_entries: true }}) }}",
            sd.as_bytes().len()
        )
    );
}

// ── Generated descriptors ────────────────────────────────────────────

fn any_ace() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => (0u8..2, any::<u8>(), any::<u32>(), 0u32..4)
            .prop_map(|(kind, flags, mask, rid)| ace(kind, flags, mask, rid)),
        1 => (5u8..0x14, any::<u8>(), prop::collection::vec(any::<u8>(), 0..40))
            .prop_map(|(kind, flags, body)| ace_of(kind, flags, &body)),
    ]
}

proptest! {
    /// What a set sends, read back from a server that stores it as told,
    /// grants the same: nothing about the DACL is lost on the way.
    #[test]
    fn a_dacl_survives_being_sent(
        aces in prop::collection::vec(any_ace(), 0..12),
        control in any::<u16>(),
    ) {
        let original = parsed(control, &aces);
        let dacl = original.dacl().unwrap();
        let landed = SecurityDescriptor::from_bytes(dacl.to_wire()).unwrap();
        prop_assert!(landed.grants_same_access_as(&original));
        let landed = landed.dacl().unwrap();
        prop_assert_eq!(landed.auto_inherited, control & DACL_AUTO_INHERITED != 0);
        prop_assert_eq!(landed.has_explicit_entries(), dacl.has_explicit_entries());
        prop_assert_eq!(landed.to_wire(), dacl.to_wire());
    }

    #[test]
    fn hostile_bytes_never_panic(
        bytes in prop::collection::vec(any::<u8>(), 0..200),
        aces in prop::collection::vec(any_ace(), 0..4),
        flips in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..6),
    ) {
        let mut bent = descriptor(DACL_PRESENT, Some(&acl(&aces)));
        for (at, with) in flips {
            let at = at.index(bent.len());
            bent[at] = with;
        }
        for bytes in [bytes, bent] {
            crate::client::security::exercise(&bytes);
        }
    }
}

// ── On the wire ──────────────────────────────────────────────────────

fn tree() -> Tree {
    Tree {
        pin: None,
        tree_id: TreeId(10),
        share_name: "test".to_string(),
        server: "test-server".to_string(),
        is_dfs: false,
        encrypt_data: false,
        dfs_origin: None,
    }
}

const FILE: FileId = FileId {
    persistent: 1,
    volatile: 2,
};

/// A connection whose server takes queries of a few credits, as real ones do.
fn roomy_connection(mock: &Arc<MockTransport>) -> Connection {
    let mut conn = setup_connection(mock);
    let mut params = conn.params().unwrap();
    params.max_transact_size = 1024 * 1024;
    conn.set_test_params(params);
    conn
}

fn failed(command: Command, status: NtStatus) -> Vec<u8> {
    let mut hdr = Header::new_request(command);
    hdr.flags.set_response();
    hdr.credits = 32;
    hdr.status = status;
    pack_message(
        &hdr,
        &ErrorResponse {
            error_context_count: 0,
            error_data: vec![],
        },
    )
}

/// The sub-requests of a sent compound frame, as (header, body) pairs.
fn sub_requests(frame: &[u8]) -> Vec<(Header, Vec<u8>)> {
    let mut out = Vec::new();
    let mut at = 0;
    loop {
        let header = Header::unpack(&mut ReadCursor::new(&frame[at..])).unwrap();
        let next = header.next_command as usize;
        let end = if next == 0 { frame.len() } else { at + next };
        out.push((header, frame[at + Header::SIZE..end].to_vec()));
        if next == 0 {
            return out;
        }
        at += next;
    }
}

fn commands(frame: &[u8]) -> Vec<Command> {
    sub_requests(frame).iter().map(|(h, _)| h.command).collect()
}

fn create_in(frame: &[u8]) -> CreateRequest {
    CreateRequest::unpack(&mut ReadCursor::new(&sub_requests(frame)[0].1)).unwrap()
}

fn query_in(frame: &[u8]) -> (u16, QueryInfoRequest) {
    let (header, body) = sub_requests(frame).remove(1);
    (
        header.credit_charge.0,
        QueryInfoRequest::unpack(&mut ReadCursor::new(&body)).unwrap(),
    )
}

fn answered(bytes: Vec<u8>) -> Vec<u8> {
    build_compound_response_frame(&[
        build_create_response(FILE, 0),
        build_query_info_response(bytes),
        build_close_response(),
    ])
}

#[tokio::test]
async fn a_read_asks_for_read_control_alone_on_the_link_itself() {
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    let bytes = descriptor(DACL_PRESENT, Some(&acl(&[ace(ALLOW, 0, READ, 1)])));
    mock.queue_response(answered(bytes.clone()));

    let sd = tree()
        .get_security_descriptor(&mut conn, "dir/f.txt")
        .await
        .unwrap();
    assert_eq!(sd.as_bytes(), &bytes[..]);

    let sent = mock.sent_message(0).unwrap();
    assert_eq!(
        commands(&sent),
        [Command::Create, Command::QueryInfo, Command::Close]
    );
    let create = create_in(&sent);
    assert_eq!(create.name, "dir\\f.txt");
    assert_eq!(create.desired_access.bits(), FileAccessMask::READ_CONTROL);
    assert_eq!(create.create_disposition, CreateDisposition::FileOpen);
    assert_eq!(create.create_options, FILE_OPEN_REPARSE_POINT);
    assert_eq!(create.share_access, SHARE_ALL);
    let (charge, query) = query_in(&sent);
    assert_eq!(charge, 1);
    assert_eq!(query.info_type, InfoType::Security);
    assert_eq!(query.file_info_class, 0);
    assert_eq!(
        query.additional_information, 7,
        "owner, group, DACL; no SACL"
    );
}

#[tokio::test]
async fn a_descriptor_too_big_for_the_first_buffer_is_asked_for_again() {
    for status in [NtStatus::BUFFER_TOO_SMALL, NtStatus::BUFFER_OVERFLOW] {
        let mock = Arc::new(MockTransport::new());
        let mut conn = roomy_connection(&mock);
        mock.queue_response(build_compound_response_frame(&[
            build_create_response(FILE, 0),
            build_query_info_error_response(status),
            build_close_response(),
        ]));
        // As big as an ACL gets, so past 64 KiB in all.
        let aces: Vec<_> = (0..1820).map(|i| ace(ALLOW, 0, READ, i)).collect();
        let bytes = descriptor(DACL_PRESENT, Some(&acl(&aces)));
        assert!(bytes.len() > 65536);
        mock.queue_response(answered(bytes.clone()));

        let sd = tree()
            .get_security_descriptor(&mut conn, "f.txt")
            .await
            .unwrap();
        assert_eq!(sd.as_bytes(), &bytes[..]);
        let (charge, query) = query_in(&mock.sent_message(1).unwrap());
        assert_eq!(query.output_buffer_length, RETRY_BUFFER);
        assert_eq!(charge, 2, "128 KiB costs two credits");
    }
}

#[tokio::test]
async fn a_descriptor_that_never_fits_is_an_error_and_not_a_loop() {
    let mock = Arc::new(MockTransport::new());
    let mut conn = roomy_connection(&mock);
    for _ in 0..2 {
        mock.queue_response(build_compound_response_frame(&[
            build_create_response(FILE, 0),
            build_query_info_error_response(NtStatus::BUFFER_TOO_SMALL),
            build_close_response(),
        ]));
    }
    let err = tree()
        .get_security_descriptor(&mut conn, "f.txt")
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert_eq!(mock.sent_count(), 2);
}

#[tokio::test]
async fn a_server_with_no_room_for_a_second_try_is_asked_once() {
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock); // MaxTransactSize 64 KiB
    mock.queue_response(build_compound_response_frame(&[
        build_create_response(FILE, 0),
        build_query_info_error_response(NtStatus::BUFFER_TOO_SMALL),
        build_close_response(),
    ]));
    let err = tree()
        .get_security_descriptor(&mut conn, "f.txt")
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert_eq!(mock.sent_count(), 1);
}

#[tokio::test]
async fn refused_and_unsupported_reads_are_told_apart_and_leave_no_handle() {
    for (status, kind) in [
        (NtStatus::ACCESS_DENIED, ErrorKind::AccessDenied),
        (NtStatus::INVALID_DEVICE_REQUEST, ErrorKind::Unsupported),
        (NtStatus::NOT_SUPPORTED, ErrorKind::Unsupported),
    ] {
        let mock = Arc::new(MockTransport::new());
        let mut conn = setup_connection(&mock);
        // The refusal takes the CLOSE down with it.
        mock.queue_response(build_compound_response_frame(&[
            build_create_response(FILE, 0),
            failed(Command::QueryInfo, status),
            failed(Command::Close, status),
        ]));
        mock.queue_response(build_close_response());
        let err = tree()
            .get_security_descriptor(&mut conn, "f.txt")
            .await
            .unwrap_err();
        assert_eq!(err.kind(), kind);
        assert_eq!(commands(&mock.sent_message(1).unwrap()), [Command::Close]);
    }
}

fn a_dacl() -> Dacl {
    parsed(DACL_AUTO_INHERITED, &[ace(ALLOW, INHERITED_ACE, READ, 1)])
        .dacl()
        .unwrap()
        .clone()
}

#[tokio::test]
async fn a_set_asks_for_write_dac_alone_and_ends_its_compound() {
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    mock.queue_response(build_compound_response_frame(&[
        build_create_response(FILE, 0),
        build_set_info_response(),
    ]));
    mock.queue_response(build_close_response());

    let dacl = a_dacl();
    tree().set_dacl(&mut conn, "f.tmp", &dacl).await.unwrap();

    let sent = mock.sent_message(0).unwrap();
    assert_eq!(
        commands(&sent),
        [Command::Create, Command::SetInfo],
        "a server may refuse a SET_INFO that has to wait unless it's last"
    );
    let create = create_in(&sent);
    assert_eq!(create.desired_access.bits(), FileAccessMask::WRITE_DAC);
    assert_eq!(create.create_disposition, CreateDisposition::FileOpen);
    assert_eq!(create.create_options, FILE_OPEN_REPARSE_POINT);
    let set = SetInfoRequest::unpack(&mut ReadCursor::new(&sub_requests(&sent)[1].1)).unwrap();
    assert_eq!(set.info_type, InfoType::Security);
    assert_eq!(set.file_info_class, 0);
    assert_eq!(set.additional_information, 4, "the DACL alone");
    assert_eq!(set.buffer, dacl.to_wire());
    assert_eq!(commands(&mock.sent_message(1).unwrap()), [Command::Close]);
    assert_eq!(mock.sent_count(), 2);
}

#[tokio::test]
async fn a_refused_open_sends_nothing_more() {
    let mock = Arc::new(MockTransport::new());
    let mut conn = setup_connection(&mock);
    mock.queue_response(build_compound_response_frame(&[
        build_create_error_response(NtStatus::ACCESS_DENIED),
        failed(Command::SetInfo, NtStatus::ACCESS_DENIED),
    ]));
    let err = tree()
        .set_dacl(&mut conn, "f.tmp", &a_dacl())
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AccessDenied);
    assert_eq!(mock.sent_count(), 1);
}

#[tokio::test]
async fn a_refused_set_closes_its_handle_and_says_why() {
    for (status, kind) in [
        (NtStatus::ACCESS_DENIED, ErrorKind::AccessDenied),
        (NtStatus::INVALID_DEVICE_REQUEST, ErrorKind::Unsupported),
    ] {
        let mock = Arc::new(MockTransport::new());
        let mut conn = setup_connection(&mock);
        mock.queue_response(build_compound_response_frame(&[
            build_create_response(FILE, 0),
            failed(Command::SetInfo, status),
        ]));
        mock.queue_response(build_close_response());
        let err = tree()
            .set_dacl(&mut conn, "f.tmp", &a_dacl())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), kind);
        assert_eq!(commands(&mock.sent_message(1).unwrap()), [Command::Close]);
    }
}
