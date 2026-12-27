//! Seed-corpus generator for the `fuzz/` crate.
//!
//! This is not a real test. It's `#[ignore]`d by default and runs only when
//! invoked explicitly (`cargo test -p smb2 --test fuzz_seeds -- --ignored`). When
//! run, it writes hand-constructed valid instances of wire-format types
//! into `fuzz/corpus/<target>/seed_*.bin`, giving libfuzzer a strong
//! starting point so it doesn't waste the first hour rediscovering "here's
//! what a valid SMB2 frame looks like."
//!
//! Keep these seeds tiny and diverse: a couple dozen per target is plenty,
//! libfuzzer mutates from there. The goal is coverage of the interesting
//! branches (async vs sync, response vs request, each Command, each
//! NegotiateContext variant, etc.), not realistic traffic capture.

#![allow(clippy::pedantic)]

use std::fs;
use std::path::{Path, PathBuf};

use smb2::msg::create::{
    CreateAction, CreateDisposition, CreateRequest, CreateResponse, ImpersonationLevel, ShareAccess,
};
use smb2::msg::directory_info::{pack_entries, DirectoryInfoEntry};
use smb2::msg::header::Header;
use smb2::msg::negotiate::{
    NegotiateContext, NegotiateRequest, NegotiateResponse, HASH_ALGORITHM_SHA512,
};
use smb2::msg::query_directory::FileInformationClass;
use smb2::msg::query_info::QueryInfoResponse;
use smb2::msg::transform::{CompressionTransformHeader, TransformHeader};
use smb2::pack::{FileTime, Guid, Pack, WriteCursor};
use smb2::types::flags::{Capabilities, FileAccessMask, HeaderFlags, SecurityMode};
use smb2::types::{
    status::NtStatus, Command, CreditCharge, Dialect, MessageId, OplockLevel, SessionId, TreeId,
};

fn corpus_root() -> PathBuf {
    let manifest = env!("CARGO_MANIFEST_DIR");
    PathBuf::from(manifest).join("fuzz").join("corpus")
}

fn write_seed(target: &str, name: &str, bytes: &[u8]) {
    let dir = corpus_root().join(target);
    fs::create_dir_all(&dir).expect("create corpus dir");
    let path = dir.join(format!("seed_{name}.bin"));
    fs::write(&path, bytes).unwrap_or_else(|e| panic!("write {path:?}: {e}"));
}

fn pack_bytes<P: Pack>(value: &P) -> Vec<u8> {
    let mut cursor = WriteCursor::new();
    value.pack(&mut cursor);
    cursor.into_inner()
}

// ── Seed constructors ───────────────────────────────────────────────────

fn sync_header(command: Command, is_response: bool) -> Header {
    let mut h = Header::new_request(command);
    h.credits = 32;
    h.message_id = MessageId(7);
    h.session_id = SessionId(0xDEAD_BEEF);
    h.tree_id = Some(TreeId(0x0A0B));
    if is_response {
        h.flags.set_response();
        h.status = NtStatus::SUCCESS;
    }
    h
}

fn async_header(command: Command) -> Header {
    let mut flags = HeaderFlags::default();
    flags.set_async();
    flags.set_response();
    Header {
        credit_charge: CreditCharge(1),
        status: NtStatus::PENDING,
        command,
        credits: 1,
        flags,
        next_command: 0,
        message_id: MessageId(8),
        tree_id: None,
        async_id: Some(0x0102_0304),
        session_id: SessionId(0x0853_27D7),
        signature: [0u8; 16],
    }
}

fn file_id(persistent: u64, volatile: u64) -> smb2::types::FileId {
    smb2::types::FileId {
        persistent,
        volatile,
    }
}

fn build_negotiate_response(dialect: Dialect) -> Vec<u8> {
    let resp = NegotiateResponse {
        security_mode: SecurityMode::new(SecurityMode::SIGNING_ENABLED),
        dialect_revision: dialect,
        server_guid: Guid::ZERO,
        capabilities: Capabilities::new(Capabilities::DFS | Capabilities::LEASING),
        max_transact_size: 65536,
        max_read_size: 65536,
        max_write_size: 65536,
        system_time: 132_000_000_000_000_000,
        server_start_time: 131_000_000_000_000_000,
        security_buffer: vec![0x60, 0x00, 0xA1, 0x02],
        negotiate_contexts: if dialect == Dialect::Smb3_1_1 {
            vec![NegotiateContext::PreauthIntegrity {
                hash_algorithms: vec![HASH_ALGORITHM_SHA512],
                salt: vec![0xAB; 32],
            }]
        } else {
            vec![]
        },
    };
    pack_bytes(&resp)
}

fn build_simple_create_response() -> Vec<u8> {
    let resp = CreateResponse {
        oplock_level: OplockLevel::None,
        flags: 0,
        create_action: CreateAction::FileOpened,
        creation_time: FileTime(0),
        last_access_time: FileTime(0),
        last_write_time: FileTime(0),
        change_time: FileTime(0),
        allocation_size: 0,
        end_of_file: 0,
        file_attributes: 0x20, // FILE_ATTRIBUTE_ARCHIVE
        file_id: file_id(0x1111_2222_3333_4444, 0x5555_6666_7777_8888),
        create_contexts: Vec::new(),
    };
    pack_bytes(&resp)
}

// Build a compound frame: two SMB2 sub-responses chained via NextCommand.
fn build_compound_two() -> Vec<u8> {
    // Sub 1: an Echo response (tiny body).
    let h1 = sync_header(Command::Echo, true);
    let mut sub1 = pack_bytes(&h1);
    let body1 = pack_bytes(&smb2::msg::echo::EchoResponse);
    sub1.extend_from_slice(&body1);

    // 8-byte-align sub1
    let remainder = sub1.len() % 8;
    if remainder != 0 {
        sub1.resize(sub1.len() + (8 - remainder), 0);
    }
    let next_cmd = sub1.len() as u32;
    // NextCommand lives at offset 20..24 in the header.
    sub1[20..24].copy_from_slice(&next_cmd.to_le_bytes());

    // Sub 2: Echo response (no NextCommand advance).
    let h2 = sync_header(Command::Echo, true);
    let mut sub2 = pack_bytes(&h2);
    let body2 = pack_bytes(&smb2::msg::echo::EchoResponse);
    sub2.extend_from_slice(&body2);

    let mut frame = sub1;
    frame.extend_from_slice(&sub2);
    frame
}

// A malformed-but-close compound: NextCommand points past the buffer.
fn build_compound_truncated() -> Vec<u8> {
    let h = sync_header(Command::Echo, true);
    let mut sub = pack_bytes(&h);
    sub.extend_from_slice(&pack_bytes(&smb2::msg::echo::EchoResponse));
    // NextCommand = 9999 (way past).
    sub[20..24].copy_from_slice(&9999u32.to_le_bytes());
    sub
}

fn build_transform_header() -> Vec<u8> {
    let h = TransformHeader {
        signature: [0xAA; 16],
        nonce: [0xBB; 16],
        original_message_size: 256,
        flags: 0x0001,
        session_id: SessionId(0x1234_5678),
    };
    pack_bytes(&h)
}

fn build_compression_transform_header() -> Vec<u8> {
    let h = CompressionTransformHeader {
        original_compressed_segment_size: 1024,
        compression_algorithm: 5, // LZ4
        flags: 0,
        offset_or_length: 0,
    };
    pack_bytes(&h)
}

fn build_query_info_response() -> Vec<u8> {
    let resp = QueryInfoResponse {
        output_buffer: vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
    };
    pack_bytes(&resp)
}

fn build_dfs_referral_empty() -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0u16.to_le_bytes()); // path_consumed
    buf.extend_from_slice(&0u16.to_le_bytes()); // number_of_referrals
    buf.extend_from_slice(&0u32.to_le_bytes()); // header_flags
    buf
}

fn build_dfs_referral_v4() -> Vec<u8> {
    // Minimal V4 entry pointing at one target string.
    let target_name = "\\\\server\\share";
    let target_utf16: Vec<u8> = target_name
        .encode_utf16()
        .flat_map(|cu| cu.to_le_bytes().to_vec())
        .chain([0u8, 0u8]) // null terminator
        .collect();

    let entry_fixed_size: u16 = 34; // 4 + 2+2+4 + 2+2+2 + 16
    let same_ptr_offset = entry_fixed_size;

    let mut buf = Vec::new();
    buf.extend_from_slice(&16u16.to_le_bytes()); // path_consumed
    buf.extend_from_slice(&1u16.to_le_bytes()); // number_of_referrals
    buf.extend_from_slice(&0u32.to_le_bytes()); // header_flags

    // Entry
    buf.extend_from_slice(&4u16.to_le_bytes()); // version
    buf.extend_from_slice(&entry_fixed_size.to_le_bytes()); // size
    buf.extend_from_slice(&0u16.to_le_bytes()); // server_type
    buf.extend_from_slice(&0u16.to_le_bytes()); // referral_entry_flags
    buf.extend_from_slice(&1800u32.to_le_bytes()); // ttl
    buf.extend_from_slice(&same_ptr_offset.to_le_bytes()); // dfs_path_offset
    buf.extend_from_slice(&same_ptr_offset.to_le_bytes()); // alt_path_offset
    buf.extend_from_slice(&same_ptr_offset.to_le_bytes()); // net_addr_offset
    buf.extend_from_slice(&[0u8; 16]); // service_site_guid

    // Strings
    buf.extend_from_slice(&target_utf16);

    buf
}

/// V1 puts its `ShareName` inline with no offset at all, which is a layout no
/// other version has.
fn build_dfs_referral_v1() -> Vec<u8> {
    let share_name: Vec<u8> = r"\srv\legacy"
        .encode_utf16()
        .flat_map(|cu| cu.to_le_bytes().to_vec())
        .chain([0u8, 0u8])
        .collect();

    let entry_size = 8u16 + share_name.len() as u16;

    let mut buf = Vec::new();
    buf.extend_from_slice(&22u16.to_le_bytes()); // path_consumed
    buf.extend_from_slice(&1u16.to_le_bytes()); // number_of_referrals
    buf.extend_from_slice(&1u32.to_le_bytes()); // header_flags

    buf.extend_from_slice(&1u16.to_le_bytes()); // version
    buf.extend_from_slice(&entry_size.to_le_bytes()); // size
    buf.extend_from_slice(&1u16.to_le_bytes()); // server_type
    buf.extend_from_slice(&0u16.to_le_bytes()); // referral_entry_flags
    buf.extend_from_slice(&share_name);

    buf
}

/// A NameListReferral entry: a server-supplied count of variable-length names
/// at one offset, which is the only place in this parser where a count from
/// the wire drives a loop.
fn build_dfs_referral_name_list() -> Vec<u8> {
    let encode = |s: &str| -> Vec<u8> {
        s.encode_utf16()
            .flat_map(|cu| cu.to_le_bytes().to_vec())
            .chain([0u8, 0u8])
            .collect()
    };
    let domain = encode("CONTOSO");
    let dc1 = encode(r"\dc1.contoso.com");
    let dc2 = encode(r"\dc2.contoso.com");

    let entry_size: u16 = 34; // 18 fixed + the 16 padding bytes a server MAY add
    let special_name_offset = entry_size;
    let expanded_name_offset = special_name_offset + domain.len() as u16;

    let mut buf = Vec::new();
    buf.extend_from_slice(&14u16.to_le_bytes()); // path_consumed
    buf.extend_from_slice(&1u16.to_le_bytes()); // number_of_referrals
    buf.extend_from_slice(&0u32.to_le_bytes()); // header_flags

    buf.extend_from_slice(&3u16.to_le_bytes()); // version
    buf.extend_from_slice(&entry_size.to_le_bytes()); // size
    buf.extend_from_slice(&0u16.to_le_bytes()); // server_type
    buf.extend_from_slice(&0x0002u16.to_le_bytes()); // NameListReferral
    buf.extend_from_slice(&600u32.to_le_bytes()); // ttl
    buf.extend_from_slice(&special_name_offset.to_le_bytes());
    buf.extend_from_slice(&2u16.to_le_bytes()); // number_of_expanded_names
    buf.extend_from_slice(&expanded_name_offset.to_le_bytes());
    buf.extend_from_slice(&[0u8; 16]); // padding

    buf.extend_from_slice(&domain);
    buf.extend_from_slice(&dc1);
    buf.extend_from_slice(&dc2);

    buf
}

#[test]
#[ignore = "run explicitly: cargo test -p smb2 --test fuzz_seeds -- --ignored"]
fn generate_fuzz_seeds() {
    // ── fuzz_header_parse ───────────────────────────────────────────
    for (i, cmd) in [
        Command::Negotiate,
        Command::SessionSetup,
        Command::Create,
        Command::Read,
        Command::Write,
        Command::Ioctl,
        Command::QueryDirectory,
        Command::QueryInfo,
    ]
    .iter()
    .enumerate()
    {
        let h = sync_header(*cmd, i % 2 == 0);
        write_seed(
            "fuzz_header_parse",
            &format!("sync_{:02}", i),
            &pack_bytes(&h),
        );
    }
    write_seed(
        "fuzz_header_parse",
        "async_changenotify",
        &pack_bytes(&async_header(Command::ChangeNotify)),
    );
    write_seed(
        "fuzz_header_parse",
        "async_ioctl",
        &pack_bytes(&async_header(Command::Ioctl)),
    );

    // ── fuzz_transform_header_parse ────────────────────────────────
    write_seed(
        "fuzz_transform_header_parse",
        "00",
        &build_transform_header(),
    );

    // ── fuzz_compression_transform_header_parse ────────────────────
    write_seed(
        "fuzz_compression_transform_header_parse",
        "00",
        &build_compression_transform_header(),
    );

    // ── fuzz_compound_split ─────────────────────────────────────────
    write_seed("fuzz_compound_split", "two", &build_compound_two());
    write_seed("fuzz_compound_split", "trunc", &build_compound_truncated());
    {
        // single echo response, NextCommand=0
        let h = sync_header(Command::Echo, true);
        let mut b = pack_bytes(&h);
        b.extend_from_slice(&pack_bytes(&smb2::msg::echo::EchoResponse));
        write_seed("fuzz_compound_split", "single_echo", &b);
    }

    // ── fuzz_frame_parse ────────────────────────────────────────────
    write_seed("fuzz_frame_parse", "two", &build_compound_two());
    {
        let h = sync_header(Command::Create, true);
        let mut b = pack_bytes(&h);
        b.extend_from_slice(&build_simple_create_response());
        write_seed("fuzz_frame_parse", "single_create", &b);
    }

    // ── fuzz_sub_frame_parse ────────────────────────────────────────
    {
        let h = sync_header(Command::Negotiate, true);
        let mut b = pack_bytes(&h);
        b.extend_from_slice(&build_negotiate_response(Dialect::Smb3_1_1));
        write_seed("fuzz_sub_frame_parse", "negotiate_response_311", &b);
    }
    {
        let h = sync_header(Command::Negotiate, true);
        let mut b = pack_bytes(&h);
        b.extend_from_slice(&build_negotiate_response(Dialect::Smb2_1));
        write_seed("fuzz_sub_frame_parse", "negotiate_response_210", &b);
    }
    {
        let h = sync_header(Command::Create, true);
        let mut b = pack_bytes(&h);
        b.extend_from_slice(&build_simple_create_response());
        write_seed("fuzz_sub_frame_parse", "create_response", &b);
    }
    {
        let h = sync_header(Command::QueryInfo, true);
        let mut b = pack_bytes(&h);
        b.extend_from_slice(&build_query_info_response());
        write_seed("fuzz_sub_frame_parse", "query_info_response", &b);
    }

    // ── fuzz_negotiate_request_parse ────────────────────────────────
    {
        let req = NegotiateRequest {
            dialects: vec![
                Dialect::Smb2_0_2,
                Dialect::Smb2_1,
                Dialect::Smb3_0,
                Dialect::Smb3_1_1,
            ],
            security_mode: SecurityMode::new(SecurityMode::SIGNING_ENABLED),
            capabilities: Capabilities::new(Capabilities::DFS),
            client_guid: Guid::ZERO,
            negotiate_contexts: vec![NegotiateContext::PreauthIntegrity {
                hash_algorithms: vec![HASH_ALGORITHM_SHA512],
                salt: vec![0x11; 32],
            }],
        };
        write_seed("fuzz_negotiate_request_parse", "311", &pack_bytes(&req));
    }
    {
        let req = NegotiateRequest {
            dialects: vec![Dialect::Smb2_1],
            security_mode: SecurityMode::new(0),
            capabilities: Capabilities::new(0),
            client_guid: Guid::ZERO,
            negotiate_contexts: vec![],
        };
        write_seed("fuzz_negotiate_request_parse", "simple", &pack_bytes(&req));
    }

    // ── fuzz_negotiate_response_parse ───────────────────────────────
    write_seed(
        "fuzz_negotiate_response_parse",
        "311",
        &build_negotiate_response(Dialect::Smb3_1_1),
    );
    write_seed(
        "fuzz_negotiate_response_parse",
        "300",
        &build_negotiate_response(Dialect::Smb3_0),
    );
    write_seed(
        "fuzz_negotiate_response_parse",
        "210",
        &build_negotiate_response(Dialect::Smb2_1),
    );

    // ── fuzz_create_request_parse ───────────────────────────────────
    {
        let req = CreateRequest {
            requested_oplock_level: OplockLevel::None,
            impersonation_level: ImpersonationLevel::Impersonation,
            desired_access: FileAccessMask(0x0012_0089),
            file_attributes: 0,
            share_access: ShareAccess(
                ShareAccess::FILE_SHARE_READ
                    | ShareAccess::FILE_SHARE_WRITE
                    | ShareAccess::FILE_SHARE_DELETE,
            ),
            create_disposition: CreateDisposition::FileOpen,
            create_options: 0,
            name: "dir/file.txt".to_string(),
            create_contexts: Vec::new(),
        };
        write_seed("fuzz_create_request_parse", "simple", &pack_bytes(&req));
    }

    // ── fuzz_create_response_parse ──────────────────────────────────
    write_seed(
        "fuzz_create_response_parse",
        "simple",
        &build_simple_create_response(),
    );

    // ── fuzz_stream_information_parse ───────────────────────────────
    {
        // Two chained entries: the default stream, and a Finder tag.
        let mut chain = Vec::new();
        for (name, next) in [("::$DATA", 40u32), (":a\u{F022}b:$DATA", 0)] {
            let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let start = chain.len();
            chain.extend_from_slice(&next.to_le_bytes());
            chain.extend_from_slice(&(units.len() as u32).to_le_bytes());
            chain.extend_from_slice(&63u64.to_le_bytes());
            chain.extend_from_slice(&512u64.to_le_bytes());
            chain.extend_from_slice(&units);
            chain.resize(start + next.max(24 + units.len() as u32) as usize, 0);
        }
        write_seed("fuzz_stream_information_parse", "two_entries", &chain);
        write_seed("fuzz_stream_information_parse", "empty", &[]);
    }

    // ── fuzz_fs_attributes_parse ────────────────────────────────────
    {
        let name: Vec<u8> = "NTFS".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut info = Vec::new();
        info.extend_from_slice(&0x0004_0000u32.to_le_bytes());
        info.extend_from_slice(&255u32.to_le_bytes());
        info.extend_from_slice(&(name.len() as u32).to_le_bytes());
        info.extend_from_slice(&name);
        write_seed("fuzz_fs_attributes_parse", "ntfs", &info);
    }

    // ── fuzz_afp_info_parse ─────────────────────────────────────────
    {
        let mut afp = vec![0u8; 60];
        afp[..8].copy_from_slice(b"AFP\0\0\0\x01\0");
        afp[12] = 0x80;
        write_seed("fuzz_afp_info_parse", "valid", &afp);
        write_seed("fuzz_afp_info_parse", "short", &afp[..20]);
    }

    // ── fuzz_security_descriptor_parse ──────────────────────────────
    {
        let everyone = [1u8, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        let entry = |kind: u8, flags: u8, extra: &[u8]| {
            let mut ace = vec![kind, flags, 20 + extra.len() as u8, 0, 0x89, 0, 0x12, 0];
            ace.extend_from_slice(&everyone);
            ace.extend_from_slice(extra);
            ace
        };
        // Owner and group at 20, then the DACL.
        let descriptor = |control: u16, aces: &[Vec<u8>]| {
            let body = aces.concat();
            let mut sd = vec![1u8, 0];
            sd.extend_from_slice(&(control | 0x8004).to_le_bytes());
            for offset in [20u32, 20, 0, 32] {
                sd.extend_from_slice(&offset.to_le_bytes());
            }
            sd.extend_from_slice(&everyone);
            sd.extend_from_slice(&[2, 0, 8 + body.len() as u8, 0, aces.len() as u8, 0, 0, 0]);
            sd.extend_from_slice(&body);
            sd
        };
        let deny_first = descriptor(0x1000, &[entry(1, 0, &[]), entry(0, 0, &[])]);
        for (name, seed) in [
            ("inherited", descriptor(0x0400, &[entry(0, 0x10, &[])])),
            ("protected_deny_first", deny_first.clone()),
            ("empty_dacl", descriptor(0, &[])),
            (
                "callback_and_padding",
                descriptor(0, &[entry(9, 3, b"artx"), entry(0, 0, &[0; 4])]),
            ),
            ("cut_short", deny_first[..deny_first.len() - 5].to_vec()),
        ] {
            write_seed("fuzz_security_descriptor_parse", name, &seed);
        }
        let mut no_dacl = descriptor(0, &[]);
        no_dacl[2] = 0;
        no_dacl[16..20].fill(0);
        write_seed("fuzz_security_descriptor_parse", "no_dacl", &no_dacl);
    }

    // ── fuzz_validate_negotiate_response_parse ──────────────────────
    {
        use smb2::msg::ioctl::{
            IoctlResponse, ValidateNegotiateInfoResponse, FSCTL_VALIDATE_NEGOTIATE_INFO,
        };
        let mut info = WriteCursor::new();
        ValidateNegotiateInfoResponse {
            capabilities: Capabilities::new(Capabilities::DFS | Capabilities::LARGE_MTU),
            guid: Guid {
                data1: 0x1122_3344,
                data2: 0x5566,
                data3: 0x7788,
                data4: [1, 2, 3, 4, 5, 6, 7, 8],
            },
            security_mode: SecurityMode::new(SecurityMode::SIGNING_ENABLED),
            dialect: 0x0302,
        }
        .pack(&mut info);
        let info = info.into_inner();
        for (name, output) in [("valid", &info[..]), ("short_output", &info[..20])] {
            let mut w = WriteCursor::new();
            IoctlResponse {
                ctl_code: FSCTL_VALIDATE_NEGOTIATE_INFO,
                file_id: smb2::types::FileId::SENTINEL,
                flags: 0,
                output_data: output.to_vec(),
            }
            .pack(&mut w);
            write_seed(
                "fuzz_validate_negotiate_response_parse",
                name,
                &w.into_inner(),
            );
        }
    }

    // ── fuzz_query_info_response_parse ──────────────────────────────
    write_seed(
        "fuzz_query_info_response_parse",
        "simple",
        &build_query_info_response(),
    );
    write_seed(
        "fuzz_query_info_response_parse",
        "empty",
        &pack_bytes(&QueryInfoResponse {
            output_buffer: Vec::new(),
        }),
    );

    // ── fuzz_directory_entries_parse ────────────────────────────────
    // A chain of several entries in each class (`.`, `..`, a mapped name, a
    // directory), plus a single entry, so the walk starts from both layouts
    // and from a buffer with and without a `NextEntryOffset` to follow.
    {
        let entry = |name: &str, attributes: u32, file_id: Option<u64>| DirectoryInfoEntry {
            creation_time: FileTime(132_000_000_000_000_000),
            last_write_time: FileTime(133_000_000_000_000_000),
            change_time: FileTime(133_100_000_000_000_000),
            end_of_file: 42,
            allocation_size: 4096,
            file_attributes: attributes,
            file_id,
            file_name: name.to_string(),
            ..Default::default()
        };
        for (class, seed, file_id) in [
            (
                FileInformationClass::FileBothDirectoryInformation,
                "both",
                None,
            ),
            (
                FileInformationClass::FileIdBothDirectoryInformation,
                "id_both",
                Some(0x1234),
            ),
        ] {
            let chain = [
                entry(".", 0x10, file_id),
                entry("..", 0x10, file_id.map(|_| 0)),
                // "what?.txt" as macOS writes it (`?` is U+F03F).
                entry("what\u{F03F}.txt", 0x20, file_id),
                entry("sub", 0x10, file_id),
            ];
            write_seed(
                "fuzz_directory_entries_parse",
                &format!("{seed}_chain"),
                &pack_entries(class, &chain).unwrap(),
            );
            write_seed(
                "fuzz_directory_entries_parse",
                &format!("{seed}_single"),
                &pack_entries(class, &chain[2..3]).unwrap(),
            );
        }
    }

    // ── fuzz_error_context_walk ─────────────────────────────────────
    // One context carrying SMB2_ERROR_ID_SHARE_REDIRECT, and one carrying the
    // default id, so the walk starts from both branches.
    {
        let context = |error_id: u32, body_len: usize| -> Vec<u8> {
            let mut ctx = Vec::new();
            ctx.extend_from_slice(&(body_len as u32).to_le_bytes());
            ctx.extend_from_slice(&error_id.to_le_bytes());
            ctx.resize(ctx.len() + body_len, 0xAB);
            while ctx.len() % 8 != 0 {
                ctx.push(0);
            }
            ctx
        };
        write_seed(
            "fuzz_error_context_walk",
            "share_redirect",
            &context(0x7264_5253, 48),
        );
        write_seed("fuzz_error_context_walk", "default", &context(0, 12));
    }

    // ── fuzz_dfs_referral_response_parse ────────────────────────────
    write_seed(
        "fuzz_dfs_referral_response_parse",
        "empty",
        &build_dfs_referral_empty(),
    );
    write_seed(
        "fuzz_dfs_referral_response_parse",
        "v4",
        &build_dfs_referral_v4(),
    );
    write_seed(
        "fuzz_dfs_referral_response_parse",
        "v1",
        &build_dfs_referral_v1(),
    );
    write_seed(
        "fuzz_dfs_referral_response_parse",
        "name_list",
        &build_dfs_referral_name_list(),
    );

    // ── fuzz_name_round_trip ────────────────────────────────────────
    // Plain UTF-8 names, not wire structures. Seeded with one per character
    // in the mapping table plus the positional cases, so the fuzzer starts
    // from names that already exercise every branch.
    for (name, seed) in [
        ("plain", "report.pdf"),
        ("quote", "a\"b"),
        ("star", "a*b"),
        ("colon", "a:b"),
        ("angles", "<a>"),
        ("question", "who?"),
        ("backslash", "a\\b"),
        ("pipe", "a|b"),
        ("control", "a\u{01}\u{1F}b"),
        ("trailing_space", "trailing "),
        ("trailing_period", "trailing."),
        ("trailing_both", "a. "),
        ("interior_only", "a . b"),
        ("path", "dir/sub/leaf.txt"),
        ("path_illegal", "di?r/le*af "),
        ("relative", "a/../b"),
        ("already_pua", "a\u{F025}b"),
        ("outside_pua", "a\u{F0FF}b"),
        ("unicode", "\u{65E5}\u{672C}\u{8A9E}?.txt"),
        ("combining", "cafe\u{301}?"),
        ("empty", ""),
        ("real", "\"how_are_you_feeling?\"_emojis.json"),
    ] {
        write_seed("fuzz_name_round_trip", name, seed.as_bytes());
    }
    // The same target reads its bytes as UTF-16LE units for the lossless
    // codec, so one seed is a name no `&str` can spell: `a`, a lone high
    // surrogate, a NUL, a lone low one, `b`.
    let lone: Vec<u8> = [0x61u16, 0xD83D, 0x0000, 0xDC00, 0x62]
        .iter()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    write_seed("fuzz_name_round_trip", "unpaired_surrogates", &lone);

    // Report out.
    let root = corpus_root();
    let mut count = 0usize;
    walk_count(&root, &mut count);
    eprintln!("generated {count} seed files under {}", root.display());
}

fn walk_count(path: &Path, count: &mut usize) {
    if let Ok(rd) = fs::read_dir(path) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                walk_count(&p, count);
            } else if p
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with("seed_"))
                .unwrap_or(false)
            {
                *count += 1;
            }
        }
    }
}
