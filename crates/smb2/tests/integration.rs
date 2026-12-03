//! Integration tests against real SMB servers.
//!
//! These tests require local network access and are marked `#[ignore]`.
//! Run with: `RUST_LOG=smb2=debug cargo test -p smb2 --test integration -- --ignored --nocapture`

use std::ops::ControlFlow;
use std::time::Duration;

use smb2::client::{list_shares, ClientConfig, Connection, Session, SmbClient, Tree};

// ── The two hosts ──────────────────────────────────────────────────────────
//
// Named once each, because they were not: the Pi's address and credentials sat
// inline at four call sites, so when the box was rebuilt (new address, guest
// access replaced by a real account) every Pi test in this file started failing
// at connect and stayed that way. A host that moves should be a one-line edit.

/// The NAS: a QNAP TS-464 on the LAN. Tests reach it only through
/// [`nas_share`], a scratch share of its own.
const NAS_ADDR: &str = "192.168.1.111:445";
/// The Pi: a Raspberry Pi 4 on Debian trixie, share `PiHDD`.
const PI_ADDR: &str = "192.168.1.150:445";
/// The account both hosts share.
const USER: &str = "david";

/// Load .env file if present (no extra dependencies).
///
/// `.env` sits at the workspace root, not in this crate, so one file covers
/// every crate in the repo. `CARGO_MANIFEST_DIR` is `crates/smb2`.
fn load_dotenv() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.env");
    if let Ok(contents) = std::fs::read_to_string(path) {
        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                // Only set if not already in the environment (env var takes precedence).
                if std::env::var(key.trim()).is_err() {
                    // Strip surrounding quotes if present.
                    let value = value.trim();
                    let value = value
                        .strip_prefix('"')
                        .and_then(|v| v.strip_suffix('"'))
                        .unwrap_or(value);
                    std::env::set_var(key.trim(), value);
                }
            }
        }
    }
}

/// Get the NAS password from SMB2_TEST_NAS_PASSWORD (env var or .env file).
fn nas_password() -> String {
    load_dotenv();
    std::env::var("SMB2_TEST_NAS_PASSWORD").expect(
        "SMB2_TEST_NAS_PASSWORD not set. Copy .env.example to .env and fill in your password.",
    )
}

/// The NAS share every test here uses: `SMB2_TEST_NAS_SHARE`, default
/// `smb2-scratch`.
///
/// These tests write, rename, and delete at the share's root, so they get a
/// share that holds nothing else. ❌ Never point it at `naspi`, David's main
/// share: the suite used to write `smb2_test_*` files there on every release.
/// Refused here so a stray `.env` can't bring that back.
fn nas_share() -> String {
    let share = env_opt("SMB2_TEST_NAS_SHARE").unwrap_or_else(|| "smb2-scratch".to_string());
    assert!(
        !share.eq_ignore_ascii_case("naspi"),
        "SMB2_TEST_NAS_SHARE is `naspi`, the NAS's main share. Point it at a scratch share \
         (see crates/smb2/tests/CLAUDE.md)."
    );
    share
}

/// Take a value a test needs, or skip the test saying what is missing.
///
/// `#[ignore]` already gates this whole file, so a run that gets here asked for
/// the live suite: the gear simply is not there. ❌ Don't panic instead. These
/// are exactly the boxes that get switched off — the Windows AD DC is an EC2
/// instance nobody pays to leave running — and a suite that goes red whenever
/// one is down stops being read at all, which costs it every real failure it
/// would otherwise have caught.
macro_rules! skip_unless {
    ($value:expr, $why:expr) => {
        match $value {
            Some(value) => value,
            None => {
                println!("SKIP: {}", $why);
                return;
            }
        }
    };
}

/// An environment variable's value, or `None` when it is unset or empty.
fn env_opt(key: &str) -> Option<String> {
    load_dotenv();
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

/// Get the Pi password from SMB2_TEST_PI_PASSWORD (env var or .env file).
///
/// The Pi took guest sessions once and takes a real account now, so these tests
/// need a password where they used to pass two empty strings.
fn pi_password() -> String {
    load_dotenv();
    std::env::var("SMB2_TEST_PI_PASSWORD").expect(
        "SMB2_TEST_PI_PASSWORD not set. Copy .env.example to .env and fill in your password.",
    )
}

#[tokio::test]
#[ignore]
async fn connect_and_list_directory_on_real_nas() {
    let _ = env_logger::try_init();

    let mut conn = Connection::connect(NAS_ADDR, Duration::from_secs(5))
        .await
        .expect("failed to connect to NAS");

    // Negotiate.
    conn.negotiate().await.expect("negotiate failed");

    let params = conn.params().unwrap();
    println!("Negotiated dialect: {}", params.dialect);
    println!("Max read size: {}", params.max_read_size);
    println!("Signing required: {}", params.signing_required);

    // Authenticate.
    let session = Session::setup(&mut conn, "david", &nas_password(), "")
        .await
        .expect("session setup failed");

    println!("Session ID: {}", session.session_id);

    // Connect to the scratch share.
    let tree = Tree::connect(&mut conn, &nas_share())
        .await
        .expect("tree connect failed");

    println!("Tree ID: {}", tree.tree_id);

    // List the root directory of the share.
    let entries = tree
        .list_directory(&mut conn, "")
        .await
        .expect("list directory failed");

    println!("Directory entries ({} total):", entries.len());
    for entry in entries.iter().take(10) {
        let kind = if entry.is_directory { "dir " } else { "file" };
        println!("  {} {} ({} bytes)", kind, entry.name, entry.size);
    }
    if entries.len() > 10 {
        println!("  ... and {} more", entries.len() - 10);
    }

    assert!(!entries.is_empty(), "expected at least one entry in root");

    // Disconnect.
    tree.disconnect(&mut conn)
        .await
        .expect("tree disconnect failed");
}

#[tokio::test]
#[ignore]
async fn connect_and_list_directory_on_raspberry_pi() {
    let _ = env_logger::try_init();

    let mut conn = Connection::connect(PI_ADDR, Duration::from_secs(5))
        .await
        .expect("failed to connect to Raspberry Pi");

    // Negotiate (may negotiate SMB 2.x or 3.0 depending on Pi config).
    conn.negotiate().await.expect("negotiate failed");

    let params = conn.params().unwrap();
    println!("Negotiated dialect: {}", params.dialect);
    println!("Max read size: {}", params.max_read_size);
    println!("Max transact size: {}", params.max_transact_size);
    println!("Signing required: {}", params.signing_required);

    let session = Session::setup(&mut conn, USER, &pi_password(), "")
        .await
        .expect("session setup failed");

    println!("Session ID: {}", session.session_id);

    // Connect to the "PiHDD" share.
    let tree = Tree::connect(&mut conn, "PiHDD")
        .await
        .expect("tree connect failed");

    println!("Tree ID: {}", tree.tree_id);

    // List the root directory of the share.
    let entries = tree
        .list_directory(&mut conn, "")
        .await
        .expect("list directory failed");

    println!("Directory entries ({} total):", entries.len());
    for entry in entries.iter().take(10) {
        let kind = if entry.is_directory { "dir " } else { "file" };
        println!("  {} {} ({} bytes)", kind, entry.name, entry.size);
    }
    if entries.len() > 10 {
        println!("  ... and {} more", entries.len() - 10);
    }

    assert!(!entries.is_empty(), "expected at least one entry in root");

    // Disconnect.
    tree.disconnect(&mut conn)
        .await
        .expect("tree disconnect failed");
}

/// Helper: connect, negotiate, and authenticate to the QNAP NAS.
async fn connect_to_nas() -> (Connection, Tree) {
    let mut conn = Connection::connect(NAS_ADDR, Duration::from_secs(5))
        .await
        .expect("failed to connect to NAS");

    conn.negotiate().await.expect("negotiate failed");

    let _session = Session::setup(&mut conn, "david", &nas_password(), "")
        .await
        .expect("session setup failed");

    let tree = Tree::connect(&mut conn, &nas_share())
        .await
        .expect("tree connect failed");

    (conn, tree)
}

#[tokio::test]
#[ignore]
async fn write_and_read_file_on_nas() {
    let _ = env_logger::try_init();

    let (mut conn, tree) = connect_to_nas().await;

    let test_data = b"Hello from smb2-rs integration test!";
    let test_path = "smb2_test_write_read.tmp";

    // Write the test file.
    let written = tree
        .write_file(&mut conn, test_path, test_data)
        .await
        .expect("write_file failed");
    println!("Wrote {} bytes to {}", written, test_path);
    assert_eq!(written, test_data.len() as u64);

    // Read it back.
    let data = tree
        .read_file(&mut conn, test_path)
        .await
        .expect("read_file failed");
    println!("Read {} bytes from {}", data.len(), test_path);
    assert_eq!(data, test_data);

    // Clean up: delete the file.
    tree.delete_file(&mut conn, test_path)
        .await
        .expect("delete_file failed");
    println!("Deleted {}", test_path);

    tree.disconnect(&mut conn).await.expect("disconnect failed");
}

/// A writer's own stamp holds through its close on real QNAP firmware, and
/// every read path reports it. The QNAP is Samba-based, but its build and
/// filesystem (ext4 on mdraid) aren't the Docker fixture's.
#[tokio::test]
#[ignore]
async fn nas_resumes_an_upload_from_its_checkpoint_on_a_new_connection() {
    // QNAP firmware is Samba underneath, but its own build and filesystem:
    // this proves it identifies a file on a write handle the way the Docker
    // fixture does, and gives the same identity back on a new session.
    let _ = env_logger::try_init();

    let dir = "smb2-test-resume";
    let path = "smb2-test-resume/upload.bin";
    let saved = {
        let (mut conn, tree) = connect_to_nas().await;
        let _ = tree.delete_file(&mut conn, path).await;
        let _ = tree.delete_directory(&mut conn, dir).await;
        tree.create_directory(&mut conn, dir).await.expect("mkdir");
        let tree = std::sync::Arc::new(tree);
        let mut writer = tree
            .create_file_writer(conn.clone(), path)
            .await
            .expect("create_file_writer");
        writer.write_chunk(&[1u8; 300_000]).await.unwrap();
        let saved = writer.flush_checkpoint().await.expect("checkpoint");
        writer
            .write_chunk(b"left behind by the crash")
            .await
            .unwrap();
        writer.flush_checkpoint().await.expect("second checkpoint");
        // The crash: the writer is never finished and the connection goes.
        drop(writer);
        drop(conn);
        saved
    };
    assert_eq!(saved.offset, 300_000);
    assert!(saved.identity.is_some(), "the QNAP identifies the file");

    let (mut conn, tree) = connect_to_nas().await;
    let tree = std::sync::Arc::new(tree);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut writer = loop {
        // The dead session's open shares nothing until the server notices.
        match tree.resume_file_writer(conn.clone(), path, &saved).await {
            Err(e)
                if e.kind() == smb2::ErrorKind::SharingViolation
                    && std::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            other => break other.expect("the same file resumes"),
        }
    };
    writer.write_chunk(&[2u8; 100_000]).await.unwrap();
    assert_eq!(writer.finish().await.unwrap(), 100_000);

    let data = tree.read_file_pipelined(&mut conn, path).await.unwrap();
    assert_eq!(data.len(), 400_000, "the crash's tail is trimmed");
    assert!(data[..300_000].iter().all(|&b| b == 1));
    assert!(data[300_000..].iter().all(|&b| b == 2));

    tree.delete_file(&mut conn, path).await.expect("cleanup");
    tree.delete_directory(&mut conn, dir)
        .await
        .expect("cleanup");
}

#[tokio::test]
#[ignore]
async fn nas_keeps_the_times_set_on_a_writers_handle() {
    let _ = env_logger::try_init();

    let (mut conn, tree) = connect_to_nas().await;
    let tree = std::sync::Arc::new(tree);
    let path = "smb2_test_set_times.tmp";
    let modified = smb2::pack::FileTime::from_system_time(
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_500_000_000),
    );

    let mut writer = tree
        .create_file_writer(conn.clone(), path)
        .await
        .expect("create_file_writer");
    writer.write_chunk(b"dated").await.expect("write_chunk");
    writer
        .set_times(smb2::FileTimes::new().set_modified(modified))
        .await
        .expect("set_times on the writer");
    writer.finish().await.expect("finish");

    let stat = tree.stat(&mut conn, path).await.expect("stat");
    assert_eq!(stat.modified, modified);
    let (_, info) = tree
        .read_file_compound_with_info(&mut conn, path)
        .await
        .expect("read_file_compound_with_info");
    assert_eq!(
        (info.size, info.modified, info.created),
        (5, modified, stat.created)
    );

    let created = smb2::pack::FileTime::from_system_time(
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_400_000_000),
    );
    tree.set_times(&mut conn, path, smb2::FileTimes::new().set_created(created))
        .await
        .expect("set_times by path");
    let stat = tree.stat(&mut conn, path).await.expect("stat");
    assert_eq!((stat.created, stat.modified), (created, modified));

    tree.delete_file(&mut conn, path)
        .await
        .expect("delete_file failed");
}

#[tokio::test]
#[ignore]
async fn server_side_copy_on_nas() {
    let _ = env_logger::try_init();

    let (mut conn, tree) = connect_to_nas().await;

    let src = "smb2_ssc_src.tmp";
    let dst = "smb2_ssc_dst.tmp";
    // 2 MiB: one conservative request, and under read_file's small-file range so
    // we can byte-match the result directly.
    let data: Vec<u8> = (0..2 * 1024 * 1024_usize)
        .map(|i| i.wrapping_mul(37).wrapping_add(11) as u8)
        .collect();
    tree.write_file(&mut conn, src, &data)
        .await
        .expect("write source");

    // The copy must not move the file's bytes over the wire.
    let before = {
        let m = conn.diagnostics().metrics;
        m.wire_bytes_sent + m.wire_bytes_received
    };
    let copied = tree
        .server_side_copy_file(&mut conn, src, dst)
        .await
        .expect("server-side copy on NAS");
    let after = {
        let m = conn.diagnostics().metrics;
        m.wire_bytes_sent + m.wire_bytes_received
    };
    assert_eq!(copied, data.len() as u64);
    let wire = after - before;
    println!("NAS server-side copy: {copied} bytes copied, {wire} wire bytes moved");
    assert!(
        wire < data.len() as u64 / 10,
        "server-side copy moved {wire} wire bytes for a {}-byte file",
        data.len()
    );

    let got = tree.read_file(&mut conn, dst).await.expect("read dest");
    assert_eq!(got, data, "NAS destination must byte-match the source");

    tree.delete_file(&mut conn, src).await.expect("delete src");
    tree.delete_file(&mut conn, dst).await.expect("delete dst");
    tree.disconnect(&mut conn).await.expect("disconnect failed");
}

#[tokio::test]
#[ignore]
async fn read_file_compound_on_nas() {
    let _ = env_logger::try_init();

    let (mut conn, tree) = connect_to_nas().await;

    // Write a small test file.
    let test_path = "smb2_test_compound.tmp";
    let test_data = b"compound read test data 1234567890";
    tree.write_file(&mut conn, test_path, test_data)
        .await
        .expect("write_file failed");

    // Read via compound (1 round-trip).
    let start = std::time::Instant::now();
    let compound_data = tree
        .read_file_compound(&mut conn, test_path)
        .await
        .expect("read_file_compound failed");
    let compound_elapsed = start.elapsed();

    assert_eq!(compound_data, test_data);
    println!(
        "Compound read: {} bytes in {:?}",
        compound_data.len(),
        compound_elapsed
    );

    // Read via sequential (3 round-trips) for comparison.
    let start = std::time::Instant::now();
    let sequential_data = tree
        .read_file(&mut conn, test_path)
        .await
        .expect("read_file (sequential) failed");
    let sequential_elapsed = start.elapsed();

    assert_eq!(sequential_data, test_data);
    println!(
        "Sequential read: {} bytes in {:?}",
        sequential_data.len(),
        sequential_elapsed
    );

    if compound_elapsed < sequential_elapsed {
        println!(
            "Compound was {:.1}x faster",
            sequential_elapsed.as_secs_f64() / compound_elapsed.as_secs_f64()
        );
    }

    // Clean up.
    tree.delete_file(&mut conn, test_path)
        .await
        .expect("delete_file failed");

    tree.disconnect(&mut conn).await.expect("disconnect failed");
}

/// Create `dir/MixedCase Name.txt`, resolve it through a case-mismatched
/// path (plainly and through a `FileReader`), and clean up.
async fn resolve_names_the_stored_file(conn: &mut Connection, tree: Tree, dir: &str) {
    let stored = format!("{dir}/MixedCase Name.txt");
    let asked = format!("{}/mixedcase name.TXT", dir.to_uppercase());
    let _ = tree.create_directory(conn, dir).await;
    tree.write_file(conn, &stored, b"resolve")
        .await
        .expect("write_file failed");

    let resolved = tree.resolve(conn, &asked).await.expect("resolve failed");
    println!("resolve {asked:?} -> {:?}", resolved.path);
    assert_eq!(resolved.path, stored);
    assert_eq!(resolved.info.size, 7);
    assert!(resolved.identity.is_some());

    let tree = std::sync::Arc::new(tree);
    let reader = tree
        .open_file_reader(conn.clone(), &asked)
        .await
        .expect("open_file_reader failed");
    assert_eq!(reader.resolved_path(), Some(stored.as_str()));
    reader.close().await.unwrap();

    tree.delete_file(conn, &stored).await.expect("delete_file");
    tree.delete_directory(conn, dir).await.expect("delete dir");
}

#[tokio::test]
#[ignore]
async fn resolve_on_nas() {
    let _ = env_logger::try_init();
    let (mut conn, tree) = connect_to_nas().await;
    resolve_names_the_stored_file(&mut conn, tree, "smb2-resolve-Dir").await;
}

#[tokio::test]
#[ignore]
async fn resolve_on_raspberry_pi() {
    let _ = env_logger::try_init();
    let mut conn = Connection::connect(PI_ADDR, Duration::from_secs(5))
        .await
        .expect("failed to connect to Raspberry Pi");
    conn.negotiate().await.expect("negotiate failed");
    Session::setup(&mut conn, USER, &pi_password(), "")
        .await
        .expect("session setup failed");
    let tree = Tree::connect(&mut conn, "PiHDD")
        .await
        .expect("tree connect failed");
    resolve_names_the_stored_file(&mut conn, tree, "smb2-resolve-Dir").await;
}

/// Read-only: the listing and `stat` agree on every root entry's Hidden,
/// Read-only, and Directory attributes, and Directory agrees with
/// `is_directory`. Writes nothing.
#[tokio::test]
#[ignore]
async fn listing_and_stat_agree_on_attributes_on_nas() {
    let _ = env_logger::try_init();
    let (mut conn, tree) = connect_to_nas().await;

    let entries = tree
        .list_directory(&mut conn, "")
        .await
        .expect("list_directory failed");
    let mut checked = 0;
    for entry in entries.iter().filter(|e| e.name != "." && e.name != "..") {
        let a = entry.attributes;
        assert_eq!(a.is_directory(), entry.is_directory, "{}", entry.name);
        // Other tests create and delete scratch files in the root concurrently,
        // so an entry can vanish between the listing and its `stat`.
        let stat = match tree.stat(&mut conn, &entry.name).await {
            Ok(stat) => stat,
            Err(e) if e.kind() == smb2::ErrorKind::NotFound => continue,
            Err(e) => panic!("stat {}: {e}", entry.name),
        };
        let s = stat.attributes;
        assert_eq!(
            (s.is_hidden(), s.is_readonly(), s.is_directory()),
            (a.is_hidden(), a.is_readonly(), a.is_directory()),
            "{}: listed {a:?}, stat {s:?}",
            entry.name
        );
        if a.is_hidden() || a.is_readonly() {
            println!("  {} {:?}", entry.name, a);
        }
        checked += 1;
    }
    println!("{checked} entries agree");
    assert!(checked > 0, "expected at least one entry in root");

    tree.disconnect(&mut conn).await.expect("disconnect failed");
}

#[tokio::test]
#[ignore]
async fn stat_file_on_nas() {
    let _ = env_logger::try_init();

    let (mut conn, tree) = connect_to_nas().await;

    // First write a test file so we have something to stat.
    let test_path = "smb2_test_stat.tmp";
    let test_data = b"stat test content";
    tree.write_file(&mut conn, test_path, test_data)
        .await
        .expect("write_file failed");

    let info = tree.stat(&mut conn, test_path).await.expect("stat failed");

    println!(
        "Stat {}: size={}, is_dir={}",
        test_path, info.size, info.is_directory
    );
    assert_eq!(info.size, test_data.len() as u64);
    assert!(!info.is_directory);

    // Clean up.
    tree.delete_file(&mut conn, test_path)
        .await
        .expect("delete_file failed");

    tree.disconnect(&mut conn).await.expect("disconnect failed");
}

#[tokio::test]
#[ignore]
async fn create_and_delete_directory_on_nas() {
    let _ = env_logger::try_init();

    let (mut conn, tree) = connect_to_nas().await;

    let dir_path = "smb2_test_dir_tmp";

    // Create the directory.
    tree.create_directory(&mut conn, dir_path)
        .await
        .expect("create_directory failed");
    println!("Created directory {}", dir_path);

    // Verify it exists by statting it.
    let info = tree.stat(&mut conn, dir_path).await.expect("stat failed");
    assert!(info.is_directory, "expected a directory");

    // Delete the directory.
    tree.delete_directory(&mut conn, dir_path)
        .await
        .expect("delete_directory failed");
    println!("Deleted directory {}", dir_path);

    tree.disconnect(&mut conn).await.expect("disconnect failed");
}

#[tokio::test]
#[ignore]
async fn list_shares_on_nas() {
    let _ = env_logger::try_init();

    let mut conn = Connection::connect(NAS_ADDR, Duration::from_secs(5))
        .await
        .expect("failed to connect to NAS");

    conn.negotiate().await.expect("negotiate failed");

    let _session = Session::setup(&mut conn, "david", &nas_password(), "")
        .await
        .expect("session setup failed");

    let shares = list_shares(&mut conn).await.expect("list_shares failed");

    println!("Shares ({} total):", shares.len());
    for share in &shares {
        println!(
            "  {} (type=0x{:08X}) - {}",
            share.name, share.share_type, share.comment
        );
    }

    // Verify that the scratch share is in the list.
    assert!(
        shares.iter().any(|s| s.name == nas_share()),
        "expected the scratch share in the list"
    );
}

#[tokio::test]
#[ignore]
async fn list_shares_on_raspberry_pi() {
    let _ = env_logger::try_init();

    let mut conn = Connection::connect(PI_ADDR, Duration::from_secs(5))
        .await
        .expect("failed to connect to Raspberry Pi");

    conn.negotiate().await.expect("negotiate failed");

    let _session = Session::setup(&mut conn, USER, &pi_password(), "")
        .await
        .expect("session setup failed");

    let shares = list_shares(&mut conn).await.expect("list_shares failed");

    println!("Shares on Pi ({} total):", shares.len());
    for share in &shares {
        println!(
            "  {} (type=0x{:08X}) - {}",
            share.name, share.share_type, share.comment
        );
    }

    assert!(!shares.is_empty(), "expected at least one share");
}

// ── SmbClient-based tests ─────────────────────────────────────────────

/// Helper: create an SmbClient connected to the QNAP NAS.
async fn connect_client_to_nas() -> SmbClient {
    SmbClient::connect(ClientConfig {
        addr: NAS_ADDR.to_string(),
        timeout: Duration::from_secs(5),
        username: "david".to_string(),
        password: nas_password(),
        domain: String::new(),
        auto_reconnect: false,
        compression: true,
        dfs_enabled: true,
        dfs_target_overrides: std::collections::HashMap::new(),
        connect_options: None,
        ..Default::default()
    })
    .await
    .expect("SmbClient::connect failed")
}

#[tokio::test]
#[ignore]
async fn smb_client_connect_and_list_directory() {
    let _ = env_logger::try_init();

    let mut client = connect_client_to_nas().await;

    let params = client.params().unwrap();
    println!("Dialect: {}", params.dialect);
    println!("Session ID: {}", client.session().session_id);

    // Connect to the scratch share.
    let tree = client
        .connect_share(&nas_share())
        .await
        .expect("connect_share failed");
    println!("Tree ID: {}", tree.tree_id);

    // List root directory.
    let entries = tree
        .list_directory(client.connection_mut(), "")
        .await
        .expect("list_directory failed");

    println!("Directory entries ({} total):", entries.len());
    for entry in entries.iter().take(10) {
        let kind = if entry.is_directory { "dir " } else { "file" };
        println!("  {} {} ({} bytes)", kind, entry.name, entry.size);
    }

    assert!(!entries.is_empty(), "expected at least one entry");

    tree.disconnect(client.connection_mut())
        .await
        .expect("disconnect failed");
}

#[tokio::test]
#[ignore]
async fn smb_client_list_shares() {
    let _ = env_logger::try_init();

    let mut client = connect_client_to_nas().await;

    let shares = client.list_shares().await.expect("list_shares failed");

    println!("Shares ({} total):", shares.len());
    for share in &shares {
        println!("  {} - {}", share.name, share.comment);
    }

    assert!(
        shares.iter().any(|s| s.name == nas_share()),
        "expected the scratch share in the list"
    );
}

#[tokio::test]
#[ignore]
async fn pipelined_read_large_file() {
    let _ = env_logger::try_init();

    let (mut conn, tree) = connect_to_nas().await;

    // Create a 1 MB test file on the NAS.
    let test_path = "smb2_test_pipelined_read.tmp";
    let test_data: Vec<u8> = (0..1_048_576).map(|i| (i % 251) as u8).collect();

    let written = tree
        .write_file(&mut conn, test_path, &test_data)
        .await
        .expect("write_file failed");
    println!("Setup: wrote {} bytes to {}", written, test_path);

    // Read it back with pipelined I/O.
    let start = std::time::Instant::now();
    let data = tree
        .read_file_pipelined(&mut conn, test_path)
        .await
        .expect("read_file_pipelined failed");
    let elapsed = start.elapsed();

    println!(
        "Pipelined read: {} bytes in {:.2?} ({:.1} MB/s)",
        data.len(),
        elapsed,
        data.len() as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64()
    );

    assert_eq!(data.len(), test_data.len(), "size mismatch");
    assert_eq!(data, test_data, "content mismatch");

    // Compare with sequential read for timing.
    let start_seq = std::time::Instant::now();
    let data_seq = tree
        .read_file(&mut conn, test_path)
        .await
        .expect("read_file (sequential) failed");
    let elapsed_seq = start_seq.elapsed();

    println!(
        "Sequential read: {} bytes in {:.2?} ({:.1} MB/s)",
        data_seq.len(),
        elapsed_seq,
        data_seq.len() as f64 / (1024.0 * 1024.0) / elapsed_seq.as_secs_f64()
    );

    // Clean up.
    tree.delete_file(&mut conn, test_path)
        .await
        .expect("delete_file failed");

    tree.disconnect(&mut conn).await.expect("disconnect failed");
}

#[tokio::test]
#[ignore]
async fn pipelined_write_large_file() {
    let _ = env_logger::try_init();

    let (mut conn, tree) = connect_to_nas().await;

    let test_path = "smb2_test_pipelined_write.tmp";
    let test_data: Vec<u8> = (0..1_048_576).map(|i| (i % 199) as u8).collect();

    // Write with pipelined I/O.
    let start = std::time::Instant::now();
    let written = tree
        .write_file_pipelined(&mut conn, test_path, &test_data)
        .await
        .expect("write_file_pipelined failed");
    let elapsed = start.elapsed();

    println!(
        "Pipelined write: {} bytes in {:.2?} ({:.1} MB/s)",
        written,
        elapsed,
        written as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64()
    );

    assert_eq!(written, test_data.len() as u64);

    // Read it back (sequential is fine) and verify.
    let data = tree
        .read_file(&mut conn, test_path)
        .await
        .expect("read_file failed");

    assert_eq!(data.len(), test_data.len(), "size mismatch");
    assert_eq!(data, test_data, "content mismatch");

    // Clean up.
    tree.delete_file(&mut conn, test_path)
        .await
        .expect("delete_file failed");

    tree.disconnect(&mut conn).await.expect("disconnect failed");
}

#[tokio::test]
#[ignore]
async fn reconnect_after_disconnect() {
    let _ = env_logger::try_init();

    let mut client = connect_client_to_nas().await;

    // Verify it works: list a directory.
    let tree = client
        .connect_share(&nas_share())
        .await
        .expect("connect_share failed");
    let entries = tree
        .list_directory(client.connection_mut(), "")
        .await
        .expect("list_directory failed");
    println!("Before reconnect: {} entries", entries.len());
    assert!(!entries.is_empty());
    tree.disconnect(client.connection_mut())
        .await
        .expect("disconnect failed");

    // Reconnect.
    client.reconnect().await.expect("reconnect failed");
    println!(
        "Reconnected, new session_id={}",
        client.session().session_id
    );

    // Verify it works again: list the same directory.
    let tree2 = client
        .connect_share(&nas_share())
        .await
        .expect("connect_share failed after reconnect");
    let entries2 = tree2
        .list_directory(client.connection_mut(), "")
        .await
        .expect("list_directory failed after reconnect");
    println!("After reconnect: {} entries", entries2.len());
    assert!(!entries2.is_empty());
    tree2
        .disconnect(client.connection_mut())
        .await
        .expect("disconnect failed");
}

#[tokio::test]
#[ignore]
async fn streaming_download_large_file() {
    let _ = env_logger::try_init();

    let mut client = connect_client_to_nas().await;
    let tree = client
        .connect_share(&nas_share())
        .await
        .expect("connect_share failed");

    // Write a 1 MB test file.
    let test_path = "smb2_test_streaming_download.tmp";
    let test_data: Vec<u8> = (0..1_048_576).map(|i| (i % 251) as u8).collect();

    client
        .write_file(&tree, test_path, &test_data)
        .await
        .expect("write_file failed");
    println!("Setup: wrote {} bytes", test_data.len());

    // Download it with the streaming API.
    let mut download = client
        .download(&tree, test_path)
        .await
        .expect("download failed");
    assert_eq!(download.size(), test_data.len() as u64);
    println!("Downloading {} bytes...", download.size());

    let mut received = Vec::new();
    let mut chunk_count = 0u32;
    while let Some(chunk) = download.next_chunk().await {
        let bytes = chunk.expect("next_chunk failed");
        assert!(!bytes.is_empty(), "received empty chunk");
        received.extend_from_slice(&bytes);
        chunk_count += 1;
        println!(
            "  chunk {}: {} bytes, progress={:.1}%",
            chunk_count,
            bytes.len(),
            download.progress().percent()
        );
    }

    // Verify progress reached 100%.
    assert!(
        (download.progress().fraction() - 1.0).abs() < f64::EPSILON,
        "expected progress to reach 1.0, got {}",
        download.progress().fraction()
    );

    // Verify at least one chunk was received.
    // Note: the number of chunks depends on the server's max_read_size.
    // A server with max_read_size >= 1 MB will deliver the file in one chunk.
    assert!(
        chunk_count >= 1,
        "expected at least one chunk, got {}",
        chunk_count
    );

    // Verify data integrity.
    assert_eq!(received.len(), test_data.len(), "size mismatch");
    assert_eq!(received, test_data, "content mismatch");

    // The download auto-closed the file handle after the last chunk.
    // Drop the download to release the borrow on the connection.
    drop(download);

    // Clean up.
    client
        .delete_file(&tree, test_path)
        .await
        .expect("delete_file failed");
    client
        .disconnect_share(&tree)
        .await
        .expect("disconnect failed");
}

#[tokio::test]
#[ignore]
async fn write_with_progress_and_cancel() {
    let _ = env_logger::try_init();

    let mut client = connect_client_to_nas().await;
    let mut tree = client
        .connect_share(&nas_share())
        .await
        .expect("connect_share failed");

    // Write a file with progress callback, verifying progress updates.
    let test_path = "smb2_test_write_progress.tmp";
    let test_data: Vec<u8> = (0..1_048_576).map(|i| (i % 199) as u8).collect();

    let mut progress_updates = Vec::new();
    let written = client
        .write_file_with_progress(&tree, test_path, &test_data, |progress| {
            println!(
                "  progress: {}/{} ({:.1}%)",
                progress.bytes_transferred,
                progress.total_bytes.unwrap_or(0),
                progress.percent()
            );
            progress_updates.push(progress.bytes_transferred);
            ControlFlow::Continue(())
        })
        .await
        .expect("write_file_with_progress failed");

    assert_eq!(written, test_data.len() as u64);
    assert!(
        !progress_updates.is_empty(),
        "expected at least one progress update"
    );

    // Verify the data was written correctly by reading it back.
    let readback = client
        .read_file(&mut tree, test_path)
        .await
        .expect("read_file failed");
    assert_eq!(
        readback, test_data,
        "content mismatch after write_with_progress"
    );

    // Clean up the first file.
    client
        .delete_file(&tree, test_path)
        .await
        .expect("delete_file failed");

    // Write another file, cancel at ~50%.
    let cancel_path = "smb2_test_write_cancel.tmp";
    let half = test_data.len() as u64 / 2;
    let result = client
        .write_file_with_progress(&tree, cancel_path, &test_data, |progress| {
            if progress.bytes_transferred >= half {
                println!("  cancelling at {:.1}%", progress.percent());
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })
        .await;

    // Verify Error::Cancelled was returned.
    match result {
        Err(smb2::Error::Cancelled) => println!("  correctly received Error::Cancelled"),
        other => panic!("expected Error::Cancelled, got {:?}", other),
    }

    // The partially written file may or may not exist. Try to clean up.
    let _ = client.delete_file(&tree, cancel_path).await;

    client
        .disconnect_share(&tree)
        .await
        .expect("disconnect failed");
}

#[tokio::test]
#[ignore]
async fn write_file_compound_on_nas() {
    let _ = env_logger::try_init();

    let (mut conn, tree) = connect_to_nas().await;

    let test_path = "smb2_test_compound_write.tmp";
    let test_data = b"compound write test data 1234567890";

    // Write via compound (1 round-trip).
    let start = std::time::Instant::now();
    let written = tree
        .write_file_compound(&mut conn, test_path, test_data)
        .await
        .expect("write_file_compound failed");
    let compound_elapsed = start.elapsed();

    assert_eq!(written, test_data.len() as u64);
    println!(
        "Compound write: {} bytes in {:?}",
        written, compound_elapsed
    );

    // Read it back to verify data integrity.
    let data = tree
        .read_file(&mut conn, test_path)
        .await
        .expect("read_file failed");
    assert_eq!(data, test_data);
    println!("Read back verified: {} bytes match", data.len());

    // Also test empty file via compound.
    let empty_path = "smb2_test_compound_write_empty.tmp";
    let empty_written = tree
        .write_file_compound(&mut conn, empty_path, b"")
        .await
        .expect("write_file_compound (empty) failed");
    assert_eq!(empty_written, 0);

    let empty_data = tree
        .read_file(&mut conn, empty_path)
        .await
        .expect("read empty file failed");
    assert!(empty_data.is_empty());

    // Clean up.
    tree.delete_file(&mut conn, test_path)
        .await
        .expect("delete_file failed");
    tree.delete_file(&mut conn, empty_path)
        .await
        .expect("delete empty file failed");

    tree.disconnect(&mut conn).await.expect("disconnect failed");
}

#[tokio::test]
#[ignore]
async fn debug_rapid_pipelined_writes() {
    let _ = env_logger::try_init();

    let config = ClientConfig {
        addr: NAS_ADDR.into(),
        timeout: Duration::from_secs(5),
        username: "david".into(),
        password: nas_password(),
        domain: String::new(),
        auto_reconnect: false,
        compression: true,
        dfs_enabled: true,
        dfs_target_overrides: std::collections::HashMap::new(),
        connect_options: None,
        ..Default::default()
    };

    let mut client = SmbClient::connect(config).await.expect("connect failed");
    let share = client
        .connect_share(&nas_share())
        .await
        .expect("tree failed");

    eprintln!("Connected. Credits: {}", client.credits());

    let data = vec![0xAA; 100 * 1024]; // 100 KB

    for i in 0..20 {
        let path = format!("_test/smb2_diag_{}.tmp", i);
        let start = std::time::Instant::now();

        let result = tokio::time::timeout(
            Duration::from_secs(10),
            client.write_file_pipelined(&share, &path, &data),
        )
        .await;

        match result {
            Ok(Ok(n)) => eprintln!(
                "  [{}] wrote {} bytes in {:?}, credits={}",
                i,
                n,
                start.elapsed(),
                client.credits()
            ),
            Ok(Err(e)) => {
                eprintln!("  [{}] WRITE ERROR: {}", i, e);
                break;
            }
            Err(_) => {
                eprintln!("  [{}] TIMEOUT after 10s, credits={}", i, client.credits());
                break;
            }
        }
    }

    // Cleanup
    for i in 0..20 {
        let path = format!("_test/smb2_diag_{}.tmp", i);
        let _ = client.delete_file(&share, &path).await;
    }
    let _ = client.disconnect_share(&share).await;
}

#[tokio::test]
#[ignore]
async fn micro_benchmark_smb2_vs_native() {
    let _ = env_logger::try_init();

    // --- smb2 setup ---
    let config = ClientConfig {
        addr: NAS_ADDR.into(),
        timeout: Duration::from_secs(5),
        username: "david".into(),
        password: nas_password(),
        domain: String::new(),
        auto_reconnect: false,
        compression: true,
        dfs_enabled: true,
        dfs_target_overrides: std::collections::HashMap::new(),
        connect_options: None,
        ..Default::default()
    };
    let mut client = SmbClient::connect(config).await.expect("connect");
    let mut share = client.connect_share(&nas_share()).await.expect("tree");

    let _ = client.create_directory(&share, "_test/smb2_bench").await;

    let file_count = 50;
    let file_size = 100 * 1024; // 100 KB
    let data = vec![0x42u8; file_size];

    // --- UPLOAD (smb2) ---
    let start = std::time::Instant::now();
    for i in 0..file_count {
        let path = format!("_test/smb2_bench/f_{}.bin", i);
        client
            .write_file_pipelined(&share, &path, &data)
            .await
            .expect("write");
    }
    let smb2_upload = start.elapsed();

    // --- LIST (smb2) ---
    let start = std::time::Instant::now();
    let entries = client
        .list_directory(&mut share, "_test/smb2_bench")
        .await
        .expect("list");
    let smb2_list = start.elapsed();
    assert!(
        entries.len() >= file_count,
        "expected {} entries, got {}",
        file_count,
        entries.len()
    );

    // --- DOWNLOAD (smb2) ---
    // Use sequential read for files that fit in one MaxReadSize chunk,
    // pipelined for larger files.
    let max_read = client
        .params()
        .map(|p| p.max_read_size as usize)
        .unwrap_or(65536);
    let start = std::time::Instant::now();
    for i in 0..file_count {
        let path = format!("_test/smb2_bench/f_{}.bin", i);
        let d = if file_size <= max_read {
            client.read_file(&mut share, &path).await.expect("read")
        } else {
            client
                .read_file_pipelined(&mut share, &path)
                .await
                .expect("read")
        };
        assert_eq!(d.len(), file_size);
    }
    let smb2_download = start.elapsed();

    // --- DELETE (smb2) ---
    let start = std::time::Instant::now();
    for i in 0..file_count {
        let path = format!("_test/smb2_bench/f_{}.bin", i);
        client.delete_file(&share, &path).await.expect("delete");
    }
    let smb2_delete = start.elapsed();

    // --- NATIVE (via OS mount) ---
    // The scratch share mounted by macOS, when it is (`SMB2_TEST_NAS_MOUNT`).
    let mount = env_opt("SMB2_TEST_NAS_MOUNT").unwrap_or_default();
    let mount_path = std::path::Path::new(&mount).join("_test/smb2_bench_native");
    let mount_path = mount_path.as_path();
    let native_available = !mount.is_empty() && std::path::Path::new(&mount).exists();

    let (nat_upload, nat_list, nat_download, nat_delete) = if native_available {
        let _ = std::fs::create_dir_all(mount_path);

        let start = std::time::Instant::now();
        for i in 0..file_count {
            let p = mount_path.join(format!("f_{}.bin", i));
            std::fs::write(&p, &data).expect("native write");
        }
        let nu = start.elapsed();

        let start = std::time::Instant::now();
        let n = std::fs::read_dir(mount_path).unwrap().count();
        let nl = start.elapsed();
        assert!(n >= file_count);

        let start = std::time::Instant::now();
        for i in 0..file_count {
            let p = mount_path.join(format!("f_{}.bin", i));
            let d = std::fs::read(&p).expect("native read");
            assert_eq!(d.len(), file_size);
        }
        let nd = start.elapsed();

        let start = std::time::Instant::now();
        for i in 0..file_count {
            let p = mount_path.join(format!("f_{}.bin", i));
            std::fs::remove_file(&p).expect("native delete");
        }
        let ndel = start.elapsed();
        let _ = std::fs::remove_dir(mount_path);

        (nu, nl, nd, ndel)
    } else {
        eprintln!(
            "WARNING: SMB2_TEST_NAS_MOUNT not set or not mounted, skipping native comparison"
        );
        (
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
        )
    };

    // Cleanup
    let _ = client.delete_directory(&share, "_test/smb2_bench").await;
    let _ = client.disconnect_share(&share).await;

    // Results
    let total_mb = (file_count * file_size) as f64 / (1024.0 * 1024.0);
    println!("\n╔══════════════════════════════════════════════════════════╗");
    println!(
        "║  MICRO BENCHMARK: {} × {} KB = {:.1} MB          ║",
        file_count,
        file_size / 1024,
        total_mb
    );
    println!("╚══════════════════════════════════════════════════════════╝\n");
    println!("┌────────────┬────────────┬────────────┬──────────┐");
    println!("│ operation  │ native     │ smb2       │ ratio    │");
    println!("├────────────┼────────────┼────────────┼──────────┤");

    let ops = [
        ("upload", nat_upload, smb2_upload),
        ("list", nat_list, smb2_list),
        ("download", nat_download, smb2_download),
        ("delete", nat_delete, smb2_delete),
    ];

    for (name, nat, smb2) in &ops {
        let ratio = if nat.as_secs_f64() > 0.0 {
            format!("{:.2}x", smb2.as_secs_f64() / nat.as_secs_f64())
        } else {
            "N/A".to_string()
        };
        println!(
            "│ {:<10} │ {:>8.0?} │ {:>8.0?} │ {:>8} │",
            name, nat, smb2, ratio
        );
    }
    println!("└────────────┴────────────┴────────────┴──────────┘");
    println!("\nRatio < 1.0 means smb2 is faster than native.");
}

#[tokio::test]
#[ignore]
async fn compound_read_and_write_on_raspberry_pi() {
    let _ = env_logger::try_init();

    let mut conn = Connection::connect(PI_ADDR, Duration::from_secs(5))
        .await
        .expect("failed to connect to Pi");
    conn.negotiate().await.expect("negotiate failed");

    let session = Session::setup(&mut conn, USER, &pi_password(), "")
        .await
        .expect("session setup failed");

    println!(
        "Pi: dialect={}, sign={}",
        conn.params().unwrap().dialect,
        session.should_sign
    );

    let tree = smb2::Tree::connect(&mut conn, "PiHDD")
        .await
        .expect("tree connect failed");

    // Compound write
    let test_data = b"Pi compound test 1234567890";
    let start = std::time::Instant::now();
    tree.write_file_compound(&mut conn, "smb2_pi_compound.tmp", test_data)
        .await
        .expect("compound write failed");
    println!("Pi compound write: {:?}", start.elapsed());

    // Compound read
    let start = std::time::Instant::now();
    let read_back = tree
        .read_file_compound(&mut conn, "smb2_pi_compound.tmp")
        .await
        .expect("compound read failed");
    println!("Pi compound read: {:?}", start.elapsed());

    assert_eq!(read_back, test_data, "data mismatch on Pi");
    println!("Pi compound read/write verified!");

    // Cleanup (best-effort -- Pi sometimes drops connection after compound)
    let _ = tree.delete_file(&mut conn, "smb2_pi_compound.tmp").await;
    let _ = tree.disconnect(&mut conn).await;
}

// ── Streaming upload tests ────────────────────────────────────────────

#[tokio::test]
#[ignore]
async fn streaming_upload_large_file() {
    let _ = env_logger::try_init();

    let mut client = connect_client_to_nas().await;
    let mut tree = client
        .connect_share(&nas_share())
        .await
        .expect("connect_share failed");

    // Write a 2 MB file via streaming upload (must exceed MaxWriteSize=1MB
    // to trigger chunked path instead of compound).
    let test_path = "smb2_test_streaming_upload.tmp";
    let test_data: Vec<u8> = (0..2_097_152).map(|i| (i % 251) as u8).collect();

    let mut upload = client
        .upload(&tree, test_path, &test_data)
        .await
        .expect("upload failed");
    assert_eq!(upload.total_bytes(), test_data.len() as u64);
    println!("Uploading {} bytes...", upload.total_bytes());

    let mut chunk_count = 0u32;
    while upload
        .write_next_chunk()
        .await
        .expect("write_next_chunk failed")
    {
        chunk_count += 1;
        println!(
            "  chunk {}: progress={:.1}%",
            chunk_count,
            upload.progress().percent()
        );
    }

    // Verify progress reached 100%.
    assert!(
        (upload.progress().fraction() - 1.0).abs() < f64::EPSILON,
        "expected progress to reach 1.0, got {}",
        upload.progress().fraction()
    );

    // Large file should have taken multiple chunks.
    assert!(
        chunk_count >= 1,
        "expected at least one progress update for large file, got {}",
        chunk_count
    );
    println!("Upload complete in {} chunks", chunk_count);

    // Release the borrow on connection.
    drop(upload);

    // Read back and verify.
    let readback = client
        .read_file(&mut tree, test_path)
        .await
        .expect("read_file failed");
    assert_eq!(readback.len(), test_data.len(), "size mismatch");
    assert_eq!(readback, test_data, "content mismatch");
    println!("Read back verified: {} bytes match", readback.len());

    // Clean up.
    client
        .delete_file(&tree, test_path)
        .await
        .expect("delete_file failed");
    client
        .disconnect_share(&tree)
        .await
        .expect("disconnect failed");
}

#[tokio::test]
#[ignore]
async fn streaming_upload_small_file_uses_compound() {
    let _ = env_logger::try_init();

    let mut client = connect_client_to_nas().await;
    let mut tree = client
        .connect_share(&nas_share())
        .await
        .expect("connect_share failed");

    let test_path = "smb2_test_streaming_upload_small.tmp";
    let test_data = b"small file via streaming upload API";

    let mut upload = client
        .upload(&tree, test_path, test_data)
        .await
        .expect("upload failed");
    assert_eq!(upload.total_bytes(), test_data.len() as u64);

    // Small file should be done immediately (compound write in constructor).
    let has_more = upload
        .write_next_chunk()
        .await
        .expect("write_next_chunk failed");
    assert!(
        !has_more,
        "expected write_next_chunk to return false for small file"
    );

    // Progress should be 100%.
    assert!(
        (upload.progress().fraction() - 1.0).abs() < f64::EPSILON,
        "expected progress to reach 1.0, got {}",
        upload.progress().fraction()
    );
    println!("Small file upload complete (compound, no chunks needed)");

    // Release the borrow.
    drop(upload);

    // Read back and verify.
    let readback = client
        .read_file(&mut tree, test_path)
        .await
        .expect("read_file failed");
    assert_eq!(readback, test_data.as_slice(), "content mismatch");
    println!("Read back verified: {} bytes match", readback.len());

    // Clean up.
    client
        .delete_file(&tree, test_path)
        .await
        .expect("delete_file failed");
    client
        .disconnect_share(&tree)
        .await
        .expect("disconnect failed");
}

/// Helper: create an SmbClient connected to the Raspberry Pi.
async fn connect_client_to_pi() -> SmbClient {
    SmbClient::connect(ClientConfig {
        addr: PI_ADDR.to_string(),
        timeout: Duration::from_secs(5),
        username: USER.to_string(),
        password: pi_password(),
        domain: String::new(),
        auto_reconnect: false,
        compression: true,
        dfs_enabled: true,
        dfs_target_overrides: std::collections::HashMap::new(),
        connect_options: None,
        ..Default::default()
    })
    .await
    .expect("SmbClient::connect to Pi failed")
}

#[tokio::test]
#[ignore]
async fn streaming_upload_and_download_on_pi() {
    let _ = env_logger::try_init();

    let mut client = connect_client_to_pi().await;
    let mut tree = client
        .connect_share("PiHDD")
        .await
        .expect("connect_share failed");

    let test_path = "smb2_test_stream_roundtrip.tmp";
    let test_data = b"streaming roundtrip test on Pi 1234567890";

    // Upload via streaming API.
    let mut upload = client
        .upload(&tree, test_path, test_data)
        .await
        .expect("upload failed");

    while upload
        .write_next_chunk()
        .await
        .expect("write_next_chunk failed")
    {
        println!("  upload progress: {:.1}%", upload.progress().percent());
    }
    println!(
        "Upload complete: {} bytes, progress={:.1}%",
        upload.total_bytes(),
        upload.progress().percent()
    );

    // Release the borrow.
    drop(upload);

    // Download via read_file (compound) -- simpler and more robust for
    // small files on Pi which sometimes resets streaming connections.
    let received = client
        .read_file(&mut tree, test_path)
        .await
        .expect("read_file failed");

    // Verify contents match.
    assert_eq!(
        received,
        test_data.as_slice(),
        "content mismatch after roundtrip"
    );
    println!("Roundtrip verified: {} bytes match", received.len());

    // Clean up (best-effort).
    let _ = client.delete_file(&tree, test_path).await;
    let _ = client.disconnect_share(&tree).await;
}

#[tokio::test]
#[ignore]
async fn fs_info_on_nas() {
    let _ = env_logger::try_init();

    let mut client = connect_client_to_nas().await;
    let mut tree = client
        .connect_share(&nas_share())
        .await
        .expect("connect_share failed");

    let info = client.fs_info(&mut tree).await.expect("fs_info failed");

    assert!(info.total_bytes > 0, "total_bytes should be positive");
    assert!(info.free_bytes > 0, "free_bytes should be positive");
    assert!(
        info.free_bytes <= info.total_bytes,
        "free_bytes should not exceed total_bytes"
    );
    assert!(
        info.total_free_bytes > 0,
        "total_free_bytes should be positive"
    );
    assert!(
        info.bytes_per_sector > 0,
        "bytes_per_sector should be positive"
    );
    assert!(
        info.sectors_per_unit > 0,
        "sectors_per_unit should be positive"
    );

    let total_gb = info.total_bytes as f64 / 1_000_000_000.0;
    let free_gb = info.free_bytes as f64 / 1_000_000_000.0;
    println!(
        "QNAP: {:.1} GB total, {:.1} GB free ({:.1}% used)",
        total_gb,
        free_gb,
        (1.0 - free_gb / total_gb) * 100.0
    );
    println!(
        "  bytes_per_sector={}, sectors_per_unit={}",
        info.bytes_per_sector, info.sectors_per_unit
    );

    let _ = client.disconnect_share(&tree).await;
}

#[tokio::test]
#[ignore]
async fn fs_info_on_pi() {
    let _ = env_logger::try_init();

    let mut client = connect_client_to_pi().await;
    let mut tree = client
        .connect_share("PiHDD")
        .await
        .expect("connect_share failed");

    let info = client.fs_info(&mut tree).await.expect("fs_info failed");

    assert!(info.total_bytes > 0, "total_bytes should be positive");
    assert!(info.free_bytes > 0, "free_bytes should be positive");
    assert!(
        info.free_bytes <= info.total_bytes,
        "free_bytes should not exceed total_bytes"
    );
    assert!(
        info.total_free_bytes > 0,
        "total_free_bytes should be positive"
    );
    assert!(
        info.bytes_per_sector > 0,
        "bytes_per_sector should be positive"
    );
    assert!(
        info.sectors_per_unit > 0,
        "sectors_per_unit should be positive"
    );

    let total_gb = info.total_bytes as f64 / 1_000_000_000.0;
    let free_gb = info.free_bytes as f64 / 1_000_000_000.0;
    println!(
        "Pi: {:.1} GB total, {:.1} GB free ({:.1}% used)",
        total_gb,
        free_gb,
        (1.0 - free_gb / total_gb) * 100.0
    );
    println!(
        "  bytes_per_sector={}, sectors_per_unit={}",
        info.bytes_per_sector, info.sectors_per_unit
    );

    let _ = client.disconnect_share(&tree).await;
}

// ── File watching (CHANGE_NOTIFY) tests ──────────────────────────────

#[tokio::test]
#[ignore]
async fn watch_directory_on_nas() {
    use smb2::FileNotifyAction;

    let _ = env_logger::try_init();

    // We need two connections: one for watching, one for making changes.
    // SmbClient is !Send (due to dyn Pack), so we use tokio::task::spawn_local
    // with a LocalSet to run both tasks on the same thread.
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut watcher_client = connect_client_to_nas().await;
            let watcher_share = watcher_client
                .connect_share(&nas_share())
                .await
                .expect("tree connect failed (watcher)");

            // A directory of its own, NOT the shared `_test/`. Six other tests
            // in this file create and delete things directly in `_test/`, and
            // `cargo test` runs them concurrently, so watching the parent means
            // watching every one of them: this asserted on an Added event and
            // got another test's `removed: smb2-illegal-names`. A watch test
            // has to own its watch scope or it is testing the scheduler.
            let _ = watcher_client
                .create_directory(&watcher_share, "_test")
                .await;
            let _ = watcher_client
                .create_directory(&watcher_share, "_test/watch_probe")
                .await;

            // Start watching it (non-recursive).
            let mut watcher = watcher_client
                .watch(&watcher_share, "_test/watch_probe/", false)
                .await
                .expect("watch failed");

            // A FRESH file every 300 ms until the watcher has seen one, rather
            // than one file after a fixed 500 ms sleep.
            //
            // `watch()` returning means the handle is open, not that the server
            // has registered the subscription, and under the full suite (36
            // tests against one NAS at once) that gap grew past the sleep: the
            // watcher armed after the CREATE and caught only the `modified`
            // that the same `write_file`'s WRITE produced, so the test failed
            // in the suite and passed alone. ❌ Don't "fix" it by sleeping
            // longer — a loaded machine only ever makes the gap wider, which
            // is the reasoning behind `wait_until` at the top of this file.
            // Every file here carries a new name, so every one is an `added`:
            // a late arm misses some and catches the next.
            let stop = std::rc::Rc::new(std::cell::Cell::new(false));
            let writer_stop = std::rc::Rc::clone(&stop);
            let writer_task = tokio::task::spawn_local(async move {
                let mut writer_client = connect_client_to_nas().await;
                let writer_share = writer_client
                    .connect_share(&nas_share())
                    .await
                    .expect("tree connect failed (writer)");

                let mut created = Vec::new();
                for i in 0..30 {
                    if writer_stop.get() {
                        break;
                    }
                    let path = format!("_test/watch_probe/smb2_watch_test_{i}.tmp");
                    writer_client
                        .write_file(&writer_share, &path, b"watch test")
                        .await
                        .expect("write_file failed");
                    created.push(path);
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                (writer_client, writer_share, created)
            });

            // Read batches until one carries an Added, bounded so a watcher
            // that never fires fails instead of hanging.
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            let mut seen: Vec<String> = Vec::new();
            let added = loop {
                assert!(
                    std::time::Instant::now() < deadline,
                    "no Added event in 20 s; saw: {seen:?}"
                );
                let events = tokio::time::timeout(Duration::from_secs(10), watcher.next_events())
                    .await
                    .expect("timed out waiting for change notification")
                    .expect("next_events failed");
                for event in &events {
                    println!("  {} {}", event.action, event.filename);
                    seen.push(format!("{}: {}", event.action, event.filename));
                }
                if let Some(added) = events.iter().find(|e| e.action == FileNotifyAction::Added) {
                    break added.filename.clone();
                }
            };
            println!("Saw the Added event for {added}");
            stop.set(true);

            // Close the watcher.
            watcher.close().await.expect("watcher close failed");

            // Wait for the writer task and clean up everything it made.
            let (mut writer_client, writer_share, created) = writer_task.await.unwrap();
            for path in &created {
                writer_client
                    .delete_file(&writer_share, path)
                    .await
                    .expect("delete_file failed");
            }
            println!("Cleaned up {} file(s)", created.len());

            let _ = writer_client.disconnect_share(&writer_share).await;
        })
        .await;
}

/// A watch survives the refresh cycle on a real server, and still delivers.
///
/// The cycle exists because a QNAP TS-464 held two CHANGE_NOTIFY requests for
/// 6,186 s without answering while it answered everything else on the same
/// connection (2026-08-03), and nothing can tell that apart from a directory
/// nobody has touched. So the client stops trusting one subscription and
/// re-issues on a timer instead -- which is only safe if a real server tolerates
/// being CANCELled and re-asked repeatedly on the same handle. A mock cannot
/// answer that; this can.
///
/// Runs with the interval scaled down to 3 s so several cycles fit in a test.
#[tokio::test]
#[ignore]
async fn a_watch_survives_repeated_refreshes_on_the_nas() {
    let _ = env_logger::try_init();

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut watcher_client = connect_client_to_nas().await;
            // Well under the 10-minute default, so the test observes cycles
            // rather than the clock.
            watcher_client
                .connection_mut()
                .set_long_poll_refresh(Some(Duration::from_secs(3)));
            let watcher_share = watcher_client
                .connect_share(&nas_share())
                .await
                .expect("tree connect failed (watcher)");
            // Its own directory, not the shared `_test/`: the other watch test
            // creates and deletes files there, and a sibling test's event would
            // end this watch before a single refresh had happened.
            let _ = watcher_client
                .create_directory(&watcher_share, "_test")
                .await;
            let _ = watcher_client
                .create_directory(&watcher_share, "_test/refresh_probe")
                .await;
            let test_file_path = "_test/refresh_probe/smb2_refresh_test.tmp";
            // A leftover would survive a panicking run and make the write a
            // "modified" rather than an "added".
            let _ = watcher_client
                .delete_file(&watcher_share, test_file_path)
                .await;

            let mut watcher = watcher_client
                .watch(&watcher_share, "_test/refresh_probe/", false)
                .await
                .expect("watch failed");
            let writer_task = tokio::task::spawn_local(async move {
                let mut writer_client = connect_client_to_nas().await;
                let writer_share = writer_client
                    .connect_share(&nas_share())
                    .await
                    .expect("tree connect failed (writer)");
                // Long enough for several refresh cycles to have come and gone
                // before anything happens in the directory.
                tokio::time::sleep(Duration::from_secs(11)).await;
                writer_client
                    .write_file(&writer_share, test_file_path, b"refresh test")
                    .await
                    .expect("write_file failed");
                (writer_client, writer_share)
            });

            // The whole test: the watch is parked across several handovers and
            // still sees the event afterwards. A server that objected to being
            // CANCELled and re-asked would surface here as an error or a miss.
            let events = tokio::time::timeout(Duration::from_secs(30), watcher.next_events())
                .await
                .expect("timed out: the watch did not survive its refresh cycles")
                .expect("next_events failed after refreshing");

            let refreshes = watcher_client
                .connection_mut()
                .diagnostics()
                .metrics
                .long_poll_refreshes;
            println!("refreshes during the watch: {refreshes}");
            assert!(
                refreshes >= 2,
                "the test is supposed to span several cycles, saw {refreshes}"
            );
            // Which action the server reports is its business (a leftover file
            // from a previous run turns "added" into "modified"); that an event
            // about this file arrived at all is the whole assertion.
            assert!(
                events
                    .iter()
                    .any(|e| e.filename.contains("smb2_refresh_test")),
                "expected an event for the written file after {refreshes} refresh(es), got: {:?}",
                events
                    .iter()
                    .map(|e| format!("{}: {}", e.action, e.filename))
                    .collect::<Vec<_>>()
            );

            watcher.close().await.expect("watcher close failed");
            let (mut writer_client, writer_share) = writer_task.await.unwrap();
            writer_client
                .delete_file(&writer_share, test_file_path)
                .await
                .expect("delete_file failed");
            let _ = writer_client.disconnect_share(&writer_share).await;
        })
        .await;
}

/// Probes whether the QNAP accepts **two simultaneous CHANGE_NOTIFY
/// requests on the same directory handle** — the property the pipelined-
/// watcher fix depends on.
///
/// `Watcher::next_events` dispatches the next CHANGE_NOTIFY before
/// awaiting the current one's response, so on every iteration there are
/// two outstanding requests on the same `FileId`. MS-SMB2 allows this;
/// Windows and modern Samba accept it; what's untested is exactly what
/// older NAS firmware does. If the QNAP rejects, the rejected request's
/// response carries an error NTSTATUS, surfaced through `next_events()`
/// as `Err(Error::Protocol { status: ..., command: ChangeNotify })`.
///
/// This test does 5 watch cycles back to back (each writes one file and
/// pulls one event) so we exercise the stacking path 5 times rather than
/// just the cold-start single shot.
#[tokio::test]
#[ignore]
async fn nas_accepts_stacked_change_notify() {
    use smb2::FileNotifyAction;

    let _ = env_logger::try_init();

    const N_CYCLES: usize = 5;
    const DIR: &str = "_test_stacked_notify";

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut watcher_client = connect_client_to_nas().await;
            let watcher_share = watcher_client
                .connect_share(&nas_share())
                .await
                .expect("tree connect (watcher)");

            // Clean from any prior run.
            for i in 0..N_CYCLES {
                let _ = watcher_client
                    .delete_file(&watcher_share, &format!("{DIR}/file_{i:02}.tmp"))
                    .await;
            }
            let _ = watcher_client
                .delete_directory(&watcher_share, DIR)
                .await;
            watcher_client
                .create_directory(&watcher_share, DIR)
                .await
                .expect("create test dir");

            let mut watcher = watcher_client
                .watch(&watcher_share, &format!("{DIR}/"), false)
                .await
                .expect("watch");

            // Writer: one file every 300 ms. The slow pace gives the
            // watcher easy time to process each response — the test is
            // about whether stacking is *accepted*, not about loss-
            // window behavior.
            let writer_task = tokio::task::spawn_local(async move {
                let mut writer_client = connect_client_to_nas().await;
                let writer_share = writer_client
                    .connect_share(&nas_share())
                    .await
                    .expect("tree connect (writer)");
                for i in 0..N_CYCLES {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    writer_client
                        .write_file(&writer_share, &format!("{DIR}/file_{i:02}.tmp"), b"x")
                        .await
                        .unwrap_or_else(|e| panic!("write file_{i:02}.tmp: {e}"));
                }
                (writer_client, writer_share)
            });

            // Keep pulling until every file's `Added` event is in. The
            // cold-start of next_events dispatches req1 + req2 on the
            // same handle; every subsequent call takes the previously-
            // pre-issued rx and dispatches one more. If the QNAP rejects
            // the stacked request, `next_events` would surface the
            // failure with the exact NTSTATUS.
            //
            // Per-cycle loop bound is generous: QNAP emits ~3 events per
            // file write (Added + Modified + Modified) and ships them
            // one per CHANGE_NOTIFY response, so 5 files can produce up
            // to 15 cycles of pulls.
            let mut seen = std::collections::HashSet::new();
            let mut cycle = 0;
            let overall_deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            while seen.len() < N_CYCLES && tokio::time::Instant::now() < overall_deadline {
                let res =
                    tokio::time::timeout(Duration::from_secs(5), watcher.next_events()).await;
                let events = match res {
                    Ok(Ok(events)) => events,
                    Ok(Err(e)) => panic!(
                        "next_events cycle #{cycle} returned error — likely the QNAP \
                         rejected a stacked CHANGE_NOTIFY on the same FileId. Error: {e:?}"
                    ),
                    Err(_) => {
                        println!(
                            "cycle {cycle}: 5 s timeout waiting for next event (seen so far: {seen:?})"
                        );
                        cycle += 1;
                        continue;
                    }
                };
                if events.is_empty() {
                    println!("cycle {cycle}: <empty response>");
                }
                for e in events {
                    println!("cycle {cycle}: {} {}", e.action, e.filename);
                    if e.action == FileNotifyAction::Added && e.filename.starts_with("file_") {
                        seen.insert(e.filename);
                    }
                }
                cycle += 1;
            }

            // Cleanup.
            watcher.close().await.expect("watcher close");
            let (mut writer_client, writer_share) = writer_task.await.unwrap();
            for i in 0..N_CYCLES {
                let _ = writer_client
                    .delete_file(&writer_share, &format!("{DIR}/file_{i:02}.tmp"))
                    .await;
            }
            let _ = writer_client.delete_directory(&writer_share, DIR).await;
            let _ = writer_client.disconnect_share(&writer_share).await;

            assert_eq!(
                seen.len(),
                N_CYCLES,
                "expected all {N_CYCLES} files' Added events; got {seen:?}. \
                 Missing events suggest either loss-window regressions or \
                 server-side rejection of stacked CHANGE_NOTIFY."
            );
        })
        .await;
}

#[tokio::test]
#[ignore]
async fn kerberos_auth_against_aws_windows_ad() {
    let _ = env_logger::try_init();

    let server_ip = skip_unless!(
        env_opt("SMB2_TEST_AWS_AD_IP"),
        "SMB2_TEST_AWS_AD_IP not set (public IP of the Windows AD DC). The DC is an on-demand \
         EC2 instance; see tests/CLAUDE.md § AWS integration tests to bring one up"
    );
    let server_hostname = skip_unless!(
        env_opt("SMB2_TEST_AWS_AD_HOSTNAME"),
        "SMB2_TEST_AWS_AD_HOSTNAME not set (computer name of the DC, e.g. EC2AMAZ-XXXXXXX)"
    );

    println!("Connecting to AWS Windows AD at {}...", server_ip);

    // Connect to the Windows Server SMB port.
    let mut conn = Connection::connect(&format!("{}:445", server_ip), Duration::from_secs(10))
        .await
        .expect("failed to connect to AWS Windows AD");

    conn.negotiate().await.expect("negotiate failed");

    let params = conn.params().unwrap();
    println!("Negotiated dialect: {}", params.dialect);
    println!("Max read size: {}", params.max_read_size);
    println!("Signing required: {}", params.signing_required);
    println!("Server GUID: {:?}", params.server_guid);

    // Kerberos auth against the Windows AD KDC.
    let credentials = smb2::KerberosCredentials {
        username: "smbtest".to_string(),
        password: "Kerberos!Test1".to_string(),
        realm: "TEST.LOCAL".to_string(),
        kdc_address: format!("{}:88", server_ip),
    };

    // Try both FQDN and short hostname for SPN.
    let spn_hostname = std::env::var("SMB2_TEST_AWS_AD_SPN")
        .unwrap_or_else(|_| format!("{}.test.local", server_hostname.to_lowercase()));
    println!("Using SPN: cifs/{}", spn_hostname);

    let session = Session::setup_kerberos(&mut conn, &credentials, &spn_hostname)
        .await
        .expect("Kerberos session setup failed");

    println!("Kerberos session established: {}", session.session_id);
    println!("Signing: {}", session.should_sign);

    // Connect to the test share.
    let tree = smb2::Tree::connect(&mut conn, "testshare")
        .await
        .expect("tree connect to testshare failed");

    println!("Tree connected: {}", tree.tree_id);

    // Write and read a file to verify the session works.
    let test_data = b"Kerberos auth works on real Windows AD!";
    tree.write_file(&mut conn, "krb_test.txt", test_data)
        .await
        .expect("write failed");

    let read_back = tree
        .read_file(&mut conn, "krb_test.txt")
        .await
        .expect("read failed");

    assert_eq!(read_back, test_data);
    println!("Kerberos auth verified: wrote and read file on Windows AD");

    // Cleanup.
    let _ = tree.delete_file(&mut conn, "krb_test.txt").await;
    let _ = tree.disconnect(&mut conn).await;
}

#[tokio::test]
#[ignore]
async fn kerberos_auth_from_ccache() {
    let _ = env_logger::try_init();

    let server_ip = skip_unless!(
        env_opt("SMB2_TEST_AWS_AD_IP"),
        "SMB2_TEST_AWS_AD_IP not set; see tests/CLAUDE.md § AWS integration tests"
    );
    let server_hostname = skip_unless!(
        env_opt("SMB2_TEST_AWS_AD_HOSTNAME"),
        "SMB2_TEST_AWS_AD_HOSTNAME not set"
    );
    let ccache_path = skip_unless!(
        env_opt("SMB2_TEST_CCACHE"),
        "SMB2_TEST_CCACHE not set (path to a file-based Kerberos ccache)"
    );

    let spn_hostname = std::env::var("SMB2_TEST_AWS_AD_SPN")
        .unwrap_or_else(|_| format!("{}.test.local", server_hostname.to_lowercase()));

    println!("Loading ccache from {}...", ccache_path);
    let ccache_data = std::fs::read(&ccache_path).expect("failed to read ccache file");
    let ccache =
        smb2::auth::kerberos::ccache::parse_ccache(&ccache_data).expect("failed to parse ccache");
    println!(
        "Ccache: principal={}@{}, {} credentials",
        ccache.default_principal.components.join("/"),
        ccache.default_principal.realm,
        ccache.credentials.len()
    );

    // Connect and negotiate.
    let mut conn = Connection::connect(&format!("{}:445", server_ip), Duration::from_secs(10))
        .await
        .expect("failed to connect");

    conn.negotiate().await.expect("negotiate failed");
    println!("Negotiated dialect: {}", conn.params().unwrap().dialect);

    // Authenticate using the ccache (TGT only — does TGS exchange).
    let credentials = smb2::KerberosCredentials {
        username: ccache.default_principal.components[0].clone(),
        password: String::new(), // not needed for ccache
        realm: ccache.default_principal.realm.clone(),
        kdc_address: format!("{}:88", server_ip),
    };

    let session =
        Session::setup_kerberos_from_ccache(&mut conn, &credentials, &spn_hostname, &ccache)
            .await
            .expect("Kerberos session setup from ccache failed");

    println!("Kerberos session from ccache: {}", session.session_id);

    // Verify by writing and reading a file.
    let tree = smb2::Tree::connect(&mut conn, "testshare")
        .await
        .expect("tree connect failed");

    let test_data = b"Kerberos from ccache works!";
    tree.write_file(&mut conn, "ccache_test.txt", test_data)
        .await
        .expect("write failed");

    let read_back = tree
        .read_file(&mut conn, "ccache_test.txt")
        .await
        .expect("read failed");

    assert_eq!(read_back, test_data);
    println!("Kerberos ccache auth verified: wrote and read file");

    let _ = tree.delete_file(&mut conn, "ccache_test.txt").await;
    let _ = tree.disconnect(&mut conn).await;
}

// ── Streamed write tests ────────────────────────────────────────────

#[tokio::test]
#[ignore]
async fn streamed_write_on_nas() {
    let _ = env_logger::try_init();

    let (mut conn, tree) = connect_to_nas().await;

    let test_path = "smb2_test_streamed_write.tmp";
    let total_size = 10 * 1024 * 1024usize; // 10 MB
    let chunk_size = 256 * 1024;
    let test_data: Vec<u8> = (0..total_size).map(|i| (i % 199) as u8).collect();

    let mut offset = 0usize;
    let data_ref = &test_data;
    let mut next_chunk = move || -> Option<Result<Vec<u8>, std::io::Error>> {
        if offset >= data_ref.len() {
            return None;
        }
        let end = (offset + chunk_size).min(data_ref.len());
        let chunk = data_ref[offset..end].to_vec();
        offset = end;
        Some(Ok(chunk))
    };

    let start = std::time::Instant::now();
    let written = tree
        .write_file_streamed(&mut conn, test_path, &mut next_chunk)
        .await
        .expect("write_file_streamed failed");
    let elapsed = start.elapsed();

    assert_eq!(written, total_size as u64);
    println!(
        "Streamed write: {} bytes in {:.2?} ({:.1} MB/s)",
        written,
        elapsed,
        written as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64()
    );

    // Read back and verify.
    let data = tree
        .read_file_pipelined(&mut conn, test_path)
        .await
        .expect("read_file_pipelined failed");
    assert_eq!(data.len(), test_data.len(), "size mismatch");
    assert_eq!(data, test_data, "content mismatch");

    tree.delete_file(&mut conn, test_path)
        .await
        .expect("delete_file failed");
    tree.disconnect(&mut conn).await.expect("disconnect failed");
}

#[tokio::test]
#[ignore]
async fn streamed_write_performance_vs_pipelined() {
    let _ = env_logger::try_init();

    let total_size = 10 * 1024 * 1024usize; // 10 MB
    let chunk_size = 256 * 1024;
    let test_data: Vec<u8> = (0..total_size).map(|i| (i % 199) as u8).collect();

    // Streamed write.
    let (mut conn1, tree1) = connect_to_nas().await;
    let streamed_path = "smb2_test_streamed_perf.tmp";

    let mut offset = 0usize;
    let data_ref = &test_data;
    let mut next_chunk = move || -> Option<Result<Vec<u8>, std::io::Error>> {
        if offset >= data_ref.len() {
            return None;
        }
        let end = (offset + chunk_size).min(data_ref.len());
        let chunk = data_ref[offset..end].to_vec();
        offset = end;
        Some(Ok(chunk))
    };

    let start_streamed = std::time::Instant::now();
    let written_streamed = tree1
        .write_file_streamed(&mut conn1, streamed_path, &mut next_chunk)
        .await
        .expect("write_file_streamed failed");
    let elapsed_streamed = start_streamed.elapsed();

    tree1
        .delete_file(&mut conn1, streamed_path)
        .await
        .expect("delete_file failed");
    tree1
        .disconnect(&mut conn1)
        .await
        .expect("disconnect failed");

    // Pipelined write.
    let (mut conn2, tree2) = connect_to_nas().await;
    let pipelined_path = "smb2_test_pipelined_perf.tmp";

    let start_pipelined = std::time::Instant::now();
    let written_pipelined = tree2
        .write_file_pipelined(&mut conn2, pipelined_path, &test_data)
        .await
        .expect("write_file_pipelined failed");
    let elapsed_pipelined = start_pipelined.elapsed();

    tree2
        .delete_file(&mut conn2, pipelined_path)
        .await
        .expect("delete_file failed");
    tree2
        .disconnect(&mut conn2)
        .await
        .expect("disconnect failed");

    let streamed_mbps =
        written_streamed as f64 / (1024.0 * 1024.0) / elapsed_streamed.as_secs_f64();
    let pipelined_mbps =
        written_pipelined as f64 / (1024.0 * 1024.0) / elapsed_pipelined.as_secs_f64();

    println!(
        "Streamed:  {} bytes in {:.2?} ({:.1} MB/s)",
        written_streamed, elapsed_streamed, streamed_mbps
    );
    println!(
        "Pipelined: {} bytes in {:.2?} ({:.1} MB/s)",
        written_pipelined, elapsed_pipelined, pipelined_mbps
    );
    println!(
        "Ratio: streamed is {:.1}x vs pipelined",
        streamed_mbps / pipelined_mbps
    );
}

// ── Phase 3 prep: "100 tiny files" benchmark ──────────────────────────
//
// Measures the scenario Phase 3 is supposed to unlock: many small-file
// reads from a single share. Compares today's sequential-through-one-
// connection path (what cmdr's `SmbVolume` mutex enforces) against an
// upper-bound parallel-across-N-connections run. Phase 3 (`Connection:
// Clone` + `execute()`) would enable concurrent ops on ONE connection —
// the N-connection ceiling is an over-estimate (parallel TCP streams)
// but gives us a useful order-of-magnitude before we commit to scope.
//
// Run with:
//   cargo test -p smb2 --test integration --release bench_100_tiny_files -- --ignored --nocapture
//
// Files: 100 × 10 KB, located at `_test/bench_100tiny/` on the NAS
// scratch share. Uploaded once (outside the timing), kept across runs (idempotent).

#[tokio::test]
#[ignore]
async fn bench_100_tiny_files_seq_vs_parallel() {
    let _ = env_logger::try_init();

    const FILE_COUNT: usize = 100;
    const FILE_SIZE: usize = 10 * 1024; // 10 KB
    const PARALLEL_CONNS: usize = 10;
    const BENCH_DIR: &str = "_test/bench_100tiny";

    // ── Setup: ensure 100 × 10 KB test files exist on the share ──────
    {
        let mut client = connect_client_to_nas().await;
        let mut share = client
            .connect_share(&nas_share())
            .await
            .expect("connect_share setup");
        let _ = client.create_directory(&share, BENCH_DIR).await;

        let data = vec![0x42u8; FILE_SIZE];
        let setup_start = std::time::Instant::now();
        let mut uploaded = 0usize;
        for i in 0..FILE_COUNT {
            let path = format!("{}/f_{:03}.bin", BENCH_DIR, i);
            // Upload only if missing, so repeated bench runs don't pay the
            // upload tax every time.
            let already_there = match client.stat(&mut share, &path).await {
                Ok(info) => info.size as usize == FILE_SIZE,
                Err(_) => false,
            };
            if !already_there {
                client
                    .write_file(&share, &path, &data)
                    .await
                    .expect("upload");
                uploaded += 1;
            }
        }
        println!(
            "Setup: {}/{} files uploaded ({} already present), took {:.2?}",
            uploaded,
            FILE_COUNT,
            FILE_COUNT - uploaded,
            setup_start.elapsed()
        );
        let _ = client.disconnect_share(&share).await;
    }

    // ── Baseline: sequential reads on ONE connection ─────────────────
    let seq_elapsed = {
        let mut client = connect_client_to_nas().await;
        let mut share = client
            .connect_share(&nas_share())
            .await
            .expect("connect_share seq");

        let start = std::time::Instant::now();
        let mut total_bytes = 0usize;
        for i in 0..FILE_COUNT {
            let path = format!("{}/f_{:03}.bin", BENCH_DIR, i);
            let d = client.read_file(&mut share, &path).await.expect("seq read");
            assert_eq!(d.len(), FILE_SIZE);
            total_bytes += d.len();
        }
        let elapsed = start.elapsed();
        let _ = client.disconnect_share(&share).await;
        assert_eq!(total_bytes, FILE_COUNT * FILE_SIZE);
        elapsed
    };
    let seq_fps = FILE_COUNT as f64 / seq_elapsed.as_secs_f64();

    // ── Treatment: N parallel reads on N connections ─────────────────
    //
    // Connect N times up front (timed separately), then issue 100 reads
    // across those N connections as 10 rounds of 10 concurrent reads.
    // Each connection reads 10 files sequentially — the parallelism is
    // between connections, not within.
    let conn_setup_start = std::time::Instant::now();
    let mut clients: Vec<(SmbClient, _)> = Vec::with_capacity(PARALLEL_CONNS);
    for _ in 0..PARALLEL_CONNS {
        let mut c = connect_client_to_nas().await;
        let s = c
            .connect_share(&nas_share())
            .await
            .expect("connect_share par");
        clients.push((c, s));
    }
    let conn_setup = conn_setup_start.elapsed();

    let par_start = std::time::Instant::now();
    let mut tasks = Vec::with_capacity(PARALLEL_CONNS);
    let per_conn = FILE_COUNT / PARALLEL_CONNS; // 10
    for (idx, (mut client, mut share)) in clients.into_iter().enumerate() {
        let task = tokio::spawn(async move {
            let mut bytes = 0usize;
            for j in 0..per_conn {
                let file_idx = idx * per_conn + j;
                let path = format!("{}/f_{:03}.bin", BENCH_DIR, file_idx);
                let d = client.read_file(&mut share, &path).await.expect("par read");
                bytes += d.len();
            }
            let _ = client.disconnect_share(&share).await;
            bytes
        });
        tasks.push(task);
    }
    let mut par_bytes = 0usize;
    for t in tasks {
        par_bytes += t.await.expect("task join");
    }
    let par_elapsed = par_start.elapsed();
    assert_eq!(par_bytes, FILE_COUNT * FILE_SIZE);
    let par_fps = FILE_COUNT as f64 / par_elapsed.as_secs_f64();

    // ── Phase 3 variant: N concurrent reads on ONE connection ───────
    //
    // Uses `Connection: Clone` + `execute*` to run 10 tasks over a single
    // SMB session. This is what Phase 3 actually unlocks for cmdr —
    // concurrent ops per connection without a pool. Closer to the real
    // per-session ceiling than the N-connections run above.
    let p3_conn_setup_start = std::time::Instant::now();
    let mut p3_conn = Connection::connect(NAS_ADDR, Duration::from_secs(5))
        .await
        .expect("p3 Connection::connect");
    p3_conn.negotiate().await.expect("p3 negotiate");
    let _p3_session = Session::setup(&mut p3_conn, "david", &nas_password(), "")
        .await
        .expect("p3 session setup");
    let p3_tree = std::sync::Arc::new(
        Tree::connect(&mut p3_conn, &nas_share())
            .await
            .expect("p3 tree connect"),
    );
    let p3_conn_setup = p3_conn_setup_start.elapsed();

    let p3_start = std::time::Instant::now();
    let mut p3_tasks = Vec::with_capacity(PARALLEL_CONNS);
    for task_idx in 0..PARALLEL_CONNS {
        let mut conn_clone = p3_conn.clone();
        let tree = std::sync::Arc::clone(&p3_tree);
        let task = tokio::spawn(async move {
            let mut bytes = 0usize;
            for j in 0..per_conn {
                let file_idx = task_idx * per_conn + j;
                let path = format!("{}/f_{:03}.bin", BENCH_DIR, file_idx);
                let d = tree
                    .read_file_compound(&mut conn_clone, &path)
                    .await
                    .expect("p3 read");
                bytes += d.len();
            }
            bytes
        });
        p3_tasks.push(task);
    }
    let mut p3_bytes = 0usize;
    for t in p3_tasks {
        p3_bytes += t.await.expect("p3 task join");
    }
    let p3_elapsed = p3_start.elapsed();
    assert_eq!(p3_bytes, FILE_COUNT * FILE_SIZE);
    let p3_fps = FILE_COUNT as f64 / p3_elapsed.as_secs_f64();

    // ── Report ───────────────────────────────────────────────────────
    let speedup = seq_elapsed.as_secs_f64() / par_elapsed.as_secs_f64();
    let p3_speedup = seq_elapsed.as_secs_f64() / p3_elapsed.as_secs_f64();
    println!();
    println!("─────────────────────────────────────────────────────────");
    println!("100 × 10 KB file read benchmark against QNAP");
    println!("─────────────────────────────────────────────────────────");
    println!(
        "Sequential (1 conn):   {:>8.2?}  =  {:>6.1} files/sec",
        seq_elapsed, seq_fps
    );
    println!(
        "Phase 3 (1 conn, {} clones): {:>8.2?}  =  {:>6.1} files/sec   (setup {:.2?} extra)",
        PARALLEL_CONNS, p3_elapsed, p3_fps, p3_conn_setup
    );
    println!(
        "Parallel ({} conns):   {:>8.2?}  =  {:>6.1} files/sec   (setup {:.2?} extra)",
        PARALLEL_CONNS, par_elapsed, par_fps, conn_setup
    );
    println!(
        "Phase 3 speedup:       {:>8.1}x   (single-session concurrent execute)",
        p3_speedup
    );
    println!(
        "Parallel speedup:      {:>8.1}x   (upper bound — multi-session, Phase 4 cmdr-side)",
        speedup
    );
    println!("─────────────────────────────────────────────────────────");
}

// ── ECHO keepalive against the QNAP TS-464 ───────────────────────────

/// The NAS that wedged answers the ECHO probe.
///
/// This is the machine from the 2026-07-31 and 2026-08-01 incidents, and the
/// whole keepalive rests on it answering a frame that names no share and no
/// handle. Samba behavior is covered by the Docker suite; QNAP ships its own
/// build on its own firmware, and it is the one that went silent for 40
/// minutes on a live socket. Worth asking directly.
///
/// ⚠️ What this must NOT assert is that every probe comes back. This NAS drops
/// them under heavy write load (measured 2026-08-02: two answered, one
/// dropped, while an earlier version of this test demanded zero drops), and a
/// dropped probe is deliberately harmless now — it withholds a deadline
/// extension and nothing else. The contract worth pinning is that probes get
/// answered often enough to *earn* that extension, and that the drops cost
/// the connection nothing.
///
/// The connection is kept quiet-but-busy with a `Watcher` on a directory of
/// its own, which is the shape the keepalive exists for: something
/// outstanding, nothing coming back. A neighbouring change would be a frame on
/// the wire, which is exactly what stops the keepalive from probing.
#[tokio::test]
#[ignore]
async fn nas_answers_the_echo_keepalive_probe() {
    let _ = env_logger::try_init();

    let (mut conn, tree) = connect_to_nas().await;
    conn.set_keepalive(Some(Duration::from_millis(200)));

    let watched = "smb2_test_echo_keepalive_watch";
    let _ = tree.delete_directory(&mut conn, watched).await;
    tree.create_directory(&mut conn, watched)
        .await
        .expect("could not create the watched directory");
    let mut watcher = tree
        .watch(&mut conn, watched, false)
        .await
        .expect("watch failed");
    let watching = tokio::spawn(async move { watcher.next_events().await });

    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let m = conn.diagnostics().metrics;
        let answered = m.keepalive_probes_sent - m.keepalive_failures;
        if answered >= 2 {
            println!(
                "NAS answered {answered} of {} ECHO probe(s), {} skipped",
                m.keepalive_probes_sent, m.keepalive_probes_skipped
            );
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the NAS never answered two probes (sent {}, unanswered {}, skipped {}, \
             {} request(s) outstanding). Nothing here can be recovered by waiting: with no \
             answered probe the connection has no liveness proof, so every slow request on \
             it falls back to the plain response deadline",
            m.keepalive_probes_sent,
            m.keepalive_failures,
            m.keepalive_probes_skipped,
            conn.diagnostics().outstanding.len(),
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert!(
        !conn.diagnostics().disconnected,
        "probing the NAS cost us the connection — a dropped probe must never do more than \
         withhold a deadline extension"
    );

    watching.abort();
    let _ = tree.delete_directory(&mut conn, watched).await;
    tree.disconnect(&mut conn).await.expect("disconnect failed");
}

#[tokio::test]
#[ignore]
async fn nas_stores_an_illegal_name_the_way_macos_does() {
    let _ = env_logger::try_init();

    // The end-to-end check against real NAS firmware, with the name that
    // started this: a QNAP Samba share answered STATUS_OBJECT_NAME_INVALID
    // for it before the private-use mapping existed. Both `?` and `"` are
    // wildcards in SMB2's name syntax, so nothing about the retry could help.
    let names = [
        "\"how_are_you_feeling?\"_emojis.json",
        "every\"*:<>?\\|char",
        "trailing space ",
        "trailing period.",
    ];
    let dir = "_test/smb2-illegal-names";

    let mut client = connect_client_to_nas().await;
    let mut tree = client
        .connect_share(&nas_share())
        .await
        .expect("connect_share");

    for name in names {
        client
            .delete_file(&tree, &format!("{dir}/{name}"))
            .await
            .ok();
    }
    client.delete_directory(&tree, dir).await.ok();
    client
        .create_directory(&tree, dir)
        .await
        .expect("create the test directory");

    for name in names {
        let path = format!("{dir}/{name}");
        let payload = format!("content for {name}").into_bytes();
        client
            .write_file(&tree, &path, &payload)
            .await
            .unwrap_or_else(|e| panic!("write {name:?}: {e}"));
        let read_back = client
            .read_file(&mut tree, &path)
            .await
            .unwrap_or_else(|e| panic!("read {name:?}: {e}"));
        assert_eq!(read_back, payload, "content differs for {name:?}");
    }

    let entries = client
        .list_directory(&mut tree, dir)
        .await
        .expect("list the test directory");
    let listed: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    for name in names {
        assert!(listed.contains(&name), "missing {name:?} in {listed:?}");
    }

    for name in names {
        client
            .delete_file(&tree, &format!("{dir}/{name}"))
            .await
            .unwrap_or_else(|e| panic!("delete {name:?}: {e}"));
    }
    client
        .delete_directory(&tree, dir)
        .await
        .expect("cleanup the test directory");
}

// ── Named streams and macOS xattrs, on real hardware ───────────────────
//
// The tests that prove the feature: macOS's own SMB client and this crate agree
// byte for byte. They need the same NAS mounted (`SMB2_TEST_NAS_MOUNT`, like
// `/Volumes/smb2-scratch`), and go through `/usr/bin/xattr` on that mount. Run on a Mac:
//
// SMB2_TEST_NAS_MOUNT=/Volumes/smb2-scratch cargo test -p smb2 --test integration -- \
//     --ignored --nocapture macos_ nas_streams
//
// Each test owns one scratch folder at the share's root and removes it. Results:
// `docs/notes/named-streams-and-xattrs.md`.

const TAG_XATTR: &str = "com.apple.metadata:_kMDItemUserTags";

/// What macOS wrote for one tag named "Red" through a `/Volumes` mount, with the
/// API Finder's tags go through (`NSURLTagNamesKey`), read off the QNAP on
/// 2026-10-31.
const RED_TAG_PLIST: &[u8] = b"bplist00\xa1\x01URed\n6\x08\n\0\0\0\0\0\0\x01\x01\0\0\0\0\0\0\0\x02\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x10";

/// What macOS writes when the last tag comes off: a plist holding an empty array.
/// It never deletes the attribute.
const NO_TAGS_PLIST: &[u8] =
    b"bplist00\xa0\x08\0\0\0\0\0\0\x01\x01\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x09";

/// An xattr the QNAP really deletes.
const DELETABLE_XATTR: &str = "com.example.interop";

/// Runs `/usr/bin/xattr` and returns stdout, requiring it to succeed.
fn mac_xattr(args: &[&str]) -> String {
    let output = std::process::Command::new("/usr/bin/xattr")
        .args(args)
        .output()
        .expect("running /usr/bin/xattr");
    assert!(
        output.status.success(),
        "xattr {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).to_string()
}

/// What `xattr -px` prints, as bytes.
fn parse_mac_hex(text: &str) -> Vec<u8> {
    let digits: Vec<char> = text.chars().filter(|c| !c.is_whitespace()).collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(&pair.iter().collect::<String>(), 16).unwrap())
        .collect()
}

fn to_mac_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Waits for a change another client made to show, and says how long it took.
/// It showed within 25 ms on the QNAP (2026-10-31), and a change that never shows
/// fails the test.
async fn eventually<F, Fut>(what: &str, mut holds: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let started = std::time::Instant::now();
    while !holds().await {
        assert!(
            started.elapsed() < Duration::from_secs(90),
            "{what} never showed"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    println!("{what}: showed after {:?}", started.elapsed());
}

/// A connection, the share-relative scratch folder, and its path on the mount.
/// Empties and recreates the folder.
async fn interop_scratch(name: &str) -> Option<(Connection, Tree, String, String)> {
    let mount = env_opt("SMB2_TEST_NAS_MOUNT")?;
    let (mut conn, tree) = connect_to_nas().await;
    let dir = format!("_smb2_interop_{name}");
    remove_scratch(&mut conn, &tree, &dir).await;
    tree.create_directory(&mut conn, &dir).await.unwrap();
    let on_mount = format!("{mount}/{dir}");
    Some((conn, tree, dir, on_mount))
}

async fn remove_scratch(conn: &mut Connection, tree: &Tree, dir: &str) {
    let Ok(entries) = tree.list_directory(conn, dir).await else {
        return;
    };
    for entry in entries.iter().filter(|e| e.name != "." && e.name != "..") {
        let path = format!("{dir}/{}", entry.name);
        if entry.is_directory {
            let _ = tree.delete_directory(conn, &path).await;
        } else {
            let _ = tree.delete_file(conn, &path).await;
        }
    }
    let _ = tree.delete_directory(conn, dir).await;
}

#[tokio::test]
#[ignore]
async fn macos_reads_the_tag_this_crate_wrote_byte_for_byte() {
    let Some((mut conn, tree, dir, on_mount)) = interop_scratch("tag_to_mac").await else {
        println!("SKIP: SMB2_TEST_NAS_MOUNT isn't set");
        return;
    };
    for (path, make_dir) in [
        (format!("{dir}/f.txt"), false),
        (format!("{dir}/sub"), true),
    ] {
        if make_dir {
            tree.create_directory(&mut conn, &path).await.unwrap();
        } else {
            tree.write_file(&mut conn, &path, b"x").await.unwrap();
        }
        tree.set_xattr(&mut conn, &path, TAG_XATTR, RED_TAG_PLIST)
            .await
            .unwrap();
        let mounted = path.replacen(&dir, &on_mount, 1);
        assert_eq!(
            parse_mac_hex(&mac_xattr(&["-px", TAG_XATTR, &mounted])),
            RED_TAG_PLIST,
            "{path}"
        );
        // Removing it here is removing it there, once the mount looks again. On
        // a name this server deletes: see `nas_keeps_a_finder_tag_it_says_it_deleted`.
        tree.set_xattr(&mut conn, &path, DELETABLE_XATTR, b"v")
            .await
            .unwrap();
        tree.remove_xattr(&mut conn, &path, DELETABLE_XATTR)
            .await
            .unwrap();
        eventually(&format!("the removal on the mount, {path}"), || async {
            !mac_xattr(&[&mounted]).contains(DELETABLE_XATTR)
        })
        .await;
    }
    remove_scratch(&mut conn, &tree, &dir).await;
}

#[tokio::test]
#[ignore]
async fn macos_tags_read_back_here_byte_for_byte() {
    let Some((mut conn, tree, dir, on_mount)) = interop_scratch("tag_from_mac").await else {
        println!("SKIP: SMB2_TEST_NAS_MOUNT isn't set");
        return;
    };
    for (path, make_dir) in [
        (format!("{dir}/f.txt"), false),
        (format!("{dir}/sub"), true),
    ] {
        if make_dir {
            tree.create_directory(&mut conn, &path).await.unwrap();
        } else {
            tree.write_file(&mut conn, &path, b"x").await.unwrap();
        }
        let mounted = path.replacen(&dir, &on_mount, 1);
        mac_xattr(&["-wx", TAG_XATTR, &to_mac_hex(RED_TAG_PLIST), &mounted]);
        assert_eq!(
            tree.get_xattr(&mut conn, &path, TAG_XATTR)
                .await
                .unwrap()
                .as_deref(),
            Some(RED_TAG_PLIST),
            "{path}"
        );
        assert!(tree
            .list_xattrs(&mut conn, &path)
            .await
            .unwrap()
            .iter()
            .any(|name| name == TAG_XATTR));
        mac_xattr(&["-w", DELETABLE_XATTR, "v", &mounted]);
        mac_xattr(&["-d", DELETABLE_XATTR, &mounted]);
        let (check_tree, check_conn) = (tree.clone(), conn.clone());
        eventually(&format!("the mount's removal, {path}"), || {
            let (tree, mut conn) = (check_tree.clone(), check_conn.clone());
            let path = path.clone();
            async move {
                tree.get_xattr(&mut conn, &path, DELETABLE_XATTR)
                    .await
                    .unwrap()
                    .is_none()
            }
        })
        .await;
    }
    remove_scratch(&mut conn, &tree, &dir).await;
}

#[tokio::test]
#[ignore]
async fn macos_and_this_crate_agree_on_finder_info() {
    let Some((mut conn, tree, dir, on_mount)) = interop_scratch("finder_info").await else {
        println!("SKIP: SMB2_TEST_NAS_MOUNT isn't set");
        return;
    };
    // Type, creator, and flags. macOS doesn't hand back what it considers its own
    // from the rest: reading through a mount gives zeros for the location, and
    // its date-added fields in the last 16 bytes.
    let mut finder_info = vec![0u8; 32];
    finder_info[..10].copy_from_slice(b"TESTCREA\x01\x02");

    // From here to there.
    let ours = format!("{dir}/ours.txt");
    tree.write_file(&mut conn, &ours, b"x").await.unwrap();
    tree.set_xattr(&mut conn, &ours, smb2::XATTR_FINDER_INFO, &finder_info)
        .await
        .unwrap();
    let mounted = format!("{on_mount}/ours.txt");
    assert_eq!(
        parse_mac_hex(&mac_xattr(&["-px", smb2::XATTR_FINDER_INFO, &mounted]))[..10],
        finder_info[..10]
    );

    // From there to here, and the stream is the one this crate says it is.
    let theirs = format!("{dir}/theirs.txt");
    tree.write_file(&mut conn, &theirs, b"x").await.unwrap();
    let mounted = format!("{on_mount}/theirs.txt");
    mac_xattr(&[
        "-wx",
        smb2::XATTR_FINDER_INFO,
        &to_mac_hex(&finder_info),
        &mounted,
    ]);
    assert_eq!(
        tree.get_xattr(&mut conn, &theirs, smb2::XATTR_FINDER_INFO)
            .await
            .unwrap(),
        Some(finder_info.clone())
    );
    let raw = tree
        .read_stream(&mut conn, &theirs, "AFP_AfpInfo")
        .await
        .unwrap();
    assert_eq!(raw.len(), 60);
    assert_eq!(&raw[..8], b"AFP\0\0\0\x01\0");
    assert_eq!(raw[16..48], finder_info[..]);

    remove_scratch(&mut conn, &tree, &dir).await;
}

/// The QNAP answers success to a delete of this one name and keeps it, for
/// macOS's own client too. The crate has to say so, and clearing tags the way
/// macOS does has to work.
#[tokio::test]
#[ignore]
async fn nas_keeps_a_finder_tag_it_says_it_deleted() {
    let (mut conn, tree) = connect_to_nas().await;
    let dir = "_smb2_interop_nas_kept_tag";
    remove_scratch(&mut conn, &tree, dir).await;
    tree.create_directory(&mut conn, dir).await.unwrap();
    let file = format!("{dir}/f.txt");
    tree.write_file(&mut conn, &file, b"x").await.unwrap();

    tree.set_xattr(&mut conn, &file, TAG_XATTR, RED_TAG_PLIST)
        .await
        .unwrap();
    let err = tree
        .remove_xattr(&mut conn, &file, TAG_XATTR)
        .await
        .unwrap_err();
    assert!(
        matches!(err, smb2::Error::StreamDeleteIgnored { .. }),
        "{err:?}"
    );
    assert_eq!(err.kind(), smb2::ErrorKind::Unsupported);

    tree.set_xattr(&mut conn, &file, TAG_XATTR, NO_TAGS_PLIST)
        .await
        .unwrap();
    assert_eq!(
        tree.get_xattr(&mut conn, &file, TAG_XATTR)
            .await
            .unwrap()
            .as_deref(),
        Some(NO_TAGS_PLIST)
    );
    remove_scratch(&mut conn, &tree, dir).await;
}

#[tokio::test]
#[ignore]
async fn nas_streams_round_trip_big_and_small_and_leave_the_file_alone() {
    let (mut conn, tree) = connect_to_nas().await;
    let dir = "_smb2_interop_nas_streams";
    remove_scratch(&mut conn, &tree, dir).await;
    tree.create_directory(&mut conn, dir).await.unwrap();
    let file = format!("{dir}/f.txt");
    tree.write_file(&mut conn, &file, b"content").await.unwrap();

    assert!(
        tree.fs_attributes(&mut conn)
            .await
            .unwrap()
            .supports_named_streams
    );

    // QNAP's `streams_depot` takes a stream past what an xattr could hold.
    let big: Vec<u8> = (0..=255u8).cycle().take(200 * 1024).collect();
    tree.write_stream(&mut conn, &file, "user.big", &big)
        .await
        .unwrap();
    assert_eq!(
        tree.read_stream(&mut conn, &file, "user.big")
            .await
            .unwrap(),
        big
    );
    assert_eq!(
        tree.get_xattr(&mut conn, &file, "user.big")
            .await
            .unwrap()
            .as_deref(),
        Some(&big[..])
    );
    tree.delete_stream(&mut conn, &file, "user.big")
        .await
        .unwrap();

    let gone = format!("{dir}/gone.txt");
    let err = tree
        .set_xattr(&mut conn, &gone, TAG_XATTR, b"x")
        .await
        .unwrap_err();
    assert_eq!(err.kind(), smb2::ErrorKind::NotFound);
    assert_eq!(
        tree.stat(&mut conn, &gone).await.unwrap_err().kind(),
        smb2::ErrorKind::NotFound
    );

    assert_eq!(tree.read_file(&mut conn, &file).await.unwrap(), b"content");
    remove_scratch(&mut conn, &tree, dir).await;
}

/// A copy that keeps xattrs, the way Cmdr makes one: the source's read lists
/// its streams in its own frame, `get_xattrs` reads them, and
/// `set_xattrs_on_new_file` puts them on a fresh temp that a rename then lands.
/// Then a rolled-back copy: a temp with xattrs, deleted. On the QNAP every
/// value comes back byte for byte (the resource fork included, past one READ)
/// and a rename keeps them, but a deleted file with a resource fork leaves its
/// `._` file behind, which a consumer cleaning up its own temp has to delete.
#[tokio::test]
#[ignore]
async fn nas_a_copy_keeps_its_xattrs_and_a_deleted_temp_leaves_its_fork_file() {
    let (mut conn, tree) = connect_to_nas().await;
    let dir = "_smb2_interop_nas_copy_xattrs";
    remove_scratch(&mut conn, &tree, dir).await;
    tree.create_directory(&mut conn, dir).await.unwrap();

    let mut finder_info = vec![0u8; 32];
    finder_info[..10].copy_from_slice(b"TESTCREA\x01\x02");
    let fork: Vec<u8> = (0..=255u8).cycle().take(300 * 1024).collect();
    let xattrs: Vec<(&str, &[u8])> = vec![
        (TAG_XATTR, RED_TAG_PLIST),
        (
            "com.apple.metadata:kMDItemFinderComment",
            b"bplist00 a comment",
        ),
        (smb2::XATTR_FINDER_INFO, &finder_info),
        (smb2::XATTR_RESOURCE_FORK, &fork),
        (DELETABLE_XATTR, b"v"),
    ];
    let sorted = |mut pairs: Vec<(String, Vec<u8>)>| {
        pairs.sort();
        pairs
    };
    let expected = sorted(
        xattrs
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_vec()))
            .collect(),
    );

    let source = format!("{dir}/source.txt");
    tree.write_file(&mut conn, &source, b"content")
        .await
        .unwrap();
    for written in tree
        .set_xattrs_on_new_file(&mut conn, &source, &xattrs)
        .await
    {
        written.unwrap();
    }

    // The read lists them in its own frame, and both shapes agree.
    let (data, _, listed) = tree
        .read_file_compound_sized_with_streams(&mut conn, &source, 7)
        .await
        .unwrap();
    assert_eq!(data, b"content");
    let listed = listed.expect("the QNAP answers a compounded listing");
    let download = tree
        .download_with_streams(&mut conn, &source)
        .await
        .unwrap();
    assert_eq!(download.streams(), Some(&listed[..]));
    drop(download);
    let read_all = |tree: Tree,
                    mut conn: Connection,
                    path: String,
                    listed: Vec<smb2::StreamInfo>| async move {
        let read = tree.get_xattrs(&mut conn, &path, &listed).await;
        read.into_iter()
            .map(|(name, value)| (name, value.unwrap()))
            .collect::<Vec<_>>()
    };
    let read = sorted(read_all(tree.clone(), conn.clone(), source.clone(), listed).await);
    assert_eq!(read, expected);

    // The copy: a temp, its xattrs, the landing rename.
    let temp = format!("{dir}/.copy-temp");
    let landed = format!("{dir}/copy.txt");
    tree.write_file(&mut conn, &temp, b"content").await.unwrap();
    let values: Vec<(&str, &[u8])> = read
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_slice()))
        .collect();
    for written in tree.set_xattrs_on_new_file(&mut conn, &temp, &values).await {
        written.unwrap();
    }
    tree.rename(&mut conn, &temp, &landed).await.unwrap();
    let listed = tree.list_streams(&mut conn, &landed).await.unwrap();
    let copied = sorted(read_all(tree.clone(), conn.clone(), landed.clone(), listed).await);
    assert_eq!(copied, expected);

    // A rolled-back copy: its temp, with xattrs, deleted.
    let rolled_back = format!("{dir}/.rolled-back-temp");
    tree.write_file(&mut conn, &rolled_back, b"content")
        .await
        .unwrap();
    for written in tree
        .set_xattrs_on_new_file(&mut conn, &rolled_back, &xattrs)
        .await
    {
        written.unwrap();
    }
    tree.delete_file(&mut conn, &rolled_back).await.unwrap();
    let mut left: Vec<String> = tree
        .list_directory(&mut conn, dir)
        .await
        .unwrap()
        .into_iter()
        .map(|entry| entry.name)
        .filter(|name| name != "." && name != "..")
        .collect();
    left.sort();
    // The resource fork lives in an AppleDouble `._` file beside its file
    // (`fruit:resource = file`), visible here (`fruit:veto_appledouble = no`).
    // The rename took it along, and the delete, which this share's recycle bin
    // turns into a move, left it behind: macOS's own client leaves it too.
    assert_eq!(
        left,
        [
            "._.rolled-back-temp",
            "._copy.txt",
            "._source.txt",
            "copy.txt",
            "source.txt"
        ]
    );
    tree.delete_file(&mut conn, &format!("{dir}/._.rolled-back-temp"))
        .await
        .expect("the leftover goes on its own");

    for file in [&source, &landed] {
        tree.delete_file(&mut conn, file).await.unwrap();
        let (folder, name) = file.rsplit_once('/').unwrap();
        tree.delete_file(&mut conn, &format!("{folder}/._{name}"))
            .await
            .unwrap();
    }
    tree.delete_directory(&mut conn, dir)
        .await
        .expect("nothing stays behind in the folder");
}

/// What the stream listing a copy compounds onto its read costs a plain small
/// file over the LAN: the same files read one at a time, with and without it,
/// interleaved file by file and flipped every run. Prints the medians; the
/// numbers are in Cmdr's `docs/notes/smb-copy-xattrs-bench-2026-11-03.md`.
#[tokio::test]
#[ignore]
async fn nas_the_listing_on_a_small_read_costs() {
    const FILES: usize = 200;
    const RUNS: usize = 7;
    let (mut conn, tree) = connect_to_nas().await;
    let dir = "_smb2_interop_nas_listing_cost";
    remove_scratch(&mut conn, &tree, dir).await;
    tree.create_directory(&mut conn, dir).await.unwrap();
    let paths: Vec<String> = (0..FILES).map(|i| format!("{dir}/f{i:03}.bin")).collect();
    for path in &paths {
        tree.write_file(&mut conn, path, &[b'b'; 4096])
            .await
            .unwrap();
    }
    let (mut plain_runs, mut listed_runs) = (Vec::new(), Vec::new());
    for run in 0..RUNS {
        let (mut plain, mut listed) = (Duration::ZERO, Duration::ZERO);
        for path in &paths {
            for listing_first in [run % 2 == 0, run % 2 != 0] {
                let started = std::time::Instant::now();
                if listing_first {
                    let (data, _, streams) = tree
                        .read_file_compound_sized_with_streams(&mut conn, path, 4096)
                        .await
                        .unwrap();
                    assert_eq!((data.len(), streams.map(|s| s.len())), (4096, Some(0)));
                    listed += started.elapsed();
                } else {
                    let (data, _) = tree
                        .read_file_compound_sized_with_info(&mut conn, path, 4096)
                        .await
                        .unwrap();
                    assert_eq!(data.len(), 4096);
                    plain += started.elapsed();
                }
            }
        }
        plain_runs.push(plain / FILES as u32);
        listed_runs.push(listed / FILES as u32);
    }
    plain_runs.sort();
    listed_runs.sort();
    let (plain, listed) = (plain_runs[RUNS / 2], listed_runs[RUNS / 2]);
    println!(
        "{FILES} plain 4 KiB files, median of {RUNS} runs: {plain:?} per read, {listed:?} with the listing ({:+.1}%); runs: {plain_runs:?} / {listed_runs:?}",
        (listed.as_secs_f64() / plain.as_secs_f64() - 1.0) * 100.0
    );
    remove_scratch(&mut conn, &tree, dir).await;
}

#[tokio::test]
#[ignore]
async fn nas_a_metadata_watch_hears_about_a_tag() {
    let (mut conn, tree) = connect_to_nas().await;
    let dir = "_smb2_interop_nas_watch";
    remove_scratch(&mut conn, &tree, dir).await;
    tree.create_directory(&mut conn, dir).await.unwrap();
    let file = format!("{dir}/f.txt");
    tree.write_file(&mut conn, &file, b"x").await.unwrap();

    let mut watcher = tree
        .watch_with(&mut conn, dir, smb2::WatchOptions::new().metadata(true))
        .await
        .unwrap();
    let tagging = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let (mut other_conn, other_tree) = connect_to_nas().await;
        other_tree
            .set_xattr(&mut other_conn, &file, TAG_XATTR, RED_TAG_PLIST)
            .await
            .unwrap();
    });
    let events = tokio::time::timeout(Duration::from_secs(5), watcher.next_events()).await;
    tagging.await.unwrap();
    println!("events: {events:?}");
    let events = events
        .expect("a metadata watch should hear about a tag")
        .unwrap();
    assert!(
        events.iter().any(|e| e.filename.starts_with("f.txt")),
        "{events:?}"
    );
    let _ = watcher.close().await;
    remove_scratch(&mut conn, &tree, dir).await;
}
