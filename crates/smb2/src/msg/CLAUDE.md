# Msg -- wire format message structs

One sub-module per SMB2 command. Each defines request and response structs with `Pack` and `Unpack` implementations.

## Key files

| File | Purpose |
|---|---|
| `mod.rs` | `trivial_message!` macro for 4-byte stub messages, module declarations |
| `header.rs` | 64-byte SMB2 header (sync + async variants), `PROTOCOL_ID` (`0xFE 'S' 'M' 'B'`) |
| `negotiate.rs` | Negotiate contexts (preauth integrity, encryption, signing, compression) |
| `create.rs` | CREATE request/response; `create_contexts` is a raw byte chain, decoded by `create_context.rs` |
| `create_context.rs` | The CREATE context codec plus `DH2Q` / `DH2C` (durable handles v2) and `QFid` |
| `directory_info.rs` | QUERY_DIRECTORY output-buffer entries for the two listing classes: `FileBothDirectoryInformation` (3, the default) and `FileIdBothDirectoryInformation` (37, which adds `Reserved2` + `FileId` after the short name). Names stay in wire form; `client/tree.rs` `parse_directory_entries` maps them. `ea_size` stays raw: with the reparse bit set it's the reparse tag (MS-FSCC § 2.4.8), which `parse_directory_entries` turns into `DirectoryEntry::reparse_tag`. Fuzzed by `fuzz_directory_entries_parse` |
| `ioctl.rs` | IOCTL request/response, FSCTL codes, and the `VALIDATE_NEGOTIATE_INFO` request/response carried in its buffers (§ 2.2.31.4, § 2.2.32.6). The response's `dialect` stays a raw `u16`: an unknown value is a mismatch for `client/connection.rs` to report, not a parse error |
| `transform.rs` | `TransformHeader` (encryption, protocol ID `0xFD`), `CompressionTransformHeader` (`0xFC`) |

19 command modules total: negotiate, session_setup, logoff, tree_connect, tree_disconnect, create, close, flush, read, write, lock, ioctl, query_directory, change_notify, query_info, set_info, echo, cancel, oplock_break. Plus `dfs.rs` for DFS referral request/response wire format (used by IOCTL FSCTL_DFS_GET_REFERRALS) and `copychunk.rs` for the server-side copy structures (`SrvCopychunkCopy` / `SrvCopychunkResponse` / `SrvRequestResumeKeyResponse`, used by IOCTL FSCTL_SRV_COPYCHUNK / FSCTL_SRV_REQUEST_RESUME_KEY; the client API is in `client/copy.rs`).

## Patterns

- **Pack/Unpack**: All structs implement `pack(&self, &mut WriteCursor)` and `unpack(&mut ReadCursor) -> Result<Self>`. Hand-rolled, no proc macros.
- **Offset calculation**: All offsets in SMB2 are relative to the start of the SMB2 header (not the body, not the transport frame). When packing variable-length fields, compute `header_size + fixed_body_size` as the base offset.
- **Chained entries**: Take each one off with `pack::take_entry`, and read its fields and name from that slice only.
- **StructureSize validation**: `Unpack` implementations read `StructureSize` first and return an error if it doesn't match the expected value.
- `ReadResponse::data_in` borrows the READ payload from the response body. `WriteRequestRef` borrows the upload payload and packs the same wire format as `WriteRequest`.
- `WritePayload` gives the producer a writable slice after the transform, SMB2, and fixed WRITE fields. It uses `WriteRequestRef::pack_fixed` to fill those SMB2 WRITE fields without relocating the payload. The WRITE data offset is relative to the SMB2 header in every protection mode.
- **`trivial_message!` macro**: Generates Pack/Unpack for 4-byte stub messages (StructureSize=4 + Reserved=0). Used by echo, cancel, logoff, tree_disconnect.

## Create contexts

`create_context.rs` packs and parses the name-tagged blob chain a CREATE carries (MS-SMB2 § 2.2.13.2): `Next` / `NameOffset` / `NameLength` / `DataOffset` / `DataLength`, name then data, every entry padded to 8 (the last one included — the spec only requires it of entries something follows, but Windows pads them all).

- The parser rejects a chain whose `Next`, name, or data points outside the entry rather than walking off the buffer.
- A context with no data reports `DataOffset = 0`, not a position past the end: servers read the field even when the length is 0.
- ❌ A durable-reconnect context (`DH2C`) must be the ONLY context in its CREATE — MS-SMB2 § 3.3.5.9.12 lets a server reject one that travels with company, and Samba does. See `client/durable.rs`.
- Wire layouts are pinned against the `smb-rs` reference implementation's own test vectors.

## Compound messages

Built by `Connection::execute_compound`. Each sub-request's header has a `NextCommand` field pointing to the next message (8-byte aligned). The last message has `NextCommand = 0`. Related operations use `FileId::SENTINEL` (`0xFFFFFFFF:0xFFFFFFFF`) so the server substitutes the handle from the first CREATE.

## Transform headers

- **Encryption** (`0xFD 'S' 'M' 'B'`): 52-byte `TransformHeader` wraps encrypted message(s). Contains nonce, auth tag (signature), original message size, session ID.
- **Compression** (`0xFC 'S' 'M' 'B'`): `CompressionTransformHeader` wraps LZ4-compressed messages. Contains original and compressed sizes, algorithm ID.

## Gotchas

- **TCP framing is big-endian**: The 4-byte transport header (1 zero byte + 3-byte length) uses big-endian byte order. Everything inside the SMB2 message is little-endian. This is the only big-endian value in the entire protocol.
- **StructureSize is "fixed"**: The spec says StructureSize is the size of the fixed-length portion of the struct. It does NOT include variable-length buffers. It's validated on unpack.
- **`#![allow(missing_docs)]`**: This module opts out of doc requirements because wire format field names are self-documenting from the spec.
- **Manual offset arithmetic requires careful bounds**: In `dfs.rs`, `parse_referral_entry` uses `ensure_remaining(buf, pos, N)` before raw `buf[pos..]` reads. Count the fixed fields carefully -- V2's body is **18** bytes (server_type+flags+proximity+ttl + three u16 offsets), not 16. An off-by-2 here lets a malformed `entry_size` slip past the initial guard and panic on the last offset read. Fuzz-caught in 0.7.2; regression test `resp_parse_v2_short_entry_returns_clean_error`.
- **A DFS referral entry has three tails, and `DfsReferralEntry` is a sum type so the wrong one is unrepresentable.** ❌ Don't flatten it back into one struct. **V1** (§ 2.2.5.1) carries its `ShareName` *inline* at entry+8 with no offset, no `DFSPath`, and no TTL, so a V1 response is the one case where a cache key has to come from `PathConsumed` instead. **NameListReferral** (the `0x0002` entry flag, § 2.2.5.3.2) replaces the three path offsets with `SpecialNameOffset` + `NumberOfExpandedNames` + `ExpandedNameOffset`; read as a target it yields plausible-looking strings from wherever those bytes pointed, never an error. The expanded-name count is server-supplied and drives a loop, so the names are read one at a time and nothing pre-allocates for it.
- **A referral's strings are capped in total, not per entry.** Entries can legally share a string, so there is no bound to hold each one to. Without the 4 MiB cap, a 64 KiB referral took 1.3 GiB.
- **`ServerType` is not a gate.** Samba answers a namespace-root referral with `ServerType = 0` and header flags `0x02` where Windows answers `1` and `0x03` (verified 2026-09-16). Store it; branching on it silently refuses every Samba namespace.

## Fuzzing

Parse entry points are exposed via the `fuzzing` feature (`smb2::fuzzing`) and exercised by the `fuzz/` crate. See
`fuzz/README.md` (if present) or run `just fuzz fuzz_header_parse 300` for a local sweep. Every new parser touching
external bytes should get a fuzz target wrapper added in `src/fuzzing.rs` and a matching `fuzz/fuzz_targets/*.rs`.
