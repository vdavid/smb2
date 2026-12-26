# Pack -- binary serialization primitives

Cursor-based binary reader/writer for SMB2 wire format. Hand-rolled, no proc macros.

## Key files

| File | Purpose |
|---|---|
| `mod.rs` | `ReadCursor`, `WriteCursor`, `Pack`/`Unpack` traits, primitive read/write methods |
| `guid.rs` | GUID pack/unpack with mixed-endian layout |
| `filetime.rs` | Windows FILETIME (100ns ticks since 1601-01-01) to/from `SystemTime` |

## Core types

- **`ReadCursor<'a>`**: Reads from `&[u8]` with position tracking. Returns `Error` on buffer overrun (no panics). All reads are little-endian.
- **`WriteCursor`**: Writes into a growable `Vec<u8>`. Supports backpatching (`set_u16_le_at`, `set_u32_le_at`) for length fields written before their values are known. `align_to(n)` pads with zeros to n-byte boundary.
- `WriteCursor::with_headroom` reserves the prefix and estimated message capacity together, then initializes the prefix for the transform header. Cursor positions, alignment, backpatch offsets, and `as_bytes` start after that prefix. `into_inner` moves the complete buffer to the caller.
- `WriteCursor::with_local_origin` makes cursor operations relative to a new sub-request while writing into the same allocation. On return, cursor operations resume from the compound frame's origin.
- **`Pack` trait**: `fn pack(&self, cursor: &mut WriteCursor)` -- serialize to binary.
- `Pack::packed_len_hint` lets frame builders reserve space before packing large payloads. Types that use the default return zero. It's `#[doc(hidden)]` and the other borrowing or in-place helpers (`WriteCursor::with_headroom` / `reserve`, `WriteRequestRef`, `ReadResponse::data_in`, `encrypt_in_place`, `decrypt_in_place`, `verify_signature_in_place`) are `pub(crate)`: ❌ keep them off the public API, since showing one later is easy and hiding it again breaks people.
- **`Unpack` trait**: `fn unpack(cursor: &mut ReadCursor) -> Result<Self>` -- deserialize from binary.

## GUID mixed-endian layout

Windows GUIDs have a mixed-endian wire format:
- `data1` (u32): little-endian
- `data2` (u16): little-endian
- `data3` (u16): little-endian
- `data4` ([u8; 8]): raw bytes (no endian conversion)

This matches the COM/DCOM convention. Not the same as RFC 4122 UUID byte order.

## FileTime conversion

Windows FILETIME: 100-nanosecond intervals since 1601-01-01 00:00:00 UTC.
Unix epoch: 1970-01-01 00:00:00 UTC.
Offset: 11,644,473,600 seconds (116,444,736,000,000,000 ticks).

## Key decisions

- **Hand-rolled instead of proc macros**: Full control over wire format details (offsets, alignment, backpatching). Easier to debug. No build-time dependency.
- **`MAX_UNPACK_BUFFER` (16 MB)**: `read_bytes_bounded` refuses allocations larger than 16 MB. Prevents OOM from malicious packets claiming huge lengths.

## Gotchas

- **Everything is little-endian**: Except TCP framing (see transport module). ReadCursor/WriteCursor only do LE.
- **UTF-16LE byte length must be even**: `read_utf16_le` returns an error on odd byte counts.
- **UTF-16 strings are decoded losslessly**: `read_utf16_le` never fails on the units, since an unpaired surrogate comes back in `crate::name::from_utf16`'s escape (NUL + U+10E800 + offset), and `write_utf16_le` writes it back as the unit (`crate::name::to_utf16`). So a length field must count `to_utf16(s).len()`, never `s.encode_utf16().count()`, or it disagrees with the bytes written. Credentials don't go through these (NTLM and Kerberos encode their own).
- **Backpatching requires placeholder**: Write a zero first, then `set_u32_le_at` to overwrite once the real value is known. Common pattern for length-prefixed fields.
