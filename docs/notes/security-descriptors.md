# File permissions over SMB: what servers keep of a DACL they're given

Evidence behind `crates/smb2/src/client/security.rs`. Measured 2026-12-27.

## Rig

The `smb-acl` fixture (Samba 4.20.6, `alpine:3.21`), two accounts, three shares:

- **`acls`**: `vfs objects = acl_xattr`, `ignore system acls = yes`, stored in `user.NTACL` (the default `security.NTACL` needs `CAP_SYS_ADMIN`). Whole Windows ACLs, the nearest thing to NTFS here.
- **`modes`**: Samba's defaults, no ACL module. The usual NAS.
- **`noacls`**: `nt acl support = no`.

Tests: `acl_*`, `modes_*`, and `noacls_*` in `crates/smb2/tests/docker_integration.rs`.

## A share that keeps whole ACLs (`acls`)

- **A DACL read from one file and set on another reads back the same**: entries, order, deny entries, `INHERITED_ACE` flags, and protection. 301 entries did on OrbStack's btrfs.
- **A list too long for the disk is `STATUS_DISK_FULL`** on the SET_INFO (`ErrorKind::DiskFull`), though the disk has room: the same 301 entries (11 KB) on the ext4 of a GitHub runner, where an xattr has to fit in one 4 KiB block.
- **`DI` (auto-inherited) sent alone is dropped, and so is `DC` alone.** `DI | DC` stores `DI`, and `DC` never comes back. That's MS-DTYP § 2.4.6, and why `Dacl::to_wire` sends the pair.
- **Order decides access**: "deny the other account, allow everyone" keeps them out, and the other way round lets them read.
- **`READ_CONTROL` and `WRITE_DAC` are refused at the CREATE** (`STATUS_ACCESS_DENIED`), so nothing is half done.
- **A `FileWriter` opened before the DACL goes on keeps writing**, even if the DACL allows its account nothing but reading, and the by-path open isn't a sharing violation although the writer shares nothing. So the permissions can go on before the first byte does.
- **A replacing rename keeps the DACL of the file that moves in.**
- **A buffer too small is `STATUS_BUFFER_TOO_SMALL`**, as MS-SMB2 § 3.3.5.20.3 wants.

## A share with Unix permissions only (`modes`)

- **Every file answers a DACL**: three entries (owner, group, everyone) made up from the mode, none marked inherited, always protected (control `0x9004`). So `is_protected` and `has_explicit_entries` are `true` for every file, whether or not anybody set anything. Mode 0600 is "owner may, group nothing, everyone nothing", with real entries of mask 0.
- **Setting one works, and turns the mode into a POSIX ACL.** 0600, 0640, and 0644 files each kept exactly who may read. But Samba also stores the owner and the group as *named* entries, so the read-back has five entries where the original had three: owner, group, group, owner, everyone. The two extra repeat earlier ones, which is why `grants_same_access_as` skips repeats; without that it would say "different" for every file on such a share. Setting the longer list again doesn't make it longer.
- **The mode shown by `ls` changes**: a copied 0600 shows as `-rw-rwx---`, because the group bits are the ACL's mask now. `getfacl` still says `group::---`. A file that already grants the same access is better left alone.
- **Another owner is a real difference.** Setting testuser's DACL on otheruser's file leaves otheruser and their group with entries of their own, so the comparison says `false`.
- **Only the owner may set one** (Samba's `dos filemode = no`); anyone else is refused at the CREATE.

## A share that keeps none (`noacls`)

- A read succeeds, with "Everyone" as the owner and the group, and no DACL (`DP` set, offset 0), while the Unix modes still apply underneath.
- **A set answers success and changes nothing.** Only the read-back tells.

## Symlinks

Samba 4.20 ignores `FILE_OPEN_REPARSE_POINT` here as everywhere (`docs/notes/samba-symlinks-and-reparse-points.md`): a read through a Unix symlink answered the target's descriptor, and nothing in the answer says so.

## What only a Windows server (or real NAS firmware) could show

- That NTFS stores `DI` and the `INHERITED_ACE` flags of a DACL set this way, and that a later change to the folder then reaches the file. Pushing a folder's change down is the job of the client that makes it (Explorer, `icacls`), here as on Windows, so Samba can only show that the flags such a client goes by are in place.
- A SET_INFO that waits for another client's handle lease. MS-FSA § 2.1.4.12 says setting security breaks one, and Windows refuses a compounded operation that has to wait unless it's last. The client puts it last for that reason, from the spec alone.
- A junction or symlink opened as itself, conditional entries, and integrity labels (not copied: they live in the SACL).
- FAT and exFAT volumes: MS-FSA § 2.1.5.14 and § 2.1.5.17 say `STATUS_INVALID_DEVICE_REQUEST` (`ErrorKind::Unsupported`).
- NAS firmware with its own ACL module, such as QNAP's `richacl`.
