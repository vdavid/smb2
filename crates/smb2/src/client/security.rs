//! A file's permissions: reading its security descriptor, and putting the DACL
//! on another file.
//!
//! For a consumer that replaces a file (upload a temp, rename it over the
//! original) and wants the new one to stay as private as the old one was. The
//! descriptor is an opaque block here, plus the few questions such a caller
//! has: nothing names accounts or edits entries.
//!
//! ## What goes on the wire
//!
//! [`Tree::set_dacl`] sends a fresh self-relative descriptor (MS-DTYP § 2.4.6)
//! holding the DACL and nothing else, with `DACL_SECURITY_INFORMATION` alone,
//! so the owner, the group, and the SACL stay the target's own. Two control
//! bits decide what the folder can still do to the file later:
//!
//! - `PD` (protected) goes along as it was read.
//! - `DI` (auto-inherited) can't be set by sending it. A server keeps it only
//!   when `DC` ("computed inheritance required", `SE_DACL_AUTO_INHERIT_REQ`)
//!   comes with it, and drops both otherwise; `DC` itself is never stored
//!   (MS-DTYP § 2.4.6; Samba's `canonicalize_inheritance_bits`). So `DI` read
//!   means `DI | DC` sent.
//!
//! Each entry's own `INHERITED_ACE` flag travels inside the DACL, untouched.
//! That's what says which entries a later change to the folder replaces.
//!
//! ## The SET_INFO ends its compound
//!
//! Setting security breaks another client's handle-caching lease (MS-FSA
//! § 2.1.4.12, case SET_SECURITY), and waiting for that is asynchronous, which
//! Windows refuses anywhere but last in a compound (AGENTS.md pitfall 33). So
//! it's CREATE + SET_INFO, then a standalone CLOSE.
//!
//! Server behavior, with evidence: `docs/notes/security-descriptors.md`.

use std::collections::BTreeSet;
use std::fmt;

use log::{debug, trace};

use crate::client::connection::{CompoundOp, Connection};
use crate::client::credits;
use crate::client::tree::{all_or_first_err, OpenHandle, FILE_OPEN_REPARSE_POINT, SHARE_ALL};
use crate::error::Result;
use crate::msg::create::{CreateDisposition, CreateRequest, CreateResponse, ImpersonationLevel};
use crate::msg::query_info::{InfoType, QueryInfoRequest, QueryInfoResponse};
use crate::msg::set_info::SetInfoRequest;
use crate::pack::{ReadCursor, Unpack};
use crate::types::flags::FileAccessMask;
use crate::types::status::NtStatus;
use crate::types::{Command, CreditCharge, FileId, OplockLevel};
use crate::{Error, Tree};

/// `SECURITY_INFORMATION` bits (MS-DTYP § 2.4.7).
const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
const GROUP_SECURITY_INFORMATION: u32 = 0x0000_0002;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;

/// `Control` bits of a security descriptor (MS-DTYP § 2.4.6).
const DACL_PRESENT: u16 = 0x0004;
const DACL_AUTO_INHERIT_REQUIRED: u16 = 0x0100;
const DACL_AUTO_INHERITED: u16 = 0x0400;
const DACL_PROTECTED: u16 = 0x1000;
const SELF_RELATIVE: u16 = 0x8000;

/// `INHERITED_ACE` in an entry's flags (MS-DTYP § 2.4.4.1).
const INHERITED_ACE: u8 = 0x10;

/// The two entry types every file server uses. Their layout is a mask and a
/// SID, and anything after those "MUST be ignored" (MS-DTYP § 2.4.4.1).
const ACCESS_ALLOWED_ACE: u8 = 0x00;
const ACCESS_DENIED_ACE: u8 = 0x01;

/// Fixed part of a self-relative security descriptor.
const DESCRIPTOR_HEADER: usize = 20;
/// Fixed part of an ACL.
const ACL_HEADER: usize = 8;
/// Fixed part of an entry.
const ACE_HEADER: usize = 4;

/// What a read asks for first: one credit's worth.
const FIRST_BUFFER: u32 = 64 * 1024;

/// What a read asks for when that was too small. An ACL's size is 16 bits and
/// a SID is at most 68 bytes, so no owner, group, and DACL together need more.
const RETRY_BUFFER: u32 = 128 * 1024;

/// A file's or folder's security descriptor: its owner, its group, and its
/// DACL (the list of who may do what), from [`Tree::get_security_descriptor`].
///
/// An opaque block: [`as_bytes`](Self::as_bytes) is what the server sent. Put
/// its [`dacl`](Self::dacl) on another file with [`Tree::set_dacl`].
///
/// There's no `==`, because two descriptors can differ in their bytes and grant
/// the same: ask [`grants_same_access_as`](Self::grants_same_access_as).
#[derive(Clone)]
pub struct SecurityDescriptor {
    bytes: Vec<u8>,
    dacl: Option<Dacl>,
}

/// The access list of a [`SecurityDescriptor`]: an ordered list of entries,
/// each allowing or denying something to someone, and whether the folder's own
/// list may change it later.
///
/// Only a descriptor that has one hands one out, so [`Tree::set_dacl`] can't be
/// given "no DACL", which a server reads as "everyone may do everything".
#[derive(Clone)]
pub struct Dacl {
    /// The whole ACL, header included. Checked by [`check_acl`].
    acl: Vec<u8>,
    protected: bool,
    auto_inherited: bool,
}

/// One entry of a checked ACL.
#[derive(Clone, Copy)]
struct Ace<'a> {
    kind: u8,
    flags: u8,
    /// Everything after the entry's header.
    body: &'a [u8],
}

fn malformed(what: &str) -> Error {
    Error::invalid_data(format!("security descriptor: {what}"))
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    Some(u16::from_le_bytes(bytes.get(at..end)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    Some(u32::from_le_bytes(bytes.get(at..end)?.try_into().ok()?))
}

/// The length of the SID `bytes` starts with (MS-DTYP § 2.4.2.2), or `None`
/// when there isn't a whole valid one.
fn sid_len(bytes: &[u8]) -> Option<usize> {
    let (&revision, &sub_authorities) = (bytes.first()?, bytes.get(1)?);
    if revision != 1 || sub_authorities > 15 {
        return None;
    }
    let len = 8 + 4 * usize::from(sub_authorities);
    (bytes.len() >= len).then_some(len)
}

/// Walks an ACL's entries. Yields `None` for one that doesn't fit its ACL, and
/// ends there; over an ACL [`check_acl`] passed, that never happens.
fn aces(acl: &[u8]) -> impl Iterator<Item = Option<Ace<'_>>> {
    let mut left = u16_at(acl, 4).unwrap_or(0);
    let mut rest = acl.get(ACL_HEADER..).unwrap_or_default();
    std::iter::from_fn(move || {
        left = left.checked_sub(1)?;
        let size = u16_at(rest, 2).map(usize::from);
        let ace = size.and_then(|size| {
            Some(Ace {
                kind: *rest.first()?,
                flags: *rest.get(1)?,
                body: rest.get(ACE_HEADER..size)?,
            })
        });
        match (ace, size) {
            (Some(_), Some(size)) => rest = &rest[size..],
            _ => left = 0,
        }
        Some(ace)
    })
}

/// Checks everything the questions on a [`Dacl`] rely on. `acl` is exactly
/// `AclSize` long.
fn check_acl(acl: &[u8]) -> Result<()> {
    // MS-DTYP § 2.4.5: 2 and 4 are the only valid revisions.
    if !matches!(acl.first(), Some(2 | 4)) {
        return Err(malformed("the DACL has an unknown revision"));
    }
    for ace in aces(acl) {
        let ace = ace.ok_or_else(|| malformed("a DACL entry extends beyond the DACL"))?;
        if ace.is_plain() && ace.body.get(4..).and_then(sid_len).is_none() {
            return Err(malformed("a DACL entry holds no valid SID"));
        }
    }
    Ok(())
}

impl<'a> Ace<'a> {
    fn is_plain(&self) -> bool {
        matches!(self.kind, ACCESS_ALLOWED_ACE | ACCESS_DENIED_ACE)
    }

    /// The bytes that mean something: a plain entry's mask and SID, without
    /// the padding a server may leave after them, and all of any other's.
    fn meaning(&self) -> &'a [u8] {
        let plain = self
            .is_plain()
            .then(|| self.body.get(4..).and_then(sid_len))
            .flatten()
            .and_then(|sid| self.body.get(..4 + sid));
        plain.unwrap_or(self.body)
    }

    /// Everything two entries have to share to do the same.
    fn key(&self) -> (u8, u8, &'a [u8]) {
        (self.kind, self.flags, self.meaning())
    }
}

impl SecurityDescriptor {
    /// Read a self-relative descriptor (MS-DTYP § 2.4.6), such as one kept from
    /// an earlier [`as_bytes`](Self::as_bytes).
    ///
    /// The owner, the group, and every entry of the DACL have to lie within
    /// `bytes`, or it's [`ErrorKind::InvalidData`](crate::ErrorKind::InvalidData).
    /// A SACL (auditing) isn't looked at: this crate never asks for one and
    /// never sends one.
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Result<Self> {
        let bytes = bytes.into();
        if bytes.len() < DESCRIPTOR_HEADER {
            return Err(malformed("shorter than its fixed fields"));
        }
        if bytes[0] != 1 {
            return Err(malformed("unknown revision"));
        }
        let control = u16_at(&bytes, 2).unwrap_or(0);
        if control & SELF_RELATIVE == 0 {
            return Err(malformed("not in self-relative form"));
        }
        // What an offset field points at, `None` for 0 ("not there").
        let target = |field: usize| -> Result<Option<&[u8]>> {
            match u32_at(&bytes, field) {
                None | Some(0) => Ok(None),
                Some(at) if (at as usize) < DESCRIPTOR_HEADER => {
                    Err(malformed("an offset points into the fixed fields"))
                }
                Some(at) => bytes
                    .get(at as usize..)
                    .map(Some)
                    .ok_or_else(|| malformed("an offset points beyond the end")),
            }
        };
        for (field, whose) in [(4, "owner"), (8, "group")] {
            if target(field)?.is_some_and(|sid| sid_len(sid).is_none()) {
                return Err(malformed(&format!("the {whose} isn't a valid SID")));
            }
        }

        let dacl = match target(16)? {
            // Not present, or the "NULL DACL": present and empty-handed. Both
            // mean "no access control", so neither is a DACL to copy.
            _ if control & DACL_PRESENT == 0 => None,
            None => None,
            Some(from) => {
                let size = u16_at(from, 2).map_or(0, usize::from);
                let acl = from
                    .get(..size)
                    .filter(|acl| acl.len() >= ACL_HEADER)
                    .ok_or_else(|| malformed("the DACL's size doesn't fit"))?;
                check_acl(acl)?;
                Some(Dacl {
                    acl: acl.to_vec(),
                    protected: control & DACL_PROTECTED != 0,
                    auto_inherited: control & DACL_AUTO_INHERITED != 0,
                })
            }
        };
        Ok(SecurityDescriptor { bytes, dacl })
    }

    /// The whole descriptor in self-relative form, as the server sent it.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The access list, or `None` when the descriptor has none.
    ///
    /// `None` is what a share that keeps no permissions answers. By the
    /// protocol's rules it means everyone may do everything, though such a
    /// server can still enforce rules of its own that it doesn't show. An empty
    /// list is `Some`, and grants nobody anything.
    #[must_use]
    pub fn dacl(&self) -> Option<&Dacl> {
        self.dacl.as_ref()
    }

    /// Whether both grant the same access, now and after a later change to the
    /// folder: the same entries in the same order, each with the same
    /// inheritance flags, and both protected from inheritance or neither. Two
    /// descriptors without a DACL grant the same.
    ///
    /// An entry that repeats an earlier one is skipped, since it can't change
    /// anything. A Samba share without ACL storage answers a DACL it was given
    /// with such repeats added.
    ///
    /// The owner and the group aren't compared. An owner can always read and
    /// change the permissions of their file, whatever the DACL says.
    ///
    /// It compares what's written rather than working out who ends up with
    /// what, so `false` can also mean the same access spelled another way.
    #[must_use]
    pub fn grants_same_access_as(&self, other: &SecurityDescriptor) -> bool {
        match (&self.dacl, &other.dacl) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                a.protected == b.protected && a.effective_entries().eq(b.effective_entries())
            }
            _ => false,
        }
    }
}

impl Dacl {
    /// Whether the list is protected from inheritance: a later change to the
    /// folder's permissions doesn't reach this file.
    #[must_use]
    pub fn is_protected(&self) -> bool {
        self.protected
    }

    /// Whether at least one entry was set on this file itself, rather than
    /// inherited from its folder. `false` means the file has its folder's
    /// permissions and nothing of its own (or an empty list).
    ///
    /// A Samba share without ACL storage makes the list up from the Unix mode,
    /// and marks nothing as inherited, so every file there says `true`.
    #[must_use]
    pub fn has_explicit_entries(&self) -> bool {
        self.entries().any(|ace| ace.flags & INHERITED_ACE == 0)
    }

    fn entries(&self) -> impl Iterator<Item = Ace<'_>> {
        aces(&self.acl).flatten()
    }

    /// The entries in order, without the repeats of an earlier one: whatever
    /// that one says about an account is settled by the time a server gets to
    /// the repeat, since the first word on each right counts.
    fn effective_entries(&self) -> impl Iterator<Item = (u8, u8, &[u8])> {
        let mut seen = BTreeSet::new();
        self.entries()
            .map(|ace| ace.key())
            .filter(move |key| seen.insert(*key))
    }

    /// A self-relative descriptor holding this DACL alone, with the control
    /// bits a server needs to store it as it was read (module docs).
    fn to_wire(&self) -> Vec<u8> {
        let mut control = SELF_RELATIVE | DACL_PRESENT;
        if self.protected {
            control |= DACL_PROTECTED;
        }
        if self.auto_inherited {
            control |= DACL_AUTO_INHERITED | DACL_AUTO_INHERIT_REQUIRED;
        }
        let mut out = Vec::with_capacity(DESCRIPTOR_HEADER + self.acl.len());
        out.extend_from_slice(&[1, 0]); // Revision, Sbz1
        out.extend_from_slice(&control.to_le_bytes());
        out.extend_from_slice(&[0; 12]); // No owner, group, or SACL.
        out.extend_from_slice(&(DESCRIPTOR_HEADER as u32).to_le_bytes());
        out.extend_from_slice(&self.acl);
        out
    }
}

// By hand, so a consumer's log line stays short and names no accounts.
impl fmt::Debug for SecurityDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityDescriptor")
            .field("len", &self.bytes.len())
            .field("dacl", &self.dacl)
            .finish()
    }
}

impl fmt::Debug for Dacl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dacl")
            .field("entries", &self.entries().count())
            .field("protected", &self.protected)
            .field("explicit_entries", &self.has_explicit_entries())
            .finish()
    }
}

impl Tree {
    /// Read a file's or folder's permissions: its owner, group, and DACL.
    ///
    /// One round trip (two for a descriptor past 64 KiB), on a handle that asks
    /// for `READ_CONTROL` and nothing else, so it works on a file the account
    /// may not read, and beside anyone else's open. The path names a link
    /// itself, never its target, wherever the server can tell them apart (see
    /// [`stat`](Self::stat)).
    ///
    /// [`ErrorKind::AccessDenied`](crate::ErrorKind::AccessDenied) means the
    /// account may not see the permissions, and
    /// [`ErrorKind::Unsupported`](crate::ErrorKind::Unsupported) that the server
    /// doesn't have any. A Samba share told to keep none answers a descriptor
    /// whose [`dacl`](SecurityDescriptor::dacl) is `None` instead.
    ///
    /// # Example
    ///
    /// Replacing a file without making it less private. The permissions go on
    /// while the new file is still empty and held open by its writer, so its
    /// content is never readable by more people than the original's was, and
    /// permissions that forbid writing don't stop the writer:
    ///
    /// ```no_run
    /// # async fn example(client: &mut smb2::SmbClient, tree: &mut smb2::Tree) -> Result<(), smb2::Error> {
    /// use smb2::RenameOptions;
    ///
    /// let original = client.get_security_descriptor(tree, "plan.txt").await?;
    /// let mut writer = client.create_file_writer(tree, "plan.txt.tmp").await?;
    /// let mut new = client.get_security_descriptor(tree, "plan.txt.tmp").await?;
    /// if let (Some(dacl), false) = (original.dacl(), new.grants_same_access_as(&original)) {
    ///     client.set_dacl(tree, "plan.txt.tmp", dacl).await?;
    ///     new = client.get_security_descriptor(tree, "plan.txt.tmp").await?;
    /// }
    /// if !new.grants_same_access_as(&original) {
    ///     // The server kept something else: ask the person, or stop here.
    /// }
    /// writer.write_chunk(b"the new plan").await?;
    /// writer.finish().await?;
    /// let replace = RenameOptions::new().replace_if_exists(true);
    /// client.rename_with(tree, "plan.txt.tmp", "plan.txt", replace).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get_security_descriptor(
        &self,
        conn: &mut Connection,
        path: &str,
    ) -> Result<SecurityDescriptor> {
        trace!("security: read path={path:?}");
        let max_transact = conn.params().map_or(FIRST_BUFFER, |p| p.max_transact_size);
        let first = FIRST_BUFFER.min(max_transact);
        let retry = RETRY_BUFFER.min(max_transact);
        if let Some(found) = self.security_descriptor_within(conn, path, first).await? {
            return Ok(found);
        }
        if retry > first {
            if let Some(found) = self.security_descriptor_within(conn, path, retry).await? {
                return Ok(found);
            }
        }
        Err(malformed(&format!("doesn't fit in {retry} bytes")))
    }

    /// One attempt at a read. `None` when `buffer` couldn't hold the answer.
    async fn security_descriptor_within(
        &self,
        conn: &mut Connection,
        path: &str,
        buffer: u32,
    ) -> Result<Option<SecurityDescriptor>> {
        let query = QueryInfoRequest {
            info_type: InfoType::Security,
            file_info_class: 0,
            output_buffer_length: buffer,
            additional_information: OWNER_SECURITY_INFORMATION
                | GROUP_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION,
            flags: 0,
            file_id: FileId::SENTINEL,
            input_buffer: vec![],
        };
        let frame = self
            .query_compound(
                conn,
                self.format_path(path),
                FileAccessMask::READ_CONTROL,
                FILE_OPEN_REPARSE_POINT,
                &query,
            )
            .await?;
        match frame.header.status {
            NtStatus::SUCCESS => {
                let resp = QueryInfoResponse::unpack(&mut ReadCursor::new(&frame.body))?;
                SecurityDescriptor::from_bytes(resp.output_buffer).map(Some)
            }
            // MS-SMB2 § 3.3.5.20.3 wants the second and forbids the first, which
            // would come with a cut-off descriptor.
            NtStatus::BUFFER_OVERFLOW | NtStatus::BUFFER_TOO_SMALL => Ok(None),
            status => Err(Error::Protocol {
                status,
                command: Command::QueryInfo,
            }),
        }
    }

    /// Put `dacl`, read from another file, on the file or folder at `path`,
    /// replacing the one it has.
    ///
    /// Entries set by hand stay so, inherited ones stay inherited (so a later
    /// change to the folder still reaches the file), a protected list stays
    /// protected, and the order is kept. The owner and the group stay as they
    /// are. On a folder, the new list isn't pushed down to what's already in it.
    ///
    /// Two round trips, on a handle that asks for `WRITE_DAC` and nothing else.
    /// The path names a link itself, never its target, wherever the server can
    /// tell them apart. It works beside an open
    /// [`FileWriter`](crate::FileWriter), which keeps the access it has.
    ///
    /// [`ErrorKind::AccessDenied`](crate::ErrorKind::AccessDenied) means the
    /// account may not change the permissions, and
    /// [`ErrorKind::Unsupported`](crate::ErrorKind::Unsupported) that the server
    /// can't keep any.
    ///
    /// Leave it out when the file already
    /// [grants the same](SecurityDescriptor::grants_same_access_as): on a Samba
    /// share without ACL storage, setting a DACL gives a file with a plain Unix
    /// mode a POSIX ACL.
    ///
    /// ❗ **Success isn't proof.** A server may store something else than it was
    /// given: a Samba share without ACL storage squeezes the list into Unix
    /// permissions, and one told to keep no ACLs answers success and changes
    /// nothing. When it matters, read it back and ask
    /// [`grants_same_access_as`](SecurityDescriptor::grants_same_access_as); see
    /// the example on [`get_security_descriptor`](Self::get_security_descriptor).
    pub async fn set_dacl(&self, conn: &mut Connection, path: &str, dacl: &Dacl) -> Result<()> {
        let conn = &mut self.pinned_conn(conn);
        // The CLOSE carries the handle the CREATE opens (pinned before it).
        let conn = &mut conn.pinned_to_session();
        trace!("security: set {dacl:?} path={path:?}");

        let create = CreateRequest {
            requested_oplock_level: OplockLevel::None,
            impersonation_level: ImpersonationLevel::Impersonation,
            desired_access: FileAccessMask::new(FileAccessMask::WRITE_DAC),
            file_attributes: 0,
            share_access: SHARE_ALL,
            create_disposition: CreateDisposition::FileOpen,
            create_options: FILE_OPEN_REPARSE_POINT,
            name: self.format_path(path),
            create_contexts: vec![],
        };
        let set = SetInfoRequest {
            info_type: InfoType::Security,
            file_info_class: 0,
            additional_information: DACL_SECURITY_INFORMATION,
            file_id: FileId::SENTINEL,
            buffer: dacl.to_wire(),
        };
        let set_charge = credits::charge_for_payload(set.buffer.len() as u64);
        // ❌ Nothing may follow the SET_INFO: it can go async (module docs).
        let ops = [
            CompoundOp {
                command: Command::Create,
                body: &create,
                tree_id: Some(self.tree_id),
                credit_charge: CreditCharge(1),
            },
            CompoundOp {
                command: Command::SetInfo,
                body: &set,
                tree_id: Some(self.tree_id),
                credit_charge: CreditCharge(set_charge),
            },
        ];
        let responses = all_or_first_err(conn.execute_compound(&ops).await?, ops.len())?;
        let refused = |status, command| Err(Error::Protocol { status, command });
        if responses[0].header.status != NtStatus::SUCCESS {
            return refused(responses[0].header.status, Command::Create);
        }
        let file_id = CreateResponse::unpack(&mut ReadCursor::new(&responses[0].body))?.file_id;
        let closed = OpenHandle::new(self, conn, file_id, "set_dacl")
            .close(self, conn)
            .await;
        if responses[1].header.status != NtStatus::SUCCESS {
            return refused(responses[1].header.status, Command::SetInfo);
        }
        // The DACL is in place whatever the CLOSE said.
        if let Err(e) = closed {
            debug!("security: CLOSE after setting a DACL didn't succeed ({e}) path={path:?}");
        }
        debug!("security: set the DACL path={path:?}");
        Ok(())
    }
}

/// Puts a server's bytes through everything a consumer can do with them, for
/// the fuzz target and the property tests. A descriptor that parses has to
/// survive being sent: what lands grants what was read.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn exercise(bytes: &[u8]) {
    let Ok(read) = SecurityDescriptor::from_bytes(bytes) else {
        return;
    };
    assert!(
        read.grants_same_access_as(&read),
        "a descriptor differs from itself"
    );
    let Some(dacl) = read.dacl() else {
        return;
    };
    let landed = SecurityDescriptor::from_bytes(dacl.to_wire())
        .expect("what we send has to parse as what we read");
    assert!(
        landed.grants_same_access_as(&read),
        "the DACL changed on the way out"
    );
}

#[cfg(test)]
#[path = "security_tests.rs"]
mod tests;
