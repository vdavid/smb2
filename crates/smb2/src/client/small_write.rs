//! Small files written in one frame: replacing, exclusive, and under a
//! temporary name that the next frame renames.
//!
//! All of them send the same first frame, CREATE + WRITE + FLUSH
//! ([`Tree::send_small_write`]), and differ in what they do with the handle it
//! leaves open.
//!
//! ❌ Nothing may follow a FLUSH in its frame (AGENTS.md pitfall 33): Samba up
//! to 4.15 crashes on it, and Windows refuses it. The one exception is a
//! caller vouching for its server (`one_frame_small_writes`).

use log::{debug, trace};

use crate::client::connection::{CompoundOp, Connection, Frame};
use crate::client::credits;
use crate::client::tree::{
    build_rename_info_buffer, normalize_path, OpenHandle, Tree, FILE_DISPOSITION_INFORMATION,
    FILE_NON_DIRECTORY_FILE, FILE_RENAME_INFORMATION,
};
use crate::error::{Leftover, Result, WriteThenRenameOutcome};
use crate::msg::close::CloseRequest;
use crate::msg::create::{
    CreateAction, CreateDisposition, CreateRequest, CreateResponse, ImpersonationLevel, ShareAccess,
};
use crate::msg::flush::FlushRequest;
use crate::msg::query_info::InfoType;
use crate::msg::set_info::SetInfoRequest;
use crate::msg::write::{WriteRequestRef, WriteResponse};
use crate::pack::{ReadCursor, Unpack};
use crate::types::flags::{FileAccessMask, FileAttributes};
use crate::types::status::NtStatus;
use crate::types::{Command, CreditCharge, FileId, OplockLevel};
use crate::Error;

/// What the first frame of a small write did once its CREATE went through.
struct SmallWrite {
    /// The handle, already disarmed when the chain's own CLOSE closed it.
    open: OpenHandle,
    /// `None` when the file may be deleted through `open`: this call created
    /// it, and `open` can only be that file's handle. Otherwise what a failed
    /// write leaves. See [`Tree::remove_new_file`].
    stays: Option<Leftover>,
    /// The bytes written and flushed, or why they weren't.
    written: Result<u64>,
}

/// How a SET_INFO + CLOSE frame on a handle ended ([`Tree::set_info_and_close`]).
enum FollowUp {
    /// The server never got it, for sure.
    NotSent(Error),
    /// It went out, and no answer to the SET_INFO came back that can be
    /// trusted: the server may have run it.
    Unanswered(Error),
    /// The server refused the SET_INFO.
    Refused(Error),
    /// The server did the SET_INFO, and this is what became of the CLOSE.
    Done(Result<()>),
}

impl Tree {
    /// Write a small file: CREATE + WRITE + FLUSH in one compound frame, then
    /// a standalone CLOSE (2 round trips).
    ///
    /// For files up to [`Connection::compound_write_limit`]. For larger ones, use
    /// [`write_file_pipelined`](Self::write_file_pipelined).
    ///
    /// The FLUSH ends its chain. A server may refuse an operation that goes
    /// async anywhere but last in a compound (MS-SMB2 § 3.3.5.2.7), a FLUSH
    /// is the one that does, and on Samba up to 4.15 that refusal also crashes
    /// the server's connection process. The data is flushed when this
    /// returns, and a refused FLUSH is an error (after the handle is closed).
    /// So is a server that writes only part of `data`.
    ///
    /// A refusal is an [`Error::Protocol`] naming the command. Naming
    /// [`Command::Create`], it changed nothing. After any other error, the file
    /// may be at the path, empty, short, or whole but not flushed. This call
    /// never deletes it, since it may have been there before, and what's left of
    /// it (its permissions, its creation date) isn't this call's to throw away.
    ///
    /// With [`Connection::set_one_frame_small_writes`] the CLOSE rides in the
    /// same frame after the FLUSH (1 round trip), for a server known to take
    /// that. Whatever that chain leaves open still gets a standalone CLOSE.
    ///
    /// Dropping the future after the first frame doesn't leave the handle open:
    /// a CLOSE goes out once the server has answered the frame. The file itself
    /// stays, whole or not. The one exception is a drop while the standalone
    /// CLOSE is still waiting to be sent (no credit on hand, say): it isn't sent
    /// again, and the handle stays open until the session ends.
    ///
    /// Creates the file, or REPLACES whatever holds the name (`FileOverwriteIf`).
    /// When the name must be new, use
    /// [`write_file_compound_exclusive`](Self::write_file_compound_exclusive).
    pub async fn write_file_compound(
        &self,
        conn: &mut Connection,
        path: &str,
        data: &[u8],
    ) -> Result<u64> {
        // The CLOSE carries the handle the CREATE opens, so both go out pinned
        // to the session it opens in (pinned before the CREATE).
        let conn = &mut self.pinned_conn(conn).pinned_to_session();
        let close_in_chain = conn.one_frame_small_writes();
        let replace = CreateDisposition::FileOverwriteIf;
        let SmallWrite { open, written, .. } = self
            .send_small_write(conn, path, data, replace, false, close_in_chain)
            .await?;
        self.close_if_open(conn, open).await;
        // ❌ Never deleted, whatever the server says about having created it.
        // If the file was there before, it still has its permissions, creation
        // date, and other hard links, and after a refused FLUSH maybe all of
        // the new bytes, and a delete would lose those.
        let bytes_written = written?;
        debug!("tree: write_file_compound done, wrote {bytes_written} bytes");
        Ok(bytes_written)
    }

    /// Write a small NEW file: CREATE + WRITE + FLUSH in one compound frame,
    /// then a standalone CLOSE.
    ///
    /// The same write as
    /// [`write_file_compound`](Self::write_file_compound), with the CREATE
    /// asking for a new file (`FileCreate`): if the name already exists, the
    /// server refuses with `STATUS_OBJECT_NAME_COLLISION`, which surfaces as
    /// [`crate::ErrorKind::AlreadyExists`], and leaves the existing file
    /// untouched. The server decides it atomically, so a file another writer
    /// put at the name after the caller last looked is refused too, never
    /// replaced.
    ///
    /// The refusal is an [`Error::Protocol`] naming [`Command::Create`], so a
    /// caller can tell that nothing was opened or written, and there is nothing
    /// of its own to clean up at that name.
    ///
    /// If the write fails after that, the file can only be this call's own, so
    /// it's removed again, through the handle that's still open. The error is
    /// an [`Error::CompoundWriteFailed`], and its [`leftover`](Leftover) says
    /// whether that worked:
    ///
    /// ```no_run
    /// # async fn example(tree: &smb2::Tree, conn: &mut smb2::client::Connection) -> Result<(), smb2::Error> {
    /// use smb2::{Error, Leftover};
    ///
    /// match tree.write_file_compound_exclusive(conn, "new.txt", b"hi").await {
    ///     Err(Error::CompoundWriteFailed { leftover, source }) => match leftover {
    ///         Leftover::Removed => println!("{source}"),
    ///         Leftover::Kept => println!("{source}, and new.txt is incomplete"),
    ///         _ => println!("{source}, and new.txt may be there, incomplete"),
    ///     },
    ///     other => println!("wrote {} bytes", other?),
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// A connection lost during the write comes back as that, and so does an
    /// answer that never came. Nobody knows then whether the file is there.
    /// Dropping the future closes the handle, and doesn't promise to remove the
    /// file.
    ///
    /// Removing it takes the right to delete, so the CREATE asks for that too.
    /// Where the server refuses it (a folder you may only add files to), the
    /// write goes out once more without, and a failure then leaves the file. So
    /// does one with [`Connection::set_one_frame_small_writes`], where the
    /// CLOSE is on its way before the failure is known.
    pub async fn write_file_compound_exclusive(
        &self,
        conn: &mut Connection,
        path: &str,
        data: &[u8],
    ) -> Result<u64> {
        let conn = &mut self.pinned_conn(conn).pinned_to_session();
        let close_in_chain = conn.one_frame_small_writes();
        let create = CreateDisposition::FileCreate;
        let mut sent = self
            .send_small_write(conn, path, data, create, true, close_in_chain)
            .await;
        // A folder may let people add files and not delete them.
        if let Err(Error::Protocol {
            status: NtStatus::ACCESS_DENIED,
            command: Command::Create,
        }) = sent
        {
            debug!("tree: small write refused, retrying without DELETE access path={path:?}");
            sent = self
                .send_small_write(conn, path, data, create, false, close_in_chain)
                .await;
        }
        let sent = sent?;
        let bytes_written = match sent.written {
            Ok(bytes_written) => {
                self.close_if_open(conn, sent.open).await;
                bytes_written
            }
            Err(e) => {
                let left = self.remove_new_file(conn, sent.open, sent.stays).await;
                return Err(failed_write(left, e));
            }
        };
        debug!("tree: write_file_compound_exclusive done, wrote {bytes_written} bytes");
        Ok(bytes_written)
    }

    /// Write a small file under a temporary name, then rename it to its final
    /// one, so the final name never holds part of a file (2 round trips, the
    /// same as [`write_file_compound`](Self::write_file_compound)).
    ///
    /// The first frame creates `temp`, writes `data`, and flushes it. Only if
    /// all of that worked, the second one renames the file to `to` through the
    /// handle that's still open, and closes it. Nothing else can get at the
    /// file in between.
    ///
    /// Both names must be free, and neither is ever replaced. Both are
    /// relative to the share, and `to` may be in another folder. You choose
    /// `temp`, so pick a name nobody else uses. Like
    /// [`write_file_compound`](Self::write_file_compound), it's for data up to
    /// [`Connection::compound_write_limit`]. To replace a file instead, write a
    /// temporary one and use [`rename_with`](Self::rename_with).
    ///
    /// # Errors
    ///
    /// Always [`Error::WriteThenRenameFailed`], whose
    /// [`outcome`](WriteThenRenameOutcome) says what's on the share:
    ///
    /// ```no_run
    /// # async fn example(tree: &smb2::Tree, conn: &mut smb2::client::Connection) -> Result<(), smb2::Error> {
    /// use smb2::{Error, WriteThenRenameOutcome};
    ///
    /// match tree.write_file_then_rename(conn, "a.txt.tmp-7f3k", "a.txt", b"hi").await {
    ///     Ok(_) => println!("saved"),
    ///     Err(Error::WriteThenRenameFailed { outcome, source }) => match outcome {
    ///         // The temporary file is whole, so it can go somewhere else.
    ///         WriteThenRenameOutcome::NameTaken => {
    ///             tree.rename(conn, "a.txt.tmp-7f3k", "a (1).txt").await?
    ///         }
    ///         // Look for both names once there's a connection again.
    ///         WriteThenRenameOutcome::RenameUnanswered => println!("not sure: {source}"),
    ///         _ => println!("not saved: {source}"),
    ///     },
    ///     Err(e) => return Err(e),
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// A temporary file that couldn't be written is removed again, as in
    /// [`write_file_compound_exclusive`](Self::write_file_compound_exclusive).
    /// One that's whole stays when the rename is refused.
    ///
    /// Dropping the future closes the handle. The file may then be under either
    /// name, or not there at all.
    pub async fn write_file_then_rename(
        &self,
        conn: &mut Connection,
        temp: &str,
        to: &str,
        data: &[u8],
    ) -> Result<u64> {
        let failed = |outcome, source| Error::WriteThenRenameFailed {
            outcome,
            source: Box::new(source),
        };
        let before = |e| failed(WriteThenRenameOutcome::BeforeRename, e);
        let conn = &mut self.pinned_conn(conn).pinned_to_session();
        // The handle has to outlive the first frame, so its CLOSE never rides
        // in it, whatever `one_frame_small_writes` says.
        let create = CreateDisposition::FileCreate;
        let sent = self
            .send_small_write(conn, temp, data, create, true, false)
            .await
            .map_err(before)?;
        let bytes_written = match sent.written {
            Ok(bytes_written) => bytes_written,
            Err(e) => {
                let left = self.remove_new_file(conn, sent.open, sent.stays).await;
                return Err(before(failed_write(left, e)));
            }
        };

        // Share-relative, without the DFS prefix a CREATE needs, like `rename`.
        let rename = build_rename_info_buffer(&normalize_path(to), false);
        match self
            .set_info_and_close(conn, sent.open, FILE_RENAME_INFORMATION, rename)
            .await
        {
            // The rename is done, whatever became of the CLOSE.
            FollowUp::Done(_) => {
                debug!("tree: wrote {bytes_written} bytes and renamed temp={temp:?} to={to:?}");
                Ok(bytes_written)
            }
            FollowUp::NotSent(e) => Err(before(e)),
            FollowUp::Unanswered(e) => Err(failed(WriteThenRenameOutcome::RenameUnanswered, e)),
            FollowUp::Refused(e) if e.status() == Some(NtStatus::OBJECT_NAME_COLLISION) => {
                Err(failed(WriteThenRenameOutcome::NameTaken, e))
            }
            FollowUp::Refused(e) => Err(failed(WriteThenRenameOutcome::RenameRefused, e)),
        }
    }

    /// Send CREATE + WRITE + FLUSH in one frame, plus the CLOSE when
    /// `close_in_chain`.
    ///
    /// `Err` when there's no handle to deal with: the CREATE was refused, its
    /// answer doesn't parse, or an answer went missing. Everything that fails
    /// after the CREATE is in [`SmallWrite::written`], next to the handle, and
    /// what happens to that is the caller's call.
    ///
    /// `conn` is pinned to the session. `may_delete` asks for the right to
    /// delete the file on top of what a write needs.
    async fn send_small_write(
        &self,
        conn: &Connection,
        path: &str,
        data: &[u8],
        create_disposition: CreateDisposition,
        may_delete: bool,
        close_in_chain: bool,
    ) -> Result<SmallWrite> {
        trace!(
            "tree: small write path={:?}, len={}, disposition={:?}",
            path,
            data.len(),
            create_disposition
        );
        let delete = if may_delete {
            FileAccessMask::DELETE
        } else {
            0
        };
        // Build CREATE request (write access, the caller's disposition).
        let create_req = CreateRequest {
            requested_oplock_level: OplockLevel::None,
            impersonation_level: ImpersonationLevel::Impersonation,
            desired_access: FileAccessMask::new(
                FileAccessMask::FILE_WRITE_DATA
                    | FileAccessMask::FILE_WRITE_ATTRIBUTES
                    | FileAccessMask::SYNCHRONIZE
                    | delete,
            ),
            file_attributes: FileAttributes::NORMAL,
            share_access: ShareAccess(0),
            create_disposition,
            create_options: FILE_NON_DIRECTORY_FILE,
            name: self.format_path(path),
            create_contexts: vec![],
        };

        // Build WRITE request with sentinel FileId.
        // DataOffset = Header::SIZE (64) + WriteRequest fixed body (48) = 0x70.
        let write_credit_charge = credits::charge_for_payload(data.len() as u64);
        let write_req = WriteRequestRef {
            data_offset: 0x70,
            offset: 0,
            file_id: FileId::SENTINEL,
            channel: 0,
            remaining_bytes: 0,
            write_channel_info_offset: 0,
            write_channel_info_length: 0,
            flags: 0,
            data,
        };

        let flush_req = FlushRequest {
            file_id: FileId::SENTINEL,
        };

        let close_req = CloseRequest {
            flags: 0,
            file_id: FileId::SENTINEL,
        };

        // ❌ By default nothing may follow the FLUSH: it's the op that goes
        // async, and only the last op in a chain may (AGENTS.md pitfall 33).
        // The CLOSE rides along only when the caller vouched for the server.
        let ops = [
            CompoundOp {
                command: Command::Create,
                body: &create_req,
                tree_id: Some(self.tree_id),
                credit_charge: CreditCharge(1),
            },
            CompoundOp {
                command: Command::Write,
                body: &write_req,
                tree_id: Some(self.tree_id),
                credit_charge: CreditCharge(write_credit_charge),
            },
            CompoundOp {
                command: Command::Flush,
                body: &flush_req,
                tree_id: Some(self.tree_id),
                credit_charge: CreditCharge(1),
            },
            CompoundOp {
                command: Command::Close,
                body: &close_req,
                tree_id: Some(self.tree_id),
                credit_charge: CreditCharge(1),
            },
        ];
        let ops = if close_in_chain { &ops[..] } else { &ops[..3] };

        let responses =
            super::tree::all_or_first_err(conn.execute_compound(ops).await?, ops.len())?;
        let (create, write, flush) = (&responses[0], &responses[1], &responses[2]);
        // CREATE failed -- the rest fail too (cascaded). No handle to clean up.
        accepted(create, Command::Create)?;
        let created = CreateResponse::unpack(&mut ReadCursor::new(&create.body))?;
        // From here on, whatever happens, the handle gets its CLOSE.
        let mut open = OpenHandle::new(self, conn, created.file_id, "a small write");
        // A CLOSE in the chain that didn't succeed left the handle open (a
        // server fails it along with a refused WRITE or FLUSH).
        if responses
            .get(3)
            .is_some_and(|close| close.header.status == NtStatus::SUCCESS)
        {
            open.disarm();
        }

        let written = written_and_flushed(write, flush, data.len());
        if let Err(e) = &written {
            debug!("tree: small write failed after its CREATE: {e}");
        }
        let new = create_disposition == CreateDisposition::FileCreate;
        let stays = if !new || created.create_action != CreateAction::FileCreated {
            // The disposition is what proves the file new, but a server that
            // says otherwise is believed. ❌ Not `Kept`, which a caller may
            // delete by name.
            Some(Leftover::Unknown)
        } else if !may_delete || close_in_chain {
            // A CLOSE in the chain, refused or not, may have let go of the
            // handle, so its file id may be another open's by now.
            Some(Leftover::Kept)
        } else {
            None
        };
        Ok(SmallWrite {
            open,
            stays,
            written,
        })
    }

    /// Send SET_INFO + CLOSE on `open` in one frame. Whatever the answers are,
    /// the handle is closed or its CLOSE is on its way when this returns or is
    /// dropped (a server that refuses the CLOSE along with the SET_INFO gets a
    /// CLOSE of its own).
    async fn set_info_and_close(
        &self,
        conn: &mut Connection,
        mut open: OpenHandle,
        file_info_class: u8,
        buffer: Vec<u8>,
    ) -> FollowUp {
        let set_info = SetInfoRequest {
            info_type: InfoType::File,
            file_info_class,
            additional_information: 0,
            file_id: open.id(),
            buffer,
        };
        let close = CloseRequest {
            flags: 0,
            file_id: FileId::SENTINEL,
        };
        let ops = [
            CompoundOp::new(Command::SetInfo, &set_info, Some(self.tree_id)),
            CompoundOp::new(Command::Close, &close, Some(self.tree_id)),
        ];
        let answers = conn.execute_compound_then(&ops, || open.disarm()).await;
        let mut answers = match answers {
            Ok(answers) => answers.into_iter(),
            // Never queued, or the writer says the server didn't get all of
            // it. ❌ `Disconnected` proves neither.
            Err(e)
                if open.is_open()
                    || matches!(e, Error::SendTimeout { .. } | Error::SendFailed { .. }) =>
            {
                return FollowUp::NotSent(e);
            }
            Err(e) => return FollowUp::Unanswered(e),
        };
        let set_info = answers.next().unwrap_or(Err(Error::Disconnected));
        let close = answers.next().unwrap_or(Err(Error::Disconnected));
        let closed = close.and_then(|frame| accepted(&frame, Command::Close));
        // Refused, so the handle is still open. An unanswered CLOSE gets no
        // second one: the server may have run it (AGENTS.md pitfall 37).
        if let Err(e @ Error::Protocol { .. }) = &closed {
            debug!("tree: CLOSE after a SET_INFO refused, sending one on its own: {e}");
            let open = OpenHandle::new(self, conn, open.id(), "a small write");
            self.close_if_open(conn, open).await;
        }
        match set_info {
            Ok(frame) => match accepted(&frame, Command::SetInfo) {
                Ok(()) => FollowUp::Done(closed),
                Err(e) => FollowUp::Refused(e),
            },
            // The server's own (verified) refusal, only routed as an error.
            Err(e @ Error::SessionExpired) => FollowUp::Refused(e),
            Err(e) => FollowUp::Unanswered(e),
        }
    }

    /// Take back the file a small write created and then failed to fill,
    /// unless it `stays`, and close it either way. Says what's left at the path.
    ///
    /// ❌ Only through the handle. It shares nothing, so no other client can
    /// have put a file of theirs at the name, which a delete by name can't know.
    async fn remove_new_file(
        &self,
        conn: &mut Connection,
        open: OpenHandle,
        stays: Option<Leftover>,
    ) -> Leftover {
        if let Some(leftover) = stays {
            self.close_if_open(conn, open).await;
            return leftover;
        }
        // DeletePending = true (MS-FSCC § 2.4.11); the CLOSE makes it happen.
        match self
            .set_info_and_close(conn, open, FILE_DISPOSITION_INFORMATION, vec![1])
            .await
        {
            FollowUp::Done(Ok(())) => Leftover::Removed,
            // The delete was refused, or never reached the server.
            FollowUp::Refused(e) | FollowUp::NotSent(e) => {
                debug!("tree: a failed write's file stays: {e}");
                Leftover::Kept
            }
            // ❌ A refused CLOSE isn't `Kept`: the server had taken the delete.
            // A QNAP with its recycle bin on answers that and keeps the file,
            // but nothing says that the next server does.
            FollowUp::Unanswered(e) | FollowUp::Done(Err(e)) => {
                debug!("tree: a failed write's file may be gone or not: {e}");
                Leftover::Unknown
            }
        }
    }

    /// Close `open`, unless its CLOSE already went out. A failure is only
    /// logged: the handle goes with the session at worst.
    async fn close_if_open(&self, conn: &mut Connection, open: OpenHandle) {
        if !open.is_open() {
            return;
        }
        if let Err(e) = open.close(self, conn).await {
            debug!("tree: CLOSE after a small write failed: {e}");
        }
    }
}

fn failed_write(leftover: Leftover, source: Error) -> Error {
    Error::CompoundWriteFailed {
        leftover,
        source: Box::new(source),
    }
}

/// `Err` with the server's status when it refused `command`.
fn accepted(frame: &Frame, command: Command) -> Result<()> {
    match frame.header.status {
        NtStatus::SUCCESS => Ok(()),
        status => Err(Error::Protocol { status, command }),
    }
}

/// How many bytes a WRITE + FLUSH pair put on the server's disk, which is all
/// `sent` of them or an error.
fn written_and_flushed(write: &Frame, flush: &Frame, sent: usize) -> Result<u64> {
    accepted(write, Command::Write)?;
    let count = WriteResponse::unpack(&mut ReadCursor::new(&write.body))?.count;
    // A server that wrote less than it was sent leaves a short file, so it's
    // refused like `WritePipe::land` does, whatever the FLUSH says.
    if u64::from(count) < sent as u64 {
        return Err(Error::ShortWrite {
            written: u64::from(count),
            sent: sent as u64,
        });
    }
    // Without the FLUSH, nothing vouches for the data.
    accepted(flush, Command::Flush)?;
    Ok(u64::from(count))
}

#[cfg(test)]
#[path = "small_write_tests.rs"]
mod tests;
