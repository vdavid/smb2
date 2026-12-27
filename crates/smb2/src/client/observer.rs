//! One sample per finished request, for a consumer that wants to see how a
//! server is doing while it works: [`Connection::on_request`](crate::client::connection::Connection::on_request).
//!
//! Only numbers, no conclusions: this crate doesn't change anything because of
//! them. With no observer set, a request pays for one relaxed atomic load, and
//! allocates nothing.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use log::error;

use crate::rt;
use crate::types::status::NtStatus;
use crate::types::Command;

/// A consumer's hook for [`RequestSample`]s. See
/// [`Connection::on_request`](crate::client::connection::Connection::on_request).
pub type RequestObserver = Arc<dyn Fn(RequestSample) + Send + Sync>;

/// How one request went, handed to a [`RequestObserver`] when it ended.
///
/// Requests that share a frame get a sample each, with the same times when the
/// answers share one too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RequestSample {
    /// What was asked. The crate's own requests are reported too: the
    /// keepalive's ECHO, a CHANGE_NOTIFY that waits for hours, a reconnect's
    /// login. Pick the ones you care about, WRITE for example.
    pub command: Command,
    /// The size of the request, before encryption or compression: its data plus
    /// about 100 bytes of SMB header.
    pub request_bytes: u64,
    /// The size of the answer, counted the same way. Zero without one.
    pub response_bytes: u64,
    /// How long the request waited on this side: from when it was ready to go
    /// until the socket had taken all of it. This grows when you hand over data
    /// faster than the link takes it. Waiting for SMB credits comes before it,
    /// and isn't in it.
    pub queued: Duration,
    /// How long it took from there until the final answer (or until it was
    /// given up): the link both ways, plus the server's own work. The socket
    /// has a buffer of its own, so on a slow link part of the way out is in
    /// here.
    ///
    /// `None` when the request never got out whole. In rare cases also when the
    /// answer came in before the send was noted down.
    pub response_time: Option<Duration>,
    /// How it ended.
    pub outcome: RequestOutcome,
}

/// How a request ended, in a [`RequestSample`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestOutcome {
    /// The server answered with this status, a refusal included. Some refusals
    /// are part of normal work, like `STATUS_NO_MORE_FILES` at the end of every
    /// listing.
    Answered(NtStatus),
    /// No answer came within the
    /// [response timeout](crate::client::connection::Connection::set_response_timeout).
    TimedOut,
    /// It got no answer that counts: the connection went away or couldn't send
    /// it, or the answer's signature was wrong.
    Failed,
}

/// The connection's observer, if it has one.
#[derive(Default)]
pub(crate) struct ObserverSlot {
    /// Whether `observer` is set, so a request finds out without the lock.
    on: AtomicBool,
    observer: Mutex<Option<RequestObserver>>,
}

impl ObserverSlot {
    pub(crate) fn set(&self, observer: Option<RequestObserver>) {
        let on = observer.is_some();
        let old = {
            let mut slot = self.observer.lock().unwrap();
            self.on.store(on, Ordering::Relaxed);
            std::mem::replace(&mut *slot, observer)
        };
        // Not under the lock: what the consumer captured can do anything when
        // it's dropped.
        drop(old);
    }

    /// Start timing a request that is ready to go, or `None` with nobody
    /// watching.
    pub(crate) fn start(self: &Arc<Self>, command: Command) -> Option<Arc<RequestTiming>> {
        if !self.on.load(Ordering::Relaxed) {
            return None;
        }
        let observer = self.observer.lock().unwrap().clone()?;
        Some(Arc::new(RequestTiming {
            slot: Arc::clone(self),
            observer,
            command,
            queued_at: rt::now(),
            sent_at: OnceLock::new(),
            request_bytes: OnceLock::new(),
            reported: AtomicBool::new(false),
        }))
    }
}

/// One observed request on its way. The waiter, the guard, and the writer
/// task's job share it.
pub(crate) struct RequestTiming {
    slot: Arc<ObserverSlot>,
    observer: RequestObserver,
    command: Command,
    queued_at: Instant,
    /// Set by the writer task, not by the caller it wakes: that one can run
    /// long after, even after the answer.
    sent_at: OnceLock<Instant>,
    request_bytes: OnceLock<u64>,
    reported: AtomicBool,
}

impl RequestTiming {
    pub(crate) fn note_size(&self, bytes: usize) {
        let _ = self.request_bytes.set(bytes as u64);
    }

    pub(crate) fn note_sent(&self, at: Instant) {
        let _ = self.sent_at.set(at);
    }

    /// Hand the sample to the observer. Only the first call does: a failing
    /// connection can end a request from two sides at once.
    ///
    /// ❌ Never under a lock. The observer is the consumer's code, and it may
    /// call back into the connection.
    pub(crate) fn finish(&self, at: Instant, response_bytes: usize, outcome: RequestOutcome) {
        if self.reported.swap(true, Ordering::Relaxed) {
            return;
        }
        let sent_at = self.sent_at.get().copied();
        let sample = RequestSample {
            command: self.command,
            request_bytes: self.request_bytes.get().copied().unwrap_or(0),
            response_bytes: response_bytes as u64,
            queued: sent_at
                .unwrap_or(at)
                .saturating_duration_since(self.queued_at),
            response_time: sent_at.map(|sent| at.saturating_duration_since(sent)),
            outcome,
        };
        // This runs on the connection's own tasks, also while one of them
        // unwinds, where a second panic would end the process.
        if catch_unwind(AssertUnwindSafe(|| (self.observer)(sample))).is_err() {
            error!("the request observer panicked, so it was removed from the connection");
            self.slot.set(None);
        }
    }
}
