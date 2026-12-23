//! Live byte counts for what a transport is receiving ([`ReceiveProgress`])
//! and sending ([`SendProgress`]).
//!
//! A transport hands the connection a frame only once the whole of it has
//! arrived, and a large one can spend a long time arriving: an 8 MB READ
//! response over a 200 KB/s link is 40 s on the wire. [`ReceiveProgress`] is
//! how the bytes inside it become visible while that happens, to a rate
//! display and, more importantly, to the connection's liveness clock.
//!
//! **Counts and timestamps only, never data.** A partial frame is unverified:
//! a signature (or an AEAD tag, when the session encrypts) covers the whole
//! message, so nothing may act on its bytes until the frame is complete and
//! has passed verification. Knowing that bytes are landing is safe; knowing
//! what they say is not.
//!
//! The sending side has the same shape for the same reason: a large WRITE can
//! spend a long time going out, and "bytes are still leaving" is what tells a
//! slow link from a stuck one.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// When a byte last moved, as an atomic: written on the hot path, readable
/// from any thread.
#[derive(Debug)]
struct ByteClock {
    epoch: Instant,
    /// Nanoseconds from `epoch` to the last byte, plus one so zero can mean
    /// "never".
    last: AtomicU64,
}

impl ByteClock {
    fn new() -> Self {
        Self {
            epoch: crate::rt::now(),
            last: AtomicU64::new(0),
        }
    }

    fn stamp(&self) {
        let nanos = u64::try_from(crate::rt::since(self.epoch).as_nanos()).unwrap_or(u64::MAX - 1);
        self.last.store(nanos + 1, Ordering::Relaxed);
    }

    fn read(&self) -> Option<Instant> {
        match self.last.load(Ordering::Relaxed) {
            0 => None,
            nanos => self.epoch.checked_add(Duration::from_nanos(nanos - 1)),
        }
    }
}

/// "No frame is arriving", in [`ReceiveProgress::frame_len`].
const NO_FRAME: u64 = u64::MAX;

/// Byte counts for what a transport is receiving, published as the bytes land
/// rather than when a frame completes, and readable from any thread.
///
/// A transport owns one, updates it from its receive path, and hands it out
/// through [`TransportReceive::receive_progress`](super::TransportReceive::receive_progress).
/// The update side is built for the hot path: [`record`](Self::record) is one
/// relaxed add, one clock read, and one relaxed store, with no allocation and
/// no lock.
///
/// Counts **payload** bytes, the SMB2 message(s) inside each frame, and not
/// the 4-byte length prefix, so once a frame completes the running total
/// agrees with the connection's `wire_bytes_received` counter.
///
/// The fields are separate atomics, so a [`snapshot`](Self::snapshot) is
/// eventually consistent like every other diagnostic in this crate: `frame`
/// can trail `bytes` by one update. The snapshot clamps what it reports so a
/// torn read can never show a frame more than complete.
#[derive(Debug)]
pub struct ReceiveProgress {
    clock: ByteClock,
    /// Payload bytes received, every frame, the one still arriving included.
    bytes: AtomicU64,
    /// `bytes` as it stood when the current frame's prefix arrived.
    frame_start: AtomicU64,
    /// The current frame's payload length, or [`NO_FRAME`] between frames.
    /// Published last on the way in and first on the way out, so a reader that
    /// sees a length also sees the `frame_start` that goes with it.
    frame_len: AtomicU64,
}

impl ReceiveProgress {
    /// A counter that has seen nothing yet.
    pub fn new() -> Self {
        Self {
            clock: ByteClock::new(),
            bytes: AtomicU64::new(0),
            frame_start: AtomicU64::new(0),
            frame_len: AtomicU64::new(NO_FRAME),
        }
    }

    /// A frame's length prefix has arrived, and `len` payload bytes follow.
    ///
    /// The prefix is bytes from the server too, so this stamps the clock.
    pub fn begin_frame(&self, len: usize) {
        self.clock.stamp();
        self.frame_start
            .store(self.bytes.load(Ordering::Relaxed), Ordering::Relaxed);
        self.frame_len.store(len as u64, Ordering::Release);
    }

    /// `n` more payload bytes of the current frame have landed.
    pub fn record(&self, n: usize) {
        self.bytes.fetch_add(n as u64, Ordering::Relaxed);
        self.clock.stamp();
    }

    /// The current frame is over: complete, or abandoned because the
    /// transport failed partway.
    pub fn end_frame(&self) {
        self.frame_len.store(NO_FRAME, Ordering::Release);
    }

    /// A whole frame of `len` payload bytes arrived at once.
    ///
    /// For a transport that only ever sees complete frames. Keeps the totals
    /// and the clock right, and can say nothing about a frame in progress,
    /// because there never is one it can see.
    pub fn record_whole_frame(&self, len: usize) {
        self.begin_frame(len);
        self.record(len);
        self.end_frame();
    }

    /// What has arrived so far.
    pub fn snapshot(&self) -> ReceiveSnapshot {
        // Acquire pairs with `begin_frame`'s release, so a length read here
        // comes with the `frame_start` stored before it, and `bytes` read
        // after that can't be older than the start.
        let len = self.frame_len.load(Ordering::Acquire);
        let start = self.frame_start.load(Ordering::Relaxed);
        let bytes = self.bytes.load(Ordering::Relaxed);
        let frame = (len != NO_FRAME).then(|| FrameProgress {
            received: bytes.saturating_sub(start).min(len),
            len,
        });
        ReceiveSnapshot {
            bytes,
            frame,
            last_byte_at: self.clock.read(),
        }
    }
}

impl Default for ReceiveProgress {
    fn default() -> Self {
        Self::new()
    }
}

/// A reading of a [`ReceiveProgress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReceiveSnapshot {
    /// Payload bytes received so far, including the part of a frame that is
    /// still arriving.
    pub bytes: u64,
    /// The frame currently arriving, or `None` between frames.
    pub frame: Option<FrameProgress>,
    /// When the last byte from the server landed, or `None` if none has.
    pub last_byte_at: Option<Instant>,
}

/// How far into a frame the transport is.
///
/// ❌ Never treat `received` as data you have. The frame is unverified until
/// it completes, so this is good for a rate or a liveness signal, and a byte
/// bar that counted it would have to roll back if the frame then failed its
/// signature check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct FrameProgress {
    /// Payload bytes of this frame received so far.
    pub received: u64,
    /// The frame's payload length, from its length prefix.
    pub len: u64,
}

/// Byte counts for what a transport is sending, published as the socket takes
/// the bytes rather than when a frame is out, and readable from any thread.
///
/// A transport owns one, updates it from its send path, and hands it out
/// through [`TransportSend::send_progress`](super::TransportSend::send_progress).
///
/// **What counts is a byte the socket accepted**, which is not a byte the
/// server read, or even one that reached its machine: the operating system
/// buffers up to a few megabytes. But once that buffer is full, it takes more
/// only as the other end takes some off it, so a socket still accepting bytes
/// under a backlog has someone on the other end. It doesn't work the other way
/// round: macOS can take 4 MiB at once and then nothing until most of it is
/// delivered, so a pause isn't proof of a stuck socket.
#[derive(Debug)]
pub struct SendProgress {
    clock: ByteClock,
    bytes: AtomicU64,
}

impl SendProgress {
    /// A counter that has seen nothing yet.
    pub fn new() -> Self {
        Self {
            clock: ByteClock::new(),
            bytes: AtomicU64::new(0),
        }
    }

    /// The socket took `n` more payload bytes. Count the SMB2 message, not
    /// the transport's own framing. `0` moves only the clock.
    pub fn record(&self, n: usize) {
        self.bytes.fetch_add(n as u64, Ordering::Relaxed);
        self.clock.stamp();
    }

    /// What the socket has taken so far.
    pub fn snapshot(&self) -> SendSnapshot {
        SendSnapshot {
            bytes: self.bytes.load(Ordering::Relaxed),
            last_byte_at: self.clock.read(),
        }
    }
}

impl Default for SendProgress {
    fn default() -> Self {
        Self::new()
    }
}

/// A reading of a [`SendProgress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SendSnapshot {
    /// Payload bytes the socket has taken so far, the part of a frame still
    /// going out included.
    pub bytes: u64,
    /// When the socket last took a byte, or `None` if it never has.
    pub last_byte_at: Option<Instant>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_counter_has_seen_nothing() {
        let p = ReceiveProgress::new();
        let s = p.snapshot();
        assert_eq!(s.bytes, 0);
        assert_eq!(s.frame, None);
        assert_eq!(s.last_byte_at, None);
    }

    #[test]
    fn a_frame_in_progress_reports_how_far_in_it_is() {
        let p = ReceiveProgress::new();
        p.record_whole_frame(100);
        p.begin_frame(1000);
        p.record(300);
        let s = p.snapshot();
        assert_eq!(s.bytes, 400, "the running total includes the partial frame");
        assert_eq!(
            s.frame,
            Some(FrameProgress {
                received: 300,
                len: 1000
            }),
            "the frame counts from its own start, not from the connection's"
        );
        assert!(s.last_byte_at.is_some());

        p.record(700);
        p.end_frame();
        let s = p.snapshot();
        assert_eq!(s.bytes, 1100);
        assert_eq!(s.frame, None);
    }

    #[test]
    fn the_clock_moves_with_every_piece() {
        let p = ReceiveProgress::new();
        p.begin_frame(10);
        let first = p.snapshot().last_byte_at.unwrap();
        std::thread::sleep(Duration::from_millis(5));
        p.record(1);
        let second = p.snapshot().last_byte_at.unwrap();
        assert!(second > first, "a piece landing is a sign of life");
    }

    #[test]
    fn an_empty_frame_still_counts_as_the_server_speaking() {
        let p = ReceiveProgress::new();
        p.record_whole_frame(0);
        let s = p.snapshot();
        assert_eq!(s.bytes, 0);
        assert!(s.last_byte_at.is_some());
    }
}
