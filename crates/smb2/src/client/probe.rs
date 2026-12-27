//! [`probe_server`]: is there still an SMB server at this address?

use std::time::Duration;

use log::debug;

use crate::client::connection::Connection;
use crate::error::{Error, Result};
use crate::rt;

/// Ask the server at `addr` whether it's still there, over a connection of its
/// own.
///
/// This is for a connection that has gone quiet, when you want to know whether
/// waiting makes sense. Some servers handle one connection's requests one at a
/// time, and while one of them waits for a slow disk, that connection hears
/// nothing. The same server still answers a new connection at once.
///
/// It opens a TCP connection to `addr` (`"host:port"`, as for
/// [`Connection::connect`]), sends one SMB2 NEGOTIATE, and closes it again. It
/// doesn't sign in, so it needs no credentials.
///
/// - **`Ok(())`**: an SMB server answered, even if only to refuse. It doesn't
///   promise that your quiet connection will recover, only that the server
///   behind it runs and is reachable.
/// - **[`Error::Timeout`]**: something took the connection and didn't answer in
///   time, or looking up the name took all of it.
/// - **[`Error::ConnectFailed`]** or **[`Error::HostLookupFailed`]**: nothing
///   there could be reached. Within `timeout` too.
/// - **[`Error::Io`]**: `addr` isn't a `host:port`, so nobody was asked.
/// - **Any other error**: it hung up, or what it sent isn't SMB2. A server that
///   only speaks SMB1 ends here as well.
///
/// `timeout` bounds the whole call. A few seconds is plenty on a local network.
///
/// It touches none of your other connections, so you can call it while
/// transfers run, as often as you need. An answer isn't progress for a request
/// that's stuck: that one's own time runs on, and
/// [`Connection::liveness`] still says what it said before. What follows from
/// the answer is up to you: wait on, raise
/// [`Connection::set_silence_limit`], or give up with
/// [`Connection::mark_dead`].
///
/// ```no_run
/// # async fn example(client: &mut smb2::SmbClient) {
/// use std::time::Duration;
/// use smb2::Liveness;
///
/// // A busy server gets up to 10 minutes. One that's gone doesn't.
/// let conn = client.connection().clone();
/// conn.set_silence_limit(Some(Duration::from_secs(600)));
/// tokio::spawn(async move {
///     loop {
///         tokio::time::sleep(Duration::from_secs(15)).await;
///         match conn.liveness() {
///             Liveness::Disconnected => break,
///             Liveness::Quiet { silent_for } if silent_for > Duration::from_secs(30) => {
///                 let answer = smb2::probe_server("nas.local:445", Duration::from_secs(5)).await;
///                 if answer.is_err() {
///                     conn.mark_dead(); // every request on it ends now
///                     break;
///                 }
///             }
///             _ => {}
///         }
///     }
/// });
/// # }
/// ```
pub async fn probe_server(addr: &str, timeout: Duration) -> Result<()> {
    let started = rt::now();
    let conn = Connection::connect(addr, timeout).await?;
    ask(conn, timeout.saturating_sub(rt::since(started))).await
}

/// The question itself, on a connection made for it.
pub(super) async fn ask(mut conn: Connection, timeout: Duration) -> Result<()> {
    // `timeout` is the only limit here, whatever the defaults say.
    conn.set_response_timeout(None);
    conn.set_send_timeout(None);
    conn.set_keepalive(None);
    let _closes = ClosesOnDrop(conn.clone());
    match rt::timeout(timeout, conn.negotiate()).await {
        Ok(Ok(())) => Ok(()),
        // An SMB2 answer that `negotiate` can't use comes from a live server
        // all the same.
        Ok(Err(refusal @ (Error::Protocol { .. } | Error::InvalidData { .. }))) => {
            debug!("probe: the server is there, and answered: {refusal}");
            Ok(())
        }
        Ok(Err(e)) => Err(e),
        Err(_elapsed) => Err(Error::Timeout),
    }
}

/// Closes the connection at once, however the probe ends, a caller who drops
/// it included. A question stuck in the socket would hold it open otherwise.
struct ClosesOnDrop(Connection);

impl Drop for ClosesOnDrop {
    fn drop(&mut self) {
        self.0.mark_dead();
    }
}
