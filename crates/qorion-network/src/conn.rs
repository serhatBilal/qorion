//! Authenticated connections (RFC-0005 §3): TCP, TLS 1.3, then the Hello exchange, and only
//! then message I/O.
//!
//! [`dial`] and [`accept`] return an [`Established`] connection only after the peer's Hello
//! has been verified. Before that, nothing but our own Hello is sent and nothing but the
//! peer's Hello is read. [`Established::start`] then runs two threads:
//! * a **reader** that reads the socket without holding the TLS lock, feeds rustls under it,
//!   and hands decoded messages to a callback;
//! * a **writer** that encrypts queued frames under the lock and writes them to the socket
//!   without it.
//!
//! The socket is never written while the lock is held. Holding it there could deadlock two
//! nodes that both fill each other's socket buffers.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use qorion_crypto::{PolicySigner, SignatureProvider};
use qorion_hashing::Hash32;

use crate::NetError;
use crate::auth::{Admission, EXPORTER_LABEL, EXPORTER_LEN, check_hello, make_hello};
use crate::config::{NetworkConfig, PeerEntry, PeerId};
use crate::limits::{Credit, Held, OUTBOUND_MAX_BYTES, Rates};
use crate::message::{FrameReader, Limits, Message, Role};
use crate::tls::{ALPN, TlsContext};

/// Time allowed from TCP connect or accept to a verified Hello.
pub const HELLO_DEADLINE: Duration = Duration::from_secs(5);
/// A connection that receives nothing for this long is closed.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// A socket write that makes no progress for this long closes the connection.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Frames queued for one peer. When the queue is full the peer is disconnected.
pub const OUTBOUND_QUEUE: usize = 1_024;
const READ_CHUNK: usize = 64 * 1024;

/// What a node needs to authenticate connections.
pub struct Local<P> {
    /// Verifies Hellos (and, in the service, seals and transactions).
    pub provider: P,
    /// This node's key.
    pub signer: PolicySigner,
    /// This node's id (its key commitment).
    pub id: PeerId,
    /// Genesis block id.
    pub chain: Hash32,
    /// The peer set.
    pub config: NetworkConfig,
    /// TLS configurations.
    pub tls: TlsContext,
    /// Frame limits.
    pub limits: Limits,
}

impl<P> core::fmt::Debug for Local<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Local")
            .field("id", &crate::config::hex(&self.id))
            .finish_non_exhaustive()
    }
}

/// A connection whose peer has been authenticated, not yet started.
pub struct Established {
    peer: PeerId,
    role: Role,
    conn: rustls::Connection,
    sock: TcpStream,
    frames: FrameReader,
}

impl core::fmt::Debug for Established {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Established")
            .field("peer", &crate::config::hex(&self.peer))
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

/// Connect to `peer` and authenticate it.
///
/// # Errors
/// I/O, TLS and [`NetError::Auth`] failures.
pub fn dial<P: SignatureProvider>(
    local: &Local<P>,
    peer: &PeerEntry,
) -> Result<Established, NetError> {
    let addr = peer
        .addr
        .to_socket_addrs()?
        .next()
        .ok_or(NetError::Config(format!("{}: no address", peer.addr)))?;
    let sock = TcpStream::connect_timeout(&addr, HELLO_DEADLINE)?;
    handshake(
        local,
        local.tls.client()?,
        sock,
        Role::Client,
        Some(peer.id),
    )
}

/// Authenticate a peer that connected to us.
///
/// # Errors
/// I/O, TLS and [`NetError::Auth`] failures.
pub fn accept<P: SignatureProvider>(
    local: &Local<P>,
    sock: TcpStream,
) -> Result<Established, NetError> {
    handshake(local, local.tls.server()?, sock, Role::Server, None)
}

/// Move decrypted bytes from rustls into `frames`; `true` if the peer closed the TLS session.
fn drain(conn: &mut rustls::Connection, frames: &mut FrameReader) -> Result<bool, NetError> {
    let mut buf = [0u8; 16 * 1024];
    loop {
        match conn.reader().read(&mut buf) {
            Ok(0) => return Ok(true),
            Ok(n) => frames.extend(buf.get(..n).unwrap_or_default()),
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
            Err(e) => return Err(e.into()),
        }
    }
}

/// Feed received TLS bytes to rustls; `true` if the peer closed the TLS session.
fn feed(
    conn: &mut rustls::Connection,
    mut data: &[u8],
    frames: &mut FrameReader,
) -> Result<bool, NetError> {
    while !data.is_empty() {
        conn.read_tls(&mut data)?;
        conn.process_new_packets()?;
        if drain(conn, frames)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn handshake<P: SignatureProvider>(
    local: &Local<P>,
    mut conn: rustls::Connection,
    mut sock: TcpStream,
    role: Role,
    dialled: Option<PeerId>,
) -> Result<Established, NetError> {
    let start = Instant::now();
    let late = || start.elapsed() >= HELLO_DEADLINE;
    sock.set_nodelay(true)?;
    sock.set_read_timeout(Some(HELLO_DEADLINE))?;
    sock.set_write_timeout(Some(HELLO_DEADLINE))?;
    while conn.is_handshaking() {
        if late() {
            return Err(NetError::Auth("TLS handshake deadline"));
        }
        conn.complete_io(&mut sock)?;
    }
    if conn.alpn_protocol() != Some(ALPN) {
        return Err(NetError::Auth("ALPN"));
    }
    let mut exporter = [0u8; EXPORTER_LEN];
    conn.export_keying_material(&mut exporter, EXPORTER_LABEL, None)?;
    // frames are encrypted whole; the writer drains rustls after every frame
    conn.set_buffer_limit(None);
    let hello = make_hello(&local.signer, &exporter, local.chain, role)?;
    conn.writer()
        .write_all(&Message::Hello(hello).to_frame(&local.limits)?)?;
    while conn.wants_write() {
        conn.write_tls(&mut sock)?;
    }
    let mut frames = FrameReader::new(local.limits);
    if drain(&mut conn, &mut frames)? {
        return Err(NetError::Closed);
    }
    let mut buf = vec![0u8; READ_CHUNK];
    let hello = loop {
        match frames.next_message()? {
            Some(Message::Hello(h)) => break h,
            Some(_) => return Err(NetError::Auth("first message is not a Hello")),
            None => {}
        }
        if late() {
            return Err(NetError::Auth("Hello deadline"));
        }
        let n = sock.read(&mut buf)?;
        if n == 0 {
            return Err(NetError::Closed);
        }
        if feed(&mut conn, buf.get(..n).unwrap_or_default(), &mut frames)? {
            return Err(NetError::Closed);
        }
    };
    let peer = check_hello(
        &local.provider,
        &hello,
        &exporter,
        &Admission {
            chain: local.chain,
            own_role: role,
            own_id: local.id,
            peers: &local.config,
            dialled,
        },
    )?;
    Ok(Established {
        peer,
        role,
        conn,
        sock,
        frames,
    })
}

/// What a started connection reports.
#[derive(Debug)]
pub enum Inbound {
    /// A decoded message.
    Message(Message, Held),
    /// The connection ended (`None`: closed by us, or cleanly by the peer).
    Closed(Option<NetError>),
}

enum Out {
    Frame(Arc<[u8]>),
    /// The reader left TLS output (for example an alert) for the writer to send.
    Flush,
}

/// The sending side of a started connection. Dropping it closes the connection.
pub struct PeerLink {
    peer: PeerId,
    tx: SyncSender<Out>,
    sock: TcpStream,
    queued: Arc<AtomicUsize>,
    credit: Arc<Credit>,
}

impl core::fmt::Debug for PeerLink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PeerLink")
            .field("peer", &crate::config::hex(&self.peer))
            .finish_non_exhaustive()
    }
}

impl PeerLink {
    /// The peer.
    #[must_use]
    pub fn peer(&self) -> PeerId {
        self.peer
    }

    /// Bytes queued for this peer and not yet written to the socket.
    #[must_use]
    pub fn queued_bytes(&self) -> usize {
        self.queued.load(Ordering::Relaxed)
    }

    /// Bytes received from this peer that wait to be processed (its inbound credit in use).
    #[must_use]
    pub fn inbound_bytes(&self) -> usize {
        self.credit.used()
    }

    /// Queue a complete frame.
    ///
    /// # Errors
    /// [`NetError::Closed`] if the connection has ended, or its queue is full in frames or
    /// bytes (a peer that does not read is disconnected, RFC-0005 §7); the connection is then
    /// shut down.
    pub fn send(&self, frame: Arc<[u8]>) -> Result<(), NetError> {
        let len = frame.len();
        let before = self.queued.fetch_add(len, Ordering::Relaxed);
        let over = before.saturating_add(len) > OUTBOUND_MAX_BYTES;
        let sent = !over && self.tx.try_send(Out::Frame(frame)).is_ok();
        if sent {
            return Ok(());
        }
        self.queued.fetch_sub(len, Ordering::Relaxed);
        let _ = self.sock.shutdown(Shutdown::Both);
        Err(NetError::Closed)
    }
}

impl Drop for PeerLink {
    fn drop(&mut self) {
        let _ = self.sock.shutdown(Shutdown::Both);
    }
}

fn locked<T>(m: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, NetError> {
    m.lock().map_err(|_| NetError::Closed)
}

impl Established {
    /// The authenticated peer.
    #[must_use]
    pub fn peer(&self) -> PeerId {
        self.peer
    }

    /// Our end of the connection.
    #[must_use]
    pub fn role(&self) -> Role {
        self.role
    }

    /// Start the reader and writer threads. `on_inbound` receives every message, in order,
    /// then exactly one [`Inbound::Closed`].
    ///
    /// The reader applies RFC-0005 §7's inbound limits before `on_inbound` sees a message: the
    /// message type's rate, then the connection's credit. Each message carries its [`Held`]
    /// credit, which is returned when it is dropped, so a message counts against the credit
    /// until whoever receives it has processed it. While a limit is reached the reader waits,
    /// and does not read the socket.
    ///
    /// # Errors
    /// I/O failures setting up the socket or the threads.
    pub fn start<F>(self, mut on_inbound: F) -> Result<PeerLink, NetError>
    where
        F: FnMut(Inbound) + Send + 'static,
    {
        let Self {
            peer,
            conn,
            sock,
            mut frames,
            ..
        } = self;
        sock.set_read_timeout(Some(IDLE_TIMEOUT))?;
        sock.set_write_timeout(Some(WRITE_TIMEOUT))?;
        let shared = Arc::new(Mutex::new(conn));
        let (tx, rx) = sync_channel::<Out>(OUTBOUND_QUEUE);
        let queued = Arc::new(AtomicUsize::new(0));
        let credit = Arc::new(Credit::default());

        let mut sock_w = sock.try_clone()?;
        let conn_w = shared.clone();
        let queued_w = queued.clone();
        std::thread::Builder::new()
            .name("qorion-peer-writer".into())
            .spawn(move || {
                let run = || -> Result<(), NetError> {
                    for out in rx {
                        let bytes = {
                            let mut c = locked(&conn_w)?;
                            if let Out::Frame(f) = &out {
                                c.writer().write_all(f)?;
                            }
                            let mut v = Vec::new();
                            while c.wants_write() {
                                c.write_tls(&mut v)?;
                            }
                            v
                        };
                        sock_w.write_all(&bytes)?;
                        if let Out::Frame(f) = &out {
                            queued_w.fetch_sub(f.len(), Ordering::Relaxed);
                        }
                    }
                    Ok(())
                };
                let _ = run();
                let _ = sock_w.shutdown(Shutdown::Both);
            })?;

        let mut sock_r = sock.try_clone()?;
        let flush = tx.clone();
        let credit_r = credit.clone();
        std::thread::Builder::new()
            .name("qorion-peer-reader".into())
            .spawn(move || {
                let mut rates = Rates::default();
                let mut deliver = |frames: &mut FrameReader| -> Result<(), NetError> {
                    while let Some((m, len)) = frames.next_frame()? {
                        rates.admit(&m);
                        let held = credit_r.acquire(len);
                        on_inbound(Inbound::Message(m, held));
                    }
                    Ok(())
                };
                let mut run = || -> Result<(), NetError> {
                    let mut buf = vec![0u8; READ_CHUNK];
                    loop {
                        deliver(&mut frames)?;
                        let n = sock_r.read(&mut buf)?;
                        if n == 0 {
                            return Err(NetError::Closed);
                        }
                        let mut data = buf.get(..n).unwrap_or_default();
                        while !data.is_empty() {
                            let (closed, wants_write) = {
                                let mut c = locked(&shared)?;
                                c.read_tls(&mut data)?;
                                c.process_new_packets()?;
                                (drain(&mut c, &mut frames)?, c.wants_write())
                            };
                            if wants_write {
                                let _ = flush.try_send(Out::Flush);
                            }
                            deliver(&mut frames)?;
                            if closed {
                                return Err(NetError::Closed);
                            }
                        }
                    }
                };
                let result = run();
                let _ = sock_r.shutdown(Shutdown::Both);
                drop(flush);
                on_inbound(Inbound::Closed(match result {
                    Err(NetError::Closed) | Ok(()) => None,
                    Err(e) => Some(e),
                }));
            })?;

        Ok(PeerLink {
            peer,
            tx,
            sock,
            queued,
            credit,
        })
    }
}
