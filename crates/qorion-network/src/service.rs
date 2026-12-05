//! The devnet node service (RFC-0005): a [`Node`] driven by authenticated peer connections.
//!
//! Threads:
//! * **service**: owns the node and the mempool. Handles every event in order, so no lock
//!   guards the chain;
//! * **acceptor**: accepts TCP connections and authenticates each in its own short-lived
//!   thread, at most [`MAX_PENDING_HANDSHAKES`] at a time;
//! * **one dialer per peer with a greater id** (RFC-0005 §2): dials and authenticates, and
//!   redials with backoff when the service reports the connection closed;
//! * **a reader and a writer per connection** (`conn.rs`).
//!
//! Blocks: the authority pushes each sealed block to every connected peer. Followers import
//! it and announce their new height with Status. A peer behind another (it missed a push, or
//! it restarted) requests the missing blocks with GetBlocks. Full blocks are therefore sent
//! once per follower and never relayed in a loop.

use std::collections::{HashMap, VecDeque};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use qorion_crypto::{PolicyPublicKey, PolicySigner, SignatureEnvelope, SignatureProvider};
use qorion_hashing::Hash32;
use qorion_node::{Node, NodeError};
use qorion_primitives::Height;
use qorion_runtime::TxRejection;
use qorion_transaction::{SignedTransaction, TxError};

use crate::NetError;
use crate::auth::{seal, verify_seal};
use crate::config::{NetworkConfig, PeerEntry, PeerId};
use crate::conn::{self, Established, Inbound, Local, PeerLink};
use crate::limits::{Held, SERVE_QUEUE_FRAMES};
use crate::mempool::{Mempool, NotAdmitted};
use crate::message::{GetBlocks, Limits, MAX_GET_BLOCKS, Message, SealedBlock, Status};
use crate::tls::TlsContext;

/// Connections being authenticated at once; more are closed at accept (RFC-0005 §7).
pub const MAX_PENDING_HANDSHAKES: usize = 16;
/// Status is broadcast at least this often.
pub const STATUS_INTERVAL: Duration = Duration::from_secs(10);
/// A GetBlocks request not answered within this time is abandoned.
pub const SYNC_TIMEOUT: Duration = Duration::from_secs(10);
const TICK: Duration = Duration::from_millis(50);
const EVENT_QUEUE: usize = 4_096;
/// Stale blocks are compared with ours only within this many recent heights (RFC-0005 §7).
pub const RECENT_IDS: usize = 256;
const BACKOFF_MIN: Duration = Duration::from_millis(500);
const BACKOFF_MAX: Duration = Duration::from_secs(10);

/// Service options.
#[derive(Clone, Debug, Default)]
pub struct ServiceConfig {
    /// Address to listen on; default: this node's address in the network file.
    pub listen: Option<String>,
    /// Authority only: produce a block this often while the mempool is not empty. `None`:
    /// only when asked ([`ServiceHandle::produce`]).
    pub block_interval: Option<Duration>,
}

/// Something the service did, for logs, tests and experiments.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Observation {
    /// A peer was authenticated and its connection started.
    PeerConnected {
        /// The peer.
        peer: PeerId,
        /// When.
        at: Instant,
    },
    /// A peer's connection ended.
    PeerDisconnected {
        /// The peer.
        peer: PeerId,
        /// Why, if known.
        reason: Option<String>,
    },
    /// A connection failed before or during authentication.
    HandshakeFailed {
        /// Why.
        reason: String,
    },
    /// A peer broke the protocol and was disconnected.
    Violation {
        /// The peer.
        peer: PeerId,
        /// What it did.
        reason: String,
    },
    /// A transaction entered the mempool.
    TxAdmitted {
        /// Its id.
        id: Hash32,
        /// The peer it came from; `None`: submitted locally.
        from: Option<PeerId>,
        /// When.
        at: Instant,
    },
    /// The authority produced and sealed a block.
    BlockProduced {
        /// Its height.
        height: u64,
        /// Its id.
        id: Hash32,
        /// Number of transactions.
        txs: usize,
        /// When it was durable and applied.
        at: Instant,
    },
    /// A sealed block from a peer was imported.
    BlockImported {
        /// Its height.
        height: u64,
        /// Its id.
        id: Hash32,
        /// The peer it came from.
        from: PeerId,
        /// When it was durable and applied.
        at: Instant,
    },
    /// A sealed block conflicts with the stored block at its height (authority equivocation,
    /// RFC-0005 §5). The node keeps its chain.
    Conflict {
        /// The height.
        height: u64,
        /// The stored block's id.
        ours: Hash32,
        /// The received block's id.
        theirs: Hash32,
        /// The peer it came from.
        from: PeerId,
    },
    /// A local failure (storage), reported rather than hidden.
    Fault {
        /// What failed.
        reason: String,
    },
}

/// A node's position and connections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeStatus {
    /// Head height.
    pub height: u64,
    /// Head block id.
    pub tip: Hash32,
    /// Pending transactions.
    pub mempool: usize,
    /// Connected peers, sorted.
    pub peers: Vec<PeerId>,
}

/// A block the authority produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Produced {
    /// Its height.
    pub height: u64,
    /// Its id.
    pub id: Hash32,
    /// Number of transactions.
    pub txs: usize,
}

enum Event {
    Connected(Box<Established>),
    HandshakeFailed(String),
    Inbound {
        conn: u64,
        peer: PeerId,
        msg: Message,
        /// Inbound credit, returned when the event is dropped (RFC-0005 §7).
        held: Held,
    },
    Closed {
        conn: u64,
        peer: PeerId,
        reason: Option<String>,
    },
    Submit(SignedTransaction, Sender<Result<Hash32, String>>),
    Produce(Sender<Result<Produced, String>>),
    Status(Sender<NodeStatus>),
    Shutdown,
}

/// Controls a running service.
pub struct ServiceHandle<P: SignatureProvider> {
    events: SyncSender<Event>,
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    service: Option<JoinHandle<Node<P>>>,
    acceptor: Option<JoinHandle<()>>,
}

impl<P: SignatureProvider> core::fmt::Debug for ServiceHandle<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServiceHandle")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

const STOPPED: &str = "service stopped";

impl<P: SignatureProvider> ServiceHandle<P> {
    fn ask<T>(&self, make: impl FnOnce(Sender<T>) -> Event) -> Result<T, String> {
        let (tx, rx) = mpsc::channel();
        self.events
            .send(make(tx))
            .map_err(|_| STOPPED.to_string())?;
        rx.recv().map_err(|_| STOPPED.to_string())
    }

    /// The address the service listens on.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Admit a transaction to the mempool and relay it; returns its id.
    ///
    /// # Errors
    /// Why it was not admitted.
    pub fn submit(&self, tx: SignedTransaction) -> Result<Hash32, String> {
        self.ask(|r| Event::Submit(tx, r))?
    }

    /// Authority only: produce, seal and push a block from the mempool now.
    ///
    /// # Errors
    /// Not the authority; node failures.
    pub fn produce(&self) -> Result<Produced, String> {
        self.ask(Event::Produce)?
    }

    /// The node's position and connections.
    ///
    /// # Errors
    /// The service has stopped.
    pub fn status(&self) -> Result<NodeStatus, String> {
        self.ask(Event::Status)
    }

    fn stop_threads(&mut self) -> Option<Node<P>> {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.events.send(Event::Shutdown);
        // wake the acceptor, which is blocked in accept()
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_secs(1));
        if let Some(a) = self.acceptor.take() {
            let _ = a.join();
        }
        self.service.take().and_then(|s| s.join().ok())
    }

    /// Stop the service, close every connection and return the node.
    #[must_use]
    pub fn shutdown(mut self) -> Option<Node<P>> {
        self.stop_threads()
    }
}

impl<P: SignatureProvider> Drop for ServiceHandle<P> {
    fn drop(&mut self) {
        drop(self.stop_threads());
    }
}

/// Start the service for `node`, whose key `signer` must be a peer of `config`.
///
/// # Errors
/// [`NetError::Config`] if the key is not configured; listening and TLS set-up failures.
pub fn spawn<P>(
    node: Node<P>,
    signer: PolicySigner,
    config: NetworkConfig,
    options: ServiceConfig,
    observer: Option<Sender<Observation>>,
) -> Result<ServiceHandle<P>, NetError>
where
    P: SignatureProvider + Clone + Send + Sync + 'static,
{
    let id = *signer.public_key().commitment();
    let own = config
        .peer(&id)
        .ok_or_else(|| NetError::Config("this node's key is not in the network file".into()))?
        .clone();
    let listener = TcpListener::bind(options.listen.as_deref().unwrap_or(&own.addr))?;
    spawn_on(listener, node, signer, config, options, observer)
}

/// As [`spawn`], on a listener the caller has already bound (tests bind port 0 first, so
/// that every peer's address is known before any node starts). `options.listen` is ignored.
///
/// # Errors
/// As [`spawn`].
pub fn spawn_on<P>(
    listener: TcpListener,
    node: Node<P>,
    signer: PolicySigner,
    config: NetworkConfig,
    options: ServiceConfig,
    observer: Option<Sender<Observation>>,
) -> Result<ServiceHandle<P>, NetError>
where
    P: SignatureProvider + Clone + Send + Sync + 'static,
{
    let id = *signer.public_key().commitment();
    if config.peer(&id).is_none() {
        return Err(NetError::Config(
            "this node's key is not in the network file".into(),
        ));
    }
    let authority_key = config.authority_entry()?.key.clone();
    let is_authority = config.authority() == id;
    let chain = node.genesis_header().id()?;
    let limits = Limits::new(node.params().max_block_bytes);
    let addr = listener.local_addr()?;
    let local = Arc::new(Local {
        provider: node.provider().clone(),
        signer,
        id,
        chain,
        config,
        tls: TlsContext::new()?,
        limits,
    });
    let (events_tx, events_rx) = mpsc::sync_channel(EVENT_QUEUE);
    let stop = Arc::new(AtomicBool::new(false));

    let acceptor = {
        let (local, events, stop) = (local.clone(), events_tx.clone(), stop.clone());
        std::thread::Builder::new()
            .name("qorion-acceptor".into())
            .spawn(move || accept_loop(&local, &listener, &events, &stop))?
    };

    let mut dialers = HashMap::new();
    for p in local.config.peers().iter().filter(|p| p.id > id) {
        let (tx, rx) = mpsc::channel();
        dialers.insert(p.id, tx);
        let (local, entry, events) = (local.clone(), p.clone(), events_tx.clone());
        std::thread::Builder::new()
            .name("qorion-dialer".into())
            .spawn(move || dial_loop(&local, &entry, &events, &rx))?;
    }

    let now = Instant::now();
    let service = Service {
        node,
        local,
        options,
        events: events_tx.clone(),
        observer,
        peers: HashMap::new(),
        dialers,
        mempool: Mempool::default(),
        next_conn: 0,
        sync: None,
        last_status: now,
        last_block: now,
        is_authority,
        authority_key,
        recent: VecDeque::with_capacity(RECENT_IDS),
    };
    let service = std::thread::Builder::new()
        .name("qorion-service".into())
        .spawn(move || service.run(&events_rx))?;
    Ok(ServiceHandle {
        events: events_tx,
        addr,
        stop,
        service: Some(service),
        acceptor: Some(acceptor),
    })
}

fn accept_loop<P: SignatureProvider + Send + Sync + 'static>(
    local: &Arc<Local<P>>,
    listener: &TcpListener,
    events: &SyncSender<Event>,
    stop: &AtomicBool,
) {
    let pending = Arc::new(AtomicUsize::new(0));
    for sock in listener.incoming() {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let Ok(sock) = sock else { continue };
        if pending.fetch_add(1, Ordering::SeqCst) >= MAX_PENDING_HANDSHAKES {
            pending.fetch_sub(1, Ordering::SeqCst);
            drop(sock);
            continue;
        }
        let (local, events, done) = (local.clone(), events.clone(), pending.clone());
        let spawned = std::thread::Builder::new()
            .name("qorion-handshake".into())
            .spawn(move || {
                let r = conn::accept(&local, sock);
                done.fetch_sub(1, Ordering::SeqCst);
                let _ = events.send(match r {
                    Ok(est) => Event::Connected(Box::new(est)),
                    Err(e) => Event::HandshakeFailed(e.to_string()),
                });
            });
        if spawned.is_err() {
            pending.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

fn dial_loop<P: SignatureProvider>(
    local: &Local<P>,
    entry: &PeerEntry,
    events: &SyncSender<Event>,
    redial: &Receiver<()>,
) {
    let mut backoff = BACKOFF_MIN;
    loop {
        // signals that arrived while connected are stale
        while redial.try_recv().is_ok() {}
        match conn::dial(local, entry) {
            Ok(est) => {
                backoff = BACKOFF_MIN;
                if events.send(Event::Connected(Box::new(est))).is_err() || redial.recv().is_err() {
                    return;
                }
            }
            Err(e) => {
                if events.send(Event::HandshakeFailed(e.to_string())).is_err() {
                    return;
                }
                if let Err(RecvTimeoutError::Disconnected) = redial.recv_timeout(backoff) {
                    return;
                }
                backoff = backoff.saturating_mul(2).min(BACKOFF_MAX);
            }
        }
    }
}

struct Peer {
    conn: u64,
    link: PeerLink,
    status: Option<Status>,
}

struct SyncRequest {
    peer: PeerId,
    until: u64,
    deadline: Instant,
}

struct Service<P: SignatureProvider> {
    node: Node<P>,
    local: Arc<Local<P>>,
    options: ServiceConfig,
    events: SyncSender<Event>,
    observer: Option<Sender<Observation>>,
    peers: HashMap<PeerId, Peer>,
    dialers: HashMap<PeerId, Sender<()>>,
    mempool: Mempool,
    next_conn: u64,
    sync: Option<SyncRequest>,
    last_status: Instant,
    last_block: Instant,
    is_authority: bool,
    authority_key: PolicyPublicKey,
    /// Ids of the last [`RECENT_IDS`] blocks this process imported or produced, for the
    /// conflict check of stale blocks.
    recent: VecDeque<(u64, Hash32)>,
}

impl<P: SignatureProvider + Clone + Send + Sync + 'static> Service<P> {
    fn run(mut self, events: &Receiver<Event>) -> Node<P> {
        loop {
            match events.recv_timeout(TICK) {
                Ok(Event::Shutdown) | Err(RecvTimeoutError::Disconnected) => break,
                Ok(ev) => self.handle(ev),
                Err(RecvTimeoutError::Timeout) => {}
            }
            self.tick();
        }
        self.peers.clear();
        self.dialers.clear();
        self.node
    }

    fn observe(&self, o: Observation) {
        if let Some(obs) = &self.observer {
            let _ = obs.send(o);
        }
    }

    fn next_height(&self) -> Height {
        Height(self.node.head().height.0.saturating_add(1))
    }

    fn tip(&self) -> Hash32 {
        self.node.head().id().unwrap_or_default()
    }

    fn tick(&mut self) {
        let now = Instant::now();
        if now.duration_since(self.last_status) >= STATUS_INTERVAL {
            self.broadcast_status();
        }
        if self.sync.as_ref().is_some_and(|s| now >= s.deadline) {
            self.sync = None;
            self.maybe_sync();
        }
        if let Some(interval) = self.options.block_interval
            && self.is_authority
            && !self.mempool.is_empty()
            && now.duration_since(self.last_block) >= interval
            && let Err(e) = self.produce()
        {
            self.observe(Observation::Fault { reason: e });
        }
    }

    fn handle(&mut self, ev: Event) {
        match ev {
            Event::Connected(est) => self.connected(*est),
            Event::HandshakeFailed(reason) => {
                self.observe(Observation::HandshakeFailed { reason });
            }
            Event::Closed { conn, peer, reason } => {
                if self.peers.get(&peer).is_some_and(|p| p.conn == conn) {
                    self.drop_peer(peer);
                    self.observe(Observation::PeerDisconnected { peer, reason });
                }
            }
            Event::Inbound {
                conn,
                peer,
                msg,
                held,
            } => {
                if self.peers.get(&peer).is_some_and(|p| p.conn == conn) {
                    self.inbound(peer, msg);
                }
                drop(held);
            }
            Event::Submit(tx, reply) => {
                let r = self.admit(tx, None).map_err(|e| format!("{e:?}"));
                let _ = reply.send(r);
            }
            Event::Produce(reply) => {
                let _ = reply.send(self.produce());
            }
            Event::Status(reply) => {
                let mut peers: Vec<PeerId> = self.peers.keys().copied().collect();
                peers.sort_unstable();
                let _ = reply.send(NodeStatus {
                    height: self.node.head().height.0,
                    tip: self.tip(),
                    mempool: self.mempool.len(),
                    peers,
                });
            }
            Event::Shutdown => {}
        }
    }

    fn connected(&mut self, est: Established) {
        let peer = est.peer();
        let conn = self.next_conn;
        self.next_conn = self.next_conn.saturating_add(1);
        let events = self.events.clone();
        let started = est.start(move |inbound| {
            let _ = events.send(match inbound {
                Inbound::Message(msg, held) => Event::Inbound {
                    conn,
                    peer,
                    msg,
                    held,
                },
                Inbound::Closed(r) => Event::Closed {
                    conn,
                    peer,
                    reason: r.map(|e| e.to_string()),
                },
            });
        });
        match started {
            Ok(link) => {
                // a newer connection replaces an older one, which may be dead unnoticed
                self.peers.insert(
                    peer,
                    Peer {
                        conn,
                        link,
                        status: None,
                    },
                );
                self.observe(Observation::PeerConnected {
                    peer,
                    at: Instant::now(),
                });
                if let Some(frame) = self.status_frame() {
                    self.send(peer, &frame);
                }
            }
            Err(e) => {
                self.observe(Observation::HandshakeFailed {
                    reason: e.to_string(),
                });
                self.redial(peer);
            }
        }
    }

    fn redial(&self, peer: PeerId) {
        if let Some(d) = self.dialers.get(&peer) {
            let _ = d.send(());
        }
    }

    fn drop_peer(&mut self, peer: PeerId) {
        if self.peers.remove(&peer).is_some() {
            self.redial(peer);
        }
        if self.sync.as_ref().is_some_and(|s| s.peer == peer) {
            self.sync = None;
        }
    }

    fn violation(&mut self, peer: PeerId, reason: String) {
        self.drop_peer(peer);
        self.observe(Observation::Violation { peer, reason });
    }

    fn send(&mut self, peer: PeerId, frame: &Arc<[u8]>) {
        let failed = self
            .peers
            .get(&peer)
            .is_some_and(|p| p.link.send(frame.clone()).is_err());
        if failed {
            self.drop_peer(peer);
            self.observe(Observation::PeerDisconnected {
                peer,
                reason: Some("outbound queue full or closed".into()),
            });
        }
    }

    fn broadcast(&mut self, frame: &Arc<[u8]>, except: Option<PeerId>) {
        let targets: Vec<PeerId> = self
            .peers
            .keys()
            .copied()
            .filter(|p| Some(*p) != except)
            .collect();
        for p in targets {
            self.send(p, frame);
        }
    }

    fn frame(&self, msg: &Message) -> Option<Arc<[u8]>> {
        msg.to_frame(&self.local.limits).ok().map(Arc::from)
    }

    fn status_frame(&self) -> Option<Arc<[u8]>> {
        self.frame(&Message::Status(Status {
            height: self.node.head().height.0,
            tip: self.tip(),
        }))
    }

    fn broadcast_status(&mut self) {
        self.last_status = Instant::now();
        if let Some(f) = self.status_frame() {
            self.broadcast(&f, None);
        }
    }

    fn inbound(&mut self, peer: PeerId, msg: Message) {
        match msg {
            Message::Hello(_) => self.violation(peer, "Hello after authentication".into()),
            Message::Status(s) => {
                if let Some(p) = self.peers.get_mut(&peer) {
                    p.status = Some(s);
                }
                self.maybe_sync();
            }
            Message::Transaction(tx) => {
                // a rejected transaction is dropped, not punished (RFC-0005 §6)
                let _ = self.admit(tx, Some(peer));
            }
            Message::Block(sb) => self.on_block(peer, sb),
            Message::GetBlocks(g) => self.serve(peer, g),
        }
    }

    fn admit(
        &mut self,
        tx: SignedTransaction,
        from: Option<PeerId>,
    ) -> Result<Hash32, NotAdmitted> {
        let next = self.next_height();
        let frame = self.frame(&Message::Transaction(tx.clone()));
        let id = self.mempool.admit(
            self.node.provider(),
            self.node.params(),
            self.node.state(),
            next,
            tx,
        )?;
        self.observe(Observation::TxAdmitted {
            id,
            from,
            at: Instant::now(),
        });
        if let Some(f) = frame {
            self.broadcast(&f, from);
        }
        Ok(id)
    }

    /// Our block id at `height` if this process still holds it in memory; never reads
    /// storage, so that replayed stale blocks stay cheap.
    fn recent_id(&self, height: u64) -> Option<Hash32> {
        self.recent
            .iter()
            .rev()
            .find(|(h, _)| *h == height)
            .map(|(_, id)| *id)
    }

    fn remember(&mut self, height: u64, id: Hash32) {
        if self.recent.len() >= RECENT_IDS {
            self.recent.pop_front();
        }
        self.recent.push_back((height, id));
    }

    fn on_block(&mut self, from: PeerId, sb: SealedBlock) {
        let h = sb.block.header.height.0;
        let own = self.node.head().height.0;
        if h <= own {
            if let (Some(ours), Ok(theirs)) = (self.recent_id(h), sb.block.id())
                && ours != theirs
            {
                self.observe(Observation::Conflict {
                    height: h,
                    ours,
                    theirs,
                    from,
                });
            }
            return;
        }
        if h > own.saturating_add(1) {
            self.request(from, h);
            return;
        }
        let local = self.local.clone();
        if verify_seal(
            self.node.provider(),
            &self.authority_key,
            &local.chain,
            &sb.block,
            &sb.seal,
        )
        .is_err()
        {
            self.violation(from, format!("block {h}: seal does not verify"));
            return;
        }
        let seal_bytes = match sb.seal.encode() {
            Ok(b) => b,
            Err(e) => {
                self.violation(from, format!("block {h}: seal: {e}"));
                return;
            }
        };
        match self.node.import_certified(&sb.block, &seal_bytes) {
            Ok(()) => {
                let id = sb.block.id().unwrap_or_default();
                self.remember(h, id);
                self.observe(Observation::BlockImported {
                    height: h,
                    id,
                    from,
                    at: Instant::now(),
                });
                self.after_block();
            }
            Err(NodeError::InvalidBlock(e)) => {
                self.violation(from, format!("block {h} is sealed but invalid: {e}"));
            }
            Err(e) => self.observe(Observation::Fault {
                reason: e.to_string(),
            }),
        }
    }

    fn after_block(&mut self) {
        let next = self.next_height();
        self.mempool.prune(self.node.state(), next);
        self.broadcast_status();
        let head = self.node.head().height.0;
        if self.sync.as_ref().is_some_and(|s| head >= s.until) {
            self.sync = None;
        }
        self.maybe_sync();
    }

    /// Ask the best-known peer for missing blocks, unless a request is outstanding.
    fn maybe_sync(&mut self) {
        if self.sync.is_some() {
            return;
        }
        let own = self.node.head().height.0;
        let best = self
            .peers
            .iter()
            .filter_map(|(id, p)| p.status.map(|s| (s.height, *id)))
            .filter(|(h, _)| *h > own)
            .max();
        if let Some((h, peer)) = best {
            self.request(peer, h);
        }
    }

    fn request(&mut self, peer: PeerId, their_height: u64) {
        if self.sync.is_some() {
            return;
        }
        let own = self.node.head().height.0;
        let from = own.saturating_add(1);
        let count = their_height
            .saturating_sub(own)
            .min(u64::from(MAX_GET_BLOCKS));
        let Ok(count) = u16::try_from(count) else {
            return;
        };
        if count == 0 {
            return;
        }
        if let Some(f) = self.frame(&Message::GetBlocks(GetBlocks { from, count })) {
            self.sync = Some(SyncRequest {
                peer,
                until: from.saturating_add(u64::from(count)).saturating_sub(1),
                deadline: Instant::now()
                    .checked_add(SYNC_TIMEOUT)
                    .unwrap_or_else(Instant::now),
            });
            self.send(peer, &f);
        }
    }

    fn serve(&mut self, peer: PeerId, g: GetBlocks) {
        // one batch at a time: ignored while the previous answer is still largely queued
        let busy = self
            .local
            .limits
            .max_block_frame()
            .saturating_mul(SERVE_QUEUE_FRAMES);
        if self
            .peers
            .get(&peer)
            .is_none_or(|p| p.link.queued_bytes() >= busy)
        {
            return;
        }
        let own = self.node.head().height.0;
        for h in (g.from..).take(usize::from(g.count)) {
            if h == 0 || h > own {
                break;
            }
            let Ok((block, cert)) = self.node.block_with_certificate(h) else {
                break;
            };
            // blocks without a seal (produced before the devnet) cannot be served
            let Ok(seal) = SignatureEnvelope::decode(&cert) else {
                break;
            };
            if let Some(f) = self.frame(&Message::Block(SealedBlock { block, seal })) {
                self.send(peer, &f);
            }
        }
    }

    fn produce(&mut self) -> Result<Produced, String> {
        if !self.is_authority {
            return Err("only the authority produces blocks".into());
        }
        self.last_block = Instant::now();
        let local = self.local.clone();
        let candidates = self.mempool.candidates();
        let (block, cert, rejected) = self
            .node
            .produce_certified(candidates, |b| {
                seal(&local.signer, &local.chain, b)
                    .and_then(|s| s.encode().map_err(NetError::from))
            })
            .map_err(|e| e.to_string())?;
        for r in &rejected {
            // keep transactions that may become valid (a missing earlier nonce, no room)
            let keep = matches!(
                r.rejection,
                None | Some(TxRejection::Tx(TxError::NonceMismatch { .. }))
            );
            if !keep && let Ok(id) = r.tx.body.id() {
                self.mempool.remove(&id);
            }
        }
        let id = block.id().map_err(|e| e.to_string())?;
        self.remember(block.header.height.0, id);
        let produced = Produced {
            height: block.header.height.0,
            id,
            txs: block.txs.len(),
        };
        self.observe(Observation::BlockProduced {
            height: produced.height,
            id,
            txs: produced.txs,
            at: Instant::now(),
        });
        let seal = SignatureEnvelope::decode(&cert).map_err(|e| e.to_string())?;
        if let Some(f) = self.frame(&Message::Block(SealedBlock { block, seal })) {
            self.broadcast(&f, None);
        }
        self.after_block();
        Ok(produced)
    }
}
