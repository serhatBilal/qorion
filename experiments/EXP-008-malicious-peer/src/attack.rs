//! The attacker M: an admitted identity driven by harness code, not by `qorion-network`.
//!
//! It performs the RFC-0005 handshake itself (TLS 1.3, then its hybrid-signed Hello), never
//! reads what the victim sends unless asked to, and writes frames as fast as the socket takes
//! them.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use qorion_crypto::PolicySigner;
use qorion_hashing::Hash32;
use qorion_network::auth::{EXPORTER_LABEL, EXPORTER_LEN, make_hello};
use qorion_network::message::{FrameReader, Limits, Message, Role, SealedBlock};
use qorion_network::tls::TlsContext;

pub struct Raw {
    conn: rustls::ClientConnection,
    sock: TcpStream,
}

fn s<E: core::fmt::Display>(e: E) -> String {
    e.to_string()
}

/// Connect to the victim at `addr` as the admitted identity `signer`.
pub fn connect(
    signer: &PolicySigner,
    chain: Hash32,
    limits: Limits,
    addr: &str,
) -> Result<Raw, String> {
    let tls = TlsContext::new().map_err(s)?;
    let rustls::Connection::Client(mut conn) = tls.client().map_err(s)? else {
        return Err("not a client connection".into());
    };
    let mut sock = TcpStream::connect(addr).map_err(s)?;
    sock.set_nodelay(true).map_err(s)?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(s)?;
    sock.set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(s)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).map_err(s)?;
    }
    let mut exporter = [0u8; EXPORTER_LEN];
    conn.export_keying_material(&mut exporter, EXPORTER_LABEL, None)
        .map_err(s)?;
    conn.set_buffer_limit(None);
    let hello = make_hello(signer, &exporter, chain, Role::Client).map_err(s)?;
    let frame = Message::Hello(hello).to_frame(&limits).map_err(s)?;
    // short write timeouts let a blocked write notice `stop`
    sock.set_write_timeout(Some(Duration::from_millis(200)))
        .map_err(s)?;
    let mut raw = Raw { conn, sock };
    raw.send(&frame, &AtomicBool::new(false))?;
    Ok(raw)
}

impl Raw {
    /// Write one frame, blocking until the socket has taken it. `Ok(false)`: stopped first.
    pub fn send(&mut self, frame: &[u8], stop: &AtomicBool) -> Result<bool, String> {
        self.conn.writer().write_all(frame).map_err(s)?;
        while self.conn.wants_write() {
            match self.conn.write_tls(&mut self.sock) {
                Ok(_) => {}
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if stop.load(Ordering::Relaxed) {
                        return Ok(false);
                    }
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(true)
    }

    /// Read until a Block arrives (S3 fetches block 1 from the victim, as any peer can).
    pub fn read_block(&mut self, limits: Limits) -> Result<SealedBlock, String> {
        let mut frames = FrameReader::new(limits);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            loop {
                match self.conn.reader().read(&mut buf) {
                    Ok(0) => return Err("closed".into()),
                    Ok(n) => frames.extend(&buf[..n]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e.to_string()),
                }
            }
            while let Some(m) = frames.next_message().map_err(s)? {
                if let Message::Block(b) = m {
                    return Ok(b);
                }
            }
            if self.conn.read_tls(&mut self.sock).map_err(s)? == 0 {
                return Err("closed".into());
            }
            self.conn.process_new_packets().map_err(s)?;
        }
    }
}
