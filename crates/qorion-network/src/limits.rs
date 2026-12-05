//! Per-peer inbound limits (RFC-0005 §7): message rates by type and a credit of unprocessed
//! bytes. Both apply backpressure: the connection's reader waits, so it stops reading the
//! socket, and TCP slows the sender down. Nothing is dropped.

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::message::Message;

/// Received frame bytes per peer that may wait for the service. One frame is always allowed.
pub const INBOUND_CREDIT: usize = 4 * 1024 * 1024;
/// Outbound bytes queued per peer beyond which the peer is disconnected.
pub const OUTBOUND_MAX_BYTES: usize = 64 * 1024 * 1024;
/// A GetBlocks is served only while fewer bytes than this many maximum-size Block frames are
/// queued to the requester.
pub const SERVE_QUEUE_FRAMES: usize = 16;

/// (rate per second, burst) for each message type.
pub const RATE_TRANSACTION: (u64, u64) = (2_000, 1_024);
/// Blocks.
pub const RATE_BLOCK: (u64, u64) = (200, 32);
/// GetBlocks requests.
pub const RATE_GET_BLOCKS: (u64, u64) = (4, 4);
/// Status messages.
pub const RATE_STATUS: (u64, u64) = (100, 100);

/// Tokens are counted in millionths.
const UNIT: u64 = 1_000_000;

/// A token bucket.
#[derive(Debug)]
pub struct Bucket {
    rate: u64,
    cap: u64,
    tokens: u64,
    last: Instant,
}

impl Bucket {
    /// A full bucket refilled at `rate` tokens per second, holding at most `burst`.
    #[must_use]
    pub fn new((rate, burst): (u64, u64)) -> Self {
        let cap = burst.saturating_mul(UNIT);
        Self {
            rate,
            cap,
            tokens: cap,
            last: Instant::now(),
        }
    }

    fn refill(&mut self, now: Instant) {
        let ns = now.saturating_duration_since(self.last).as_nanos();
        // rate × UNIT tokens per 10^9 ns
        let add = ns
            .saturating_mul(u128::from(self.rate))
            .checked_div(1_000)
            .unwrap_or(0);
        self.tokens = u64::try_from(add)
            .unwrap_or(u64::MAX)
            .saturating_add(self.tokens)
            .min(self.cap);
        self.last = now;
    }

    /// Take one token at `now`, or say how long to wait for it.
    pub fn take_at(&mut self, now: Instant) -> Option<Duration> {
        self.refill(now);
        if self.tokens >= UNIT {
            self.tokens = self.tokens.saturating_sub(UNIT);
            return None;
        }
        let missing = UNIT.saturating_sub(self.tokens);
        // missing / (rate × UNIT) seconds, rounded up to the next microsecond
        let us = missing
            .checked_div(self.rate.max(1))
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        Some(Duration::from_micros(us))
    }

    /// Take one token, sleeping until there is one.
    pub fn take(&mut self) {
        while let Some(wait) = self.take_at(Instant::now()) {
            std::thread::sleep(wait);
        }
    }
}

/// The rate buckets of one connection.
#[derive(Debug)]
pub struct Rates {
    transaction: Bucket,
    block: Bucket,
    get_blocks: Bucket,
    status: Bucket,
}

impl Default for Rates {
    fn default() -> Self {
        Self {
            transaction: Bucket::new(RATE_TRANSACTION),
            block: Bucket::new(RATE_BLOCK),
            get_blocks: Bucket::new(RATE_GET_BLOCKS),
            status: Bucket::new(RATE_STATUS),
        }
    }
}

impl Rates {
    /// Wait until `m` is within its type's rate. A Hello is not limited: after authentication
    /// it is a violation that ends the connection.
    pub fn admit(&mut self, m: &Message) {
        match m {
            Message::Hello(_) => {}
            Message::Status(_) => self.status.take(),
            Message::Transaction(_) => self.transaction.take(),
            Message::Block(_) => self.block.take(),
            Message::GetBlocks(_) => self.get_blocks.take(),
        }
    }
}

#[derive(Debug, Default)]
struct CreditState {
    used: usize,
}

/// The unprocessed-bytes credit of one connection.
#[derive(Debug, Default)]
pub struct Credit {
    state: Mutex<CreditState>,
    freed: Condvar,
}

impl Credit {
    /// Wait until `bytes` fit (always, when nothing is outstanding), then reserve them.
    pub fn acquire(self: &Arc<Self>, bytes: usize) -> Held {
        let full =
            |s: &mut CreditState| s.used > 0 && s.used.saturating_add(bytes) > INBOUND_CREDIT;
        // a poisoned lock (a panicked holder) reserves nothing rather than block forever
        let reserved = self
            .state
            .lock()
            .ok()
            .and_then(|g| self.freed.wait_while(g, full).ok())
            .map(|mut s| s.used = s.used.saturating_add(bytes))
            .is_some();
        Held {
            credit: self.clone(),
            bytes: if reserved { bytes } else { 0 },
        }
    }

    /// Bytes currently reserved.
    #[must_use]
    pub fn used(&self) -> usize {
        self.state.lock().map(|s| s.used).unwrap_or(0)
    }
}

/// Credit held by one received message until it is processed or dropped.
#[derive(Debug)]
pub struct Held {
    credit: Arc<Credit>,
    bytes: usize,
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Ok(mut s) = self.credit.state.lock() {
            s.used = s.used.saturating_sub(self.bytes);
        }
        self.credit.freed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use super::*;

    #[test]
    fn bucket_allows_its_burst_then_its_rate() {
        let t0 = Instant::now();
        let mut b = Bucket::new((10, 3));
        b.last = t0;
        for _ in 0..3 {
            assert_eq!(b.take_at(t0), None);
        }
        let wait = b.take_at(t0).unwrap();
        assert!(wait > Duration::from_millis(99) && wait <= Duration::from_millis(101));
        assert_eq!(b.take_at(t0 + Duration::from_millis(100)), None);
        assert!(b.take_at(t0 + Duration::from_millis(150)).is_some());
        // refilling stops at the burst
        let later = t0 + Duration::from_secs(60);
        for _ in 0..3 {
            assert_eq!(b.take_at(later), None);
        }
        assert!(b.take_at(later).is_some());
    }

    #[test]
    fn credit_admits_one_frame_alone_and_blocks_beyond_the_limit() {
        let c = Arc::new(Credit::default());
        // larger than the credit, but nothing is outstanding: admitted
        let big = c.acquire(INBOUND_CREDIT + 1);
        assert_eq!(c.used(), INBOUND_CREDIT + 1);
        let (tx, rx) = std::sync::mpsc::channel();
        let c2 = c.clone();
        let t = std::thread::spawn(move || {
            let h = c2.acquire(10);
            tx.send(()).unwrap();
            drop(h);
        });
        // the second acquisition waits while the first is held
        assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
        drop(big);
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        t.join().unwrap();
        assert_eq!(c.used(), 0);
    }
}
