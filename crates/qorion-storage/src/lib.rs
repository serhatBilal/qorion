//! Node storage (`docs/development/storage.md`): plain files, standard library only.
//!
//! ```text
//! <dir>/genesis.bin                 record("QGEN", Genesis encoding)
//! <dir>/blocks.log                  record("QBK2", StoredBlock)*, the i-th at height i + 1
//!        StoredBlock                Block encoding | certificate: bytes(≤ 65 536)
//! <dir>/snapshot-<height:020>.bin   record("QSNP", Snapshot encoding)
//!        Snapshot                   height:u64 | block_id:[32] | State snapshot encoding
//! record(magic, p) = magic:[4] | len:u32 | header_check:[4] | p | check:[32]   (frame.rs)
//! ```
//!
//! Durability: a block is durable when [`Store::append`] returns (`write` then `sync_data`).
//! Genesis and snapshots are written to a temporary file, synced, renamed into place and the
//! directory synced, so they exist either completely or not at all.
//!
//! Recovery ([`Store::open`]): the log is scanned record by record. A torn write at the tail is
//! cut off and reported: a last record that is incomplete, a complete last record whose check
//! fails, or trailing zero bytes (a file extended before its data reached the disk). Anything
//! else that fails, i.e. damage followed by more data, is corruption, and opening fails: the
//! store never silently drops blocks from the middle of the log.
//! The checks detect accidental damage; they are not authentication (anyone who can write the
//! files can recompute them). Blocks read back are re-validated by the node when replayed.

mod error;
mod frame;

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use qorion_block::Block;
use qorion_codec::{CodecError, Decode, Encode, Reader, Writer, decode_exact, encode_to_vec};
use qorion_hashing::Hash32;
use qorion_runtime::Genesis;
use qorion_state::State;

pub use error::StorageError;
use frame::{Frame, MAGIC_BLOCK, MAGIC_GENESIS, MAGIC_SNAPSHOT};

const GENESIS_FILE: &str = "genesis.bin";
const LOG_FILE: &str = "blocks.log";
const SNAPSHOT_PREFIX: &str = "snapshot-";
const SNAPSHOT_SUFFIX: &str = ".bin";
/// Largest certificate stored with a block (the devnet seal of RFC-0005 §5 is about 3.4 KB;
/// the bound leaves room for a quorum certificate, M4).
pub const MAX_CERTIFICATE_BYTES: usize = 65_536;
/// Number of snapshots kept; older ones are deleted after a new one is written.
pub const SNAPSHOTS_KEPT: usize = 2;

/// A state snapshot: the state after the block `block_id` at `height`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// Height of the block after which this is the state.
    pub height: u64,
    /// Id of that block.
    pub block_id: Hash32,
    /// The state.
    pub state: State,
}

impl Encode for Snapshot {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        w.u64(self.height);
        self.block_id.encode(w)?;
        self.state.encode(w)
    }
}

impl Decode for Snapshot {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            height: r.u64()?,
            block_id: Hash32::decode(r)?,
            state: State::decode(r)?,
        })
    }
}

/// What [`Store::open`] found and repaired.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Bytes cut from the end of the log (a torn last write); 0 if none.
    pub truncated_bytes: u64,
    /// Leftover temporary files removed (an interrupted genesis or snapshot write).
    pub removed_temporary_files: usize,
}

/// An open store.
#[derive(Debug)]
pub struct Store {
    dir: PathBuf,
    log: File,
    /// `(offset, payload length)` of each record; index i = height i + 1.
    index: Vec<(u64, u32)>,
    end: u64,
}

fn io(path: &Path) -> impl Fn(std::io::Error) -> StorageError + '_ {
    move |e| StorageError::Io {
        path: path.to_path_buf(),
        kind: e.kind(),
        message: e.to_string(),
    }
}

fn sync_dir(dir: &Path) -> Result<(), StorageError> {
    File::open(dir).and_then(|d| d.sync_all()).map_err(io(dir))
}

/// Write `bytes` to `dir/name` atomically: temporary file, sync, rename, directory sync.
fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), StorageError> {
    let tmp = dir.join(format!("{name}.tmp"));
    let dst = dir.join(name);
    let mut f = File::create(&tmp).map_err(io(&tmp))?;
    f.write_all(bytes).map_err(io(&tmp))?;
    f.sync_all().map_err(io(&tmp))?;
    drop(f);
    fs::rename(&tmp, &dst).map_err(io(&dst))?;
    sync_dir(dir)
}

fn read_file(path: &Path) -> Result<Vec<u8>, StorageError> {
    fs::read(path).map_err(io(path))
}

fn snapshot_name(height: u64) -> String {
    format!("{SNAPSHOT_PREFIX}{height:020}{SNAPSHOT_SUFFIX}")
}

impl Store {
    /// Create a new store in `dir` (created if missing; must not already hold a store).
    ///
    /// # Errors
    /// [`StorageError::AlreadyExists`]; I/O and encoding failures.
    pub fn create(dir: &Path, genesis: &Genesis) -> Result<Self, StorageError> {
        fs::create_dir_all(dir).map_err(io(dir))?;
        if dir.join(GENESIS_FILE).exists() || dir.join(LOG_FILE).exists() {
            return Err(StorageError::AlreadyExists);
        }
        // the log first: a store is "created" once genesis.bin exists
        let log_path = dir.join(LOG_FILE);
        File::create(&log_path)
            .and_then(|f| f.sync_all())
            .map_err(io(&log_path))?;
        let payload = encode_to_vec(genesis)?;
        write_atomic(dir, GENESIS_FILE, &Frame::encode(MAGIC_GENESIS, &payload)?)?;
        let (store, _, _) = Self::open(dir)?;
        Ok(store)
    }

    /// Open the store in `dir`, repairing a torn tail (see the crate docs).
    ///
    /// # Errors
    /// [`StorageError::NotFound`], [`StorageError::Corrupt`]; I/O and encoding failures.
    pub fn open(dir: &Path) -> Result<(Self, Genesis, RecoveryReport), StorageError> {
        let mut report = RecoveryReport::default();
        let gpath = dir.join(GENESIS_FILE);
        if !gpath.exists() {
            return Err(StorageError::NotFound);
        }
        for entry in fs::read_dir(dir).map_err(io(dir))? {
            let p = entry.map_err(io(dir))?.path();
            if p.extension().is_some_and(|e| e == "tmp") {
                fs::remove_file(&p).map_err(io(&p))?;
                report.removed_temporary_files = report.removed_temporary_files.saturating_add(1);
            }
        }
        let gbytes = read_file(&gpath)?;
        let genesis = match Frame::decode(MAGIC_GENESIS, &gbytes) {
            Ok((payload, used)) if used == gbytes.len() => decode_exact::<Genesis>(payload)?,
            _ => {
                return Err(StorageError::Corrupt {
                    file: gpath,
                    offset: 0,
                });
            }
        };

        let log_path = dir.join(LOG_FILE);
        let mut log = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&log_path)
            .map_err(io(&log_path))?;
        let mut bytes = Vec::new();
        log.read_to_end(&mut bytes).map_err(io(&log_path))?;
        let total = u64::try_from(bytes.len()).map_err(|_| StorageError::TooLarge)?;
        let mut index = Vec::new();
        let mut pos = 0usize;
        while pos < bytes.len() {
            let rest = bytes.get(pos..).unwrap_or_default();
            match Frame::decode(MAGIC_BLOCK, rest) {
                Ok((payload, used)) => {
                    let len = u32::try_from(payload.len()).map_err(|_| StorageError::TooLarge)?;
                    let offset = u64::try_from(pos).map_err(|_| StorageError::TooLarge)?;
                    index.push((offset, len));
                    pos = pos.checked_add(used).ok_or(StorageError::TooLarge)?;
                }
                Err(frame::FrameError::Incomplete) => break,
                Err(frame::FrameError::BadHeader) if rest.iter().all(|&b| b == 0) => break,
                Err(frame::FrameError::BadHeader) => {
                    return Err(StorageError::Corrupt {
                        file: log_path,
                        offset: u64::try_from(pos).unwrap_or(u64::MAX),
                    });
                }
                Err(frame::FrameError::Bad { record_len }) => {
                    // a complete record that fails: torn only if it is the last thing in the file
                    let ends_at_eof = pos
                        .checked_add(record_len)
                        .is_some_and(|end| end >= bytes.len());
                    if ends_at_eof {
                        break;
                    }
                    return Err(StorageError::Corrupt {
                        file: log_path,
                        offset: u64::try_from(pos).unwrap_or(u64::MAX),
                    });
                }
            }
        }
        let good = u64::try_from(pos).map_err(|_| StorageError::TooLarge)?;
        if good < total {
            log.set_len(good).map_err(io(&log_path))?;
            log.sync_all().map_err(io(&log_path))?;
            report.truncated_bytes = total.saturating_sub(good);
        }
        log.seek(SeekFrom::Start(good)).map_err(io(&log_path))?;
        Ok((
            Self {
                dir: dir.to_path_buf(),
                log,
                index,
                end: good,
            },
            genesis,
            report,
        ))
    }

    /// Height of the last stored block (0 if only genesis exists).
    #[must_use]
    pub fn height(&self) -> u64 {
        u64::try_from(self.index.len()).unwrap_or(u64::MAX)
    }

    /// Append the next block with its certificate (opaque bytes, empty for a single node; the
    /// devnet authority's seal, RFC-0005) and make both durable together. The block must
    /// already be validated; the store only checks that its height follows.
    ///
    /// # Errors
    /// [`StorageError::WrongHeight`]; [`StorageError::TooLarge`] for a certificate over
    /// [`MAX_CERTIFICATE_BYTES`]; I/O and encoding failures.
    pub fn append(&mut self, block: &Block, certificate: &[u8]) -> Result<(), StorageError> {
        let expected = self.height().checked_add(1).ok_or(StorageError::TooLarge)?;
        if block.header.height.0 != expected {
            return Err(StorageError::WrongHeight {
                expected,
                found: block.header.height.0,
            });
        }
        if certificate.len() > MAX_CERTIFICATE_BYTES {
            return Err(StorageError::TooLarge);
        }
        let mut w = Writer::new();
        block.encode(&mut w)?;
        w.bytes(certificate, MAX_CERTIFICATE_BYTES)?;
        let payload = w.finish();
        let rec = Frame::encode(MAGIC_BLOCK, &payload)?;
        let path = self.dir.join(LOG_FILE);
        self.log
            .seek(SeekFrom::Start(self.end))
            .map_err(io(&path))?;
        self.log.write_all(&rec).map_err(io(&path))?;
        self.log.sync_data().map_err(io(&path))?;
        let len = u32::try_from(payload.len()).map_err(|_| StorageError::TooLarge)?;
        self.index.push((self.end, len));
        let n = u64::try_from(rec.len()).map_err(|_| StorageError::TooLarge)?;
        self.end = self.end.checked_add(n).ok_or(StorageError::TooLarge)?;
        Ok(())
    }

    /// The stored block at `height` (1 ..= [`Self::height`]).
    ///
    /// # Errors
    /// As [`Self::block_with_certificate`].
    pub fn block(&mut self, height: u64) -> Result<Block, StorageError> {
        Ok(self.block_with_certificate(height)?.0)
    }

    /// The stored block at `height` (1 ..= [`Self::height`]) and its certificate.
    ///
    /// # Errors
    /// [`StorageError::NoSuchBlock`]; I/O failures; [`StorageError::Corrupt`] if the record no
    /// longer checks.
    pub fn block_with_certificate(
        &mut self,
        height: u64,
    ) -> Result<(Block, Vec<u8>), StorageError> {
        let i = height
            .checked_sub(1)
            .and_then(|i| usize::try_from(i).ok())
            .ok_or(StorageError::NoSuchBlock(height))?;
        let &(offset, len) = self.index.get(i).ok_or(StorageError::NoSuchBlock(height))?;
        let path = self.dir.join(LOG_FILE);
        let size = usize::try_from(len)
            .ok()
            .and_then(|l| l.checked_add(frame::OVERHEAD))
            .ok_or(StorageError::TooLarge)?;
        let mut buf = vec![0u8; size];
        self.log.seek(SeekFrom::Start(offset)).map_err(io(&path))?;
        self.log.read_exact(&mut buf).map_err(io(&path))?;
        self.log
            .seek(SeekFrom::Start(self.end))
            .map_err(io(&path))?;
        let corrupt = || StorageError::Corrupt {
            file: path.clone(),
            offset,
        };
        let (payload, _) = Frame::decode(MAGIC_BLOCK, &buf).map_err(|_| corrupt())?;
        let mut r = Reader::new(payload);
        let block = Block::decode(&mut r)?;
        let certificate = r.bytes(MAX_CERTIFICATE_BYTES)?.to_vec();
        r.finish()?;
        if block.header.height.0 != height {
            return Err(corrupt());
        }
        Ok((block, certificate))
    }

    /// Write a snapshot atomically and delete all but the newest [`SNAPSHOTS_KEPT`].
    ///
    /// # Errors
    /// I/O and encoding failures.
    pub fn write_snapshot(&self, snapshot: &Snapshot) -> Result<(), StorageError> {
        let payload = encode_to_vec(snapshot)?;
        write_atomic(
            &self.dir,
            &snapshot_name(snapshot.height),
            &Frame::encode(MAGIC_SNAPSHOT, &payload)?,
        )?;
        for h in self.snapshot_heights()?.into_iter().skip(SNAPSHOTS_KEPT) {
            let p = self.dir.join(snapshot_name(h));
            fs::remove_file(&p).map_err(io(&p))?;
        }
        Ok(())
    }

    /// Heights of the snapshot files present, newest first.
    ///
    /// # Errors
    /// I/O failures.
    pub fn snapshot_heights(&self) -> Result<Vec<u64>, StorageError> {
        let mut v = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(io(&self.dir))? {
            let name = entry.map_err(io(&self.dir))?.file_name();
            let Some(name) = name.to_str() else { continue };
            if let Some(h) = name
                .strip_prefix(SNAPSHOT_PREFIX)
                .and_then(|r| r.strip_suffix(SNAPSHOT_SUFFIX))
                .filter(|d| d.len() == 20)
                .and_then(|d| d.parse::<u64>().ok())
            {
                v.push(h);
            }
        }
        v.sort_unstable_by(|a, b| b.cmp(a));
        Ok(v)
    }

    /// Read the snapshot at `height`.
    ///
    /// # Errors
    /// [`StorageError::Corrupt`] if the file does not check or does not decode; I/O failures.
    pub fn snapshot(&self, height: u64) -> Result<Snapshot, StorageError> {
        let path = self.dir.join(snapshot_name(height));
        let bytes = read_file(&path)?;
        let corrupt = || StorageError::Corrupt {
            file: path.clone(),
            offset: 0,
        };
        let (payload, used) = Frame::decode(MAGIC_SNAPSHOT, &bytes).map_err(|_| corrupt())?;
        if used != bytes.len() {
            return Err(corrupt());
        }
        let s = decode_exact::<Snapshot>(payload).map_err(|_| corrupt())?;
        if s.height != height {
            return Err(corrupt());
        }
        Ok(s)
    }

    /// The store's directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}
