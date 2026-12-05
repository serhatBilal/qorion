//! Network frames (RFC-0005 §4): the frame reader never panics on any byte stream, decoding is
//! canonical (every decoded message re-encodes to exactly the bytes it was read from), and the
//! result does not depend on how the stream is split into reads.
//!
//! Input: one byte choosing the read size (1 ..= 256), then the stream.
#![no_main]
use libfuzzer_sys::fuzz_target;
use qorion_network::message::{FrameReader, Limits, Message};

const LIMITS_MAX_BLOCK: u32 = 1 << 20;

/// Messages decoded from `data` delivered in reads of `chunk` bytes, and whether it ended in
/// an error.
fn read_all(data: &[u8], chunk: usize) -> (Vec<Message>, bool) {
    let mut r = FrameReader::new(Limits::new(LIMITS_MAX_BLOCK));
    let mut out = Vec::new();
    for piece in data.chunks(chunk) {
        r.extend(piece);
        loop {
            match r.next_message() {
                Ok(Some(m)) => out.push(m),
                Ok(None) => break,
                Err(_) => return (out, true),
            }
        }
    }
    (out, false)
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, stream)) = data.split_first() else {
        return;
    };
    let chunk = usize::from(sel) + 1;
    let (split, split_err) = read_all(stream, chunk);
    let (whole, whole_err) = read_all(stream, stream.len().max(1));
    assert_eq!(split, whole, "result depends on read sizes");
    assert_eq!(split_err, whole_err, "error depends on read sizes");
    let limits = Limits::new(LIMITS_MAX_BLOCK);
    let mut re = Vec::new();
    for m in &whole {
        re.extend(m.to_frame(&limits).expect("a decoded message re-encodes"));
    }
    assert!(stream.starts_with(&re), "non-canonical frame");
});
