//! Key files.
//!
//! ```text
//! secret key file  "QSEC" | policy:u16 | count:u8 | (len:u32 | SecretKey encoding)*
//!                  written with mode 0600; NOT encrypted (devnet only, threat model)
//! public key file  PolicyPublicKey encoding
//! ```

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use qorion_codec::{Reader, Writer};
use qorion_crypto::{PolicyPublicKey, PolicySecretKey, PolicySigner, SecretKey, SignaturePolicy};
use qorion_crypto_provider_rust::RustCryptoProvider;
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"QSEC";
const MAX_SECRET_COMPONENT: usize = 1 << 12;

pub(crate) fn write_secret(path: &Path, sk: &PolicySecretKey) -> Result<(), String> {
    let mut w = Writer::new();
    w.raw(MAGIC);
    w.u16(sk.policy().to_u16());
    w.u8(u8::try_from(sk.keys().len()).map_err(|_| "too many components")?);
    for k in sk.keys() {
        let enc = k.encode().map_err(|e| e.to_string())?;
        w.bytes(&enc, MAX_SECRET_COMPONENT)
            .map_err(|e| e.to_string())?;
    }
    let bytes = Zeroizing::new(w.finish());
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(&bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))
}

pub(crate) fn read_secret(path: &Path) -> Result<PolicySecretKey, String> {
    let bytes = Zeroizing::new(fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?);
    let bad = |m: &str| format!("{}: not a secret key file ({m})", path.display());
    let mut r = Reader::new(&bytes);
    if r.take(4).map_err(|_| bad("short"))? != MAGIC {
        return Err(bad("magic"));
    }
    let policy = SignaturePolicy::from_u16(r.u16().map_err(|_| bad("policy"))?)
        .map_err(|_| bad("policy"))?;
    let n = r.u8().map_err(|_| bad("count"))?;
    let mut keys = Vec::new();
    for _ in 0..n {
        let enc = r
            .bytes(MAX_SECRET_COMPONENT)
            .map_err(|_| bad("component"))?;
        keys.push(SecretKey::decode(enc).map_err(|_| bad("component"))?);
    }
    r.finish().map_err(|_| bad("trailing bytes"))?;
    PolicySecretKey::new(policy, keys).map_err(|e| bad(&e.to_string()))
}

pub(crate) fn write_public(path: &Path, pk: &PolicyPublicKey) -> Result<(), String> {
    let enc = pk.encode().map_err(|e| e.to_string())?;
    fs::write(path, enc).map_err(|e| format!("{}: {e}", path.display()))
}

pub(crate) fn read_public(path: &Path) -> Result<PolicyPublicKey, String> {
    let b = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    PolicyPublicKey::decode(&b).map_err(|e| format!("{}: {e}", path.display()))
}

/// A signer for the secret key at `path` (public key derived from it).
pub(crate) fn signer(path: &Path) -> Result<PolicySigner, String> {
    let sk = read_secret(path)?;
    let p = RustCryptoProvider;
    let keys = sk
        .keys()
        .iter()
        .map(|k| qorion_crypto::SignatureProvider::derive_public_key(&p, k))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let pk = PolicyPublicKey::new(sk.policy(), keys).map_err(|e| e.to_string())?;
    PolicySigner::new(&p, &sk, &pk).map_err(|e| e.to_string())
}
