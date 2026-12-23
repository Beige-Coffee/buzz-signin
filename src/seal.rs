//! Secrets at rest (DESIGN.md section 7): a key per purpose, derived from
//! the master secret with HKDF-SHA256, XChaCha20-Poly1305 with a random
//! 24-byte nonce, and associated data that binds each ciphertext to where it
//! lives. Stored form: version byte, 4-byte master id, nonce, ciphertext.

use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

const VERSION: u8 = 1;

#[derive(Clone, Copy, Debug)]
pub enum Purpose {
    Signing,
    Refresh,
    LoginCookie,
}

impl Purpose {
    fn label(self) -> &'static str {
        match self {
            Purpose::Signing => "signing-keys",
            Purpose::Refresh => "refresh-tokens",
            Purpose::LoginCookie => "login-cookies",
        }
    }
}

struct Master {
    id: [u8; 4],
    secret: Zeroizing<[u8; 32]>,
}

/// The master secrets, in order. The first seals; any may open.
pub struct Sealer {
    masters: Vec<Master>,
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Sealer({} master secrets)", self.masters.len())
    }
}

fn master_id(secret: &[u8; 32]) -> [u8; 4] {
    let hk = Hkdf::<Sha256>::new(None, secret);
    let mut out = [0u8; 4];
    hk.expand(b"buzz-signin master id v1", &mut out).expect("4 bytes");
    out
}

/// Reads a secret file: 32 raw bytes, or 64 hex characters.
pub fn read_secret_file(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let mut raw = Zeroizing::new(std::fs::read(path).with_context(|| format!("reading {}", path.display()))?);
    let mut out = Zeroizing::new([0u8; 32]);
    if raw.len() == 32 {
        out.copy_from_slice(&raw);
    } else {
        let text = std::str::from_utf8(&raw).map_err(|_| anyhow!("{} is not 32 bytes", path.display()))?;
        let mut decoded =
            hex::decode(text.trim()).map_err(|_| anyhow!("{} is not 32 bytes or 64 hex characters", path.display()))?;
        if decoded.len() != 32 {
            decoded.zeroize();
            bail!("{} is not 32 bytes", path.display());
        }
        out.copy_from_slice(&decoded);
        decoded.zeroize();
    }
    raw.zeroize();
    Ok(out)
}

impl Sealer {
    pub fn from_files(paths: &[std::path::PathBuf]) -> Result<Sealer> {
        let mut masters = Vec::new();
        for p in paths {
            let secret = read_secret_file(p)?;
            let id = master_id(&secret);
            if masters.iter().any(|m: &Master| m.id == id) {
                bail!("two master secrets share the id {}", hex::encode(id));
            }
            masters.push(Master { id, secret });
        }
        if masters.is_empty() {
            bail!("no master secret");
        }
        Ok(Sealer { masters })
    }

    pub fn from_secret(secret: Zeroizing<[u8; 32]>) -> Sealer {
        let id = master_id(&secret);
        Sealer { masters: vec![Master { id, secret }] }
    }

    pub fn ids(&self) -> Vec<String> {
        self.masters.iter().map(|m| hex::encode(m.id)).collect()
    }

    /// The identifier of the master secret that seals everything new.
    pub fn first_id(&self) -> [u8; 4] {
        self.masters[0].id
    }

    /// The identifier of the master secret a stored value was sealed under.
    pub fn sealed_by(sealed: &[u8]) -> Option<[u8; 4]> {
        (sealed.len() >= 5 && sealed[0] == VERSION).then(|| sealed[1..5].try_into().expect("4 bytes"))
    }

    fn cipher(master: &Master, purpose: Purpose) -> XChaCha20Poly1305 {
        let hk = Hkdf::<Sha256>::new(None, master.secret.as_ref());
        let mut key = Zeroizing::new([0u8; 32]);
        hk.expand(format!("buzz-signin v1 {}", purpose.label()).as_bytes(), key.as_mut()).expect("32 bytes");
        XChaCha20Poly1305::new(key.as_ref().into())
    }

    fn aad(purpose: Purpose, where_: &[&str]) -> Vec<u8> {
        let mut aad = purpose.label().as_bytes().to_vec();
        for part in where_ {
            aad.push(0);
            aad.extend_from_slice(part.as_bytes());
        }
        aad
    }

    pub fn seal(&self, purpose: Purpose, where_: &[&str], plaintext: &[u8]) -> Vec<u8> {
        let master = &self.masters[0];
        let mut nonce = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut nonce);
        let aad = Self::aad(purpose, where_);
        let ct = Self::cipher(master, purpose)
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad: &aad })
            .expect("encryption cannot fail");
        let mut out = Vec::with_capacity(1 + 4 + 24 + ct.len());
        out.push(VERSION);
        out.extend_from_slice(&master.id);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    pub fn open(&self, purpose: Purpose, where_: &[&str], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if sealed.len() < 1 + 4 + 24 + 16 || sealed[0] != VERSION {
            bail!("not a sealed value");
        }
        let id = &sealed[1..5];
        let master = self
            .masters
            .iter()
            .find(|m| m.id == id)
            .ok_or_else(|| anyhow!("sealed under master id {}, which is not configured", hex::encode(id)))?;
        let aad = Self::aad(purpose, where_);
        let pt = Self::cipher(master, purpose)
            .decrypt(XNonce::from_slice(&sealed[5..29]), Payload { msg: &sealed[29..], aad: &aad })
            .map_err(|_| anyhow!("sealed value does not open here"))?;
        Ok(Zeroizing::new(pt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seals_and_binds_to_where() {
        let s = Sealer::from_secret(Zeroizing::new([7u8; 32]));
        let sealed = s.seal(Purpose::Refresh, &["accounts", "a1"], b"hello");
        assert_eq!(&*s.open(Purpose::Refresh, &["accounts", "a1"], &sealed).unwrap(), b"hello");
        assert!(s.open(Purpose::Refresh, &["accounts", "a2"], &sealed).is_err());
        assert!(s.open(Purpose::Signing, &["accounts", "a1"], &sealed).is_err());
        let other = Sealer::from_secret(Zeroizing::new([8u8; 32]));
        assert!(other.open(Purpose::Refresh, &["accounts", "a1"], &sealed).is_err());
    }
}
