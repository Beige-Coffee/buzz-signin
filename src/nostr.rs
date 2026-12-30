//! Nostr pieces the server needs: event ids, BIP-340 signatures, the strict
//! NIP-98 proof verifier (DESIGN.md 6.4, step 7) and NIP-OA attestations.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use secp256k1::schnorr::Signature;
use secp256k1::{Message, XOnlyPublicKey, SECP256K1};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_hex128(s: &str) -> bool {
    s.len() == 128 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn event_id(pubkey: &str, created_at: i64, kind: i64, tags: &Value, content: &str) -> [u8; 32] {
    let ser = serde_json::to_string(&json!([0, pubkey, created_at, kind, tags, content])).expect("json");
    Sha256::digest(ser.as_bytes()).into()
}

pub fn verify_schnorr(pubkey_hex: &str, msg32: &[u8; 32], sig_hex: &str) -> bool {
    let (Ok(pk), Ok(sig)) = (hex::decode(pubkey_hex), hex::decode(sig_hex)) else { return false };
    let (Ok(pk), Ok(sig)) = (XOnlyPublicKey::from_slice(&pk), Signature::from_slice(&sig)) else {
        return false;
    };
    SECP256K1.verify_schnorr(&sig, &Message::from_digest(*msg32), &pk).is_ok()
}

/// A Nostr key: an operator's, for a relay's member list (DESIGN.md section
/// 19), and the tests' own. Printing it shows the public key alone.
#[derive(Clone)]
pub struct NostrKeys {
    keypair: secp256k1::Keypair,
}

impl std::fmt::Debug for NostrKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NostrKeys({})", self.pubkey())
    }
}

impl NostrKeys {
    /// From a secret key as 64 hex characters.
    pub fn from_hex(secret: &str) -> Option<NostrKeys> {
        let raw = zeroize::Zeroizing::new(hex::decode(secret).ok()?);
        Some(NostrKeys { keypair: secp256k1::Keypair::from_seckey_slice(SECP256K1, &raw).ok()? })
    }
    #[cfg(test)]
    pub fn generate() -> NostrKeys {
        NostrKeys { keypair: secp256k1::Keypair::new(SECP256K1, &mut rand::thread_rng()) }
    }
    pub fn pubkey(&self) -> String {
        hex::encode(self.keypair.x_only_public_key().0.serialize())
    }
    /// Signs an event and returns it as JSON.
    pub fn sign_event(&self, kind: i64, content: &str, tags: Value, created_at: i64) -> Value {
        let pubkey = self.pubkey();
        let id = event_id(&pubkey, created_at, kind, &tags, content);
        let sig = SECP256K1.sign_schnorr(&Message::from_digest(id), &self.keypair);
        json!({
            "id": hex::encode(id),
            "pubkey": pubkey,
            "created_at": created_at,
            "kind": kind,
            "tags": tags,
            "content": content,
            "sig": hex::encode(sig.as_ref()),
        })
    }
}

/// An `Authorization` value for one request (NIP-98), with a nonce, so two
/// requests alike in the same second have different ids.
pub fn nip98_header(keys: &NostrKeys, method: &str, url: &str, body: Option<&[u8]>, now: i64) -> String {
    use rand::RngCore;
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    let mut tags = vec![json!(["u", url]), json!(["method", method]), json!(["nonce", hex::encode(nonce)])];
    if let Some(b) = body {
        tags.push(json!(["payload", hex::encode(Sha256::digest(b))]));
    }
    format!("Nostr {}", STANDARD.encode(keys.sign_event(27235, "", Value::Array(tags), now).to_string()))
}

#[derive(Debug)]
pub struct Proof {
    pub event_id: String,
    pub has_nonce: bool,
    created_at: i64,
}

impl Proof {
    /// Whether the proof was made within 120 seconds of `now`, either way.
    pub fn in_time(&self, now: i64) -> bool {
        self.created_at.abs_diff(now) <= 120
    }
}

/// Checks a `Nostr-Authorization` value as DESIGN.md 6.4 step 7 says: kind
/// 27235, signed by `pubkey`, exactly one `u` tag equal to `url`, one
/// `method` tag of POST, one `payload` tag equal to the body's SHA-256,
/// `created_at` within 120 seconds either way, a correct id and signature.
pub fn verify_nip98(header: &str, url: &str, body: &[u8], pubkey: &str, now: i64) -> Result<Proof, &'static str> {
    let proof = verify_nip98_but_time(header, url, body, pubkey)?;
    if !proof.in_time(now) {
        return Err("created_at outside the window");
    }
    Ok(proof)
}

/// `verify_nip98` without its check of the time, which needs the database's
/// clock: for a route that takes a proof before any database work. The
/// caller checks `in_time` once it has the clock.
pub fn verify_nip98_but_time(header: &str, url: &str, body: &[u8], pubkey: &str) -> Result<Proof, &'static str> {
    if header.len() > 4096 {
        return Err("proof too large");
    }
    let b64 = header.strip_prefix("Nostr ").ok_or("not a Nostr proof")?;
    let raw = STANDARD.decode(b64).or_else(|_| STANDARD_NO_PAD.decode(b64)).map_err(|_| "proof is not base64")?;
    let ev: Value = serde_json::from_slice(&raw).map_err(|_| "proof is not JSON")?;
    let kind = ev.get("kind").and_then(Value::as_i64).ok_or("kind")?;
    if kind != 27235 {
        return Err("kind");
    }
    let ev_pubkey = ev.get("pubkey").and_then(Value::as_str).ok_or("pubkey")?;
    if ev_pubkey != pubkey {
        return Err("signed by another key");
    }
    let created_at = ev.get("created_at").and_then(Value::as_i64).ok_or("created_at")?;
    let tags = ev.get("tags").ok_or("tags")?;
    let list = tags.as_array().ok_or("tags")?;
    let mut u = vec![];
    let mut method = vec![];
    let mut payload = vec![];
    let mut has_nonce = false;
    for t in list {
        let t = t.as_array().ok_or("tag")?;
        let name = t.first().and_then(Value::as_str).ok_or("tag")?;
        let value = t.get(1).and_then(Value::as_str);
        match name {
            "u" => u.push(value.ok_or("u")?),
            "method" => method.push(value.ok_or("method")?),
            "payload" => payload.push(value.ok_or("payload")?),
            "nonce" => has_nonce = true,
            _ => {}
        }
    }
    if u != [url] {
        return Err("u tag");
    }
    if method != ["POST"] {
        return Err("method tag");
    }
    let digest = hex::encode(Sha256::digest(body));
    if payload != [digest.as_str()] {
        return Err("payload tag");
    }
    let content = ev.get("content").and_then(Value::as_str).ok_or("content")?;
    let id = event_id(ev_pubkey, created_at, kind, tags, content);
    let id_hex = hex::encode(id);
    if ev.get("id").and_then(Value::as_str) != Some(id_hex.as_str()) {
        return Err("id");
    }
    let sig = ev.get("sig").and_then(Value::as_str).ok_or("sig")?;
    if !verify_schnorr(ev_pubkey, &id, sig) {
        return Err("signature");
    }
    Ok(Proof { event_id: id_hex, has_nonce, created_at })
}

/// A NIP-OA `auth` tag sent as a compact JSON array. Returns the owner key.
/// This version supports no conditions (DESIGN.md 6.5).
pub fn verify_attestation(tag_json: &str, agent_pubkey: &str) -> Result<String, &'static str> {
    let tag: Value = serde_json::from_str(tag_json).map_err(|_| "not JSON")?;
    let parts = tag.as_array().ok_or("not an array")?;
    if parts.len() != 4 || parts.iter().any(|p| !p.is_string()) {
        return Err("not four strings");
    }
    let s = |i: usize| parts[i].as_str().expect("string");
    if s(0) != "auth" || !is_hex64(s(1)) || !is_hex128(s(3)) {
        return Err("malformed");
    }
    let (owner, conditions, sig) = (s(1), s(2), s(3));
    if owner == agent_pubkey {
        return Err("owner equals agent");
    }
    if !conditions.is_empty() {
        return Err("conditions are not supported");
    }
    let msg: [u8; 32] = Sha256::digest(format!("nostr:agent-auth:{agent_pubkey}:{conditions}")).into();
    if !verify_schnorr(owner, &msg, sig) {
        return Err("signature");
    }
    Ok(owner.to_string())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn proof(keys: &NostrKeys, url: &str, body: &[u8], created_at: i64, nonce: bool) -> String {
        let mut tags = vec![json!(["u", url]), json!(["method", "POST"]), json!(["payload", hex::encode(Sha256::digest(body))])];
        if nonce {
            tags.push(json!(["nonce", "00112233445566778899aabbccddeeff"]));
        }
        let ev = keys.sign_event(27235, "", Value::Array(tags), created_at);
        format!("Nostr {}", STANDARD.encode(serde_json::to_vec(&ev).unwrap()))
    }

    #[test]
    fn accepts_a_good_proof_and_refuses_bad_ones() {
        let k = NostrKeys::generate();
        let url = "https://signin.test:9443/v1/identity/assertions";
        let body = br#"{"relay_url":"wss://relay.test:9443","nostr_pubkey":"x"}"#;
        let p = proof(&k, url, body, 1000, true);
        let ok = verify_nip98(&p, url, body, &k.pubkey(), 1000).unwrap();
        assert!(ok.has_nonce);
        assert!(verify_nip98(&p, url, b"other", &k.pubkey(), 1000).is_err());
        assert!(verify_nip98(&p, "https://signin.test:9443/x", body, &k.pubkey(), 1000).is_err());
        assert!(verify_nip98(&p, url, body, &k.pubkey(), 1121).is_err());
        // A time so far off that the difference does not fit in an i64.
        for at in [i64::MIN, i64::MIN + 1000, i64::MAX] {
            assert!(verify_nip98(&proof(&k, url, body, at, true), url, body, &k.pubkey(), 1000).is_err(), "{at}");
        }
        assert!(verify_nip98(&p, url, body, &NostrKeys::generate().pubkey(), 1000).is_err());
        // Without the clock: everything but the time, which comes later.
        let late = verify_nip98_but_time(&p, url, body, &k.pubkey()).unwrap();
        assert!(late.in_time(1120) && late.in_time(880) && !late.in_time(1121) && !late.in_time(879));
        assert!(verify_nip98_but_time(&p, url, b"other", &k.pubkey()).is_err());
        assert!(verify_nip98_but_time(&p, url, body, &NostrKeys::generate().pubkey()).is_err());
        let unpadded = p.trim_end_matches('=').to_string();
        assert!(verify_nip98(&unpadded, url, body, &k.pubkey(), 1000).is_ok());
    }

    #[test]
    fn a_request_this_server_signs_passes_the_check_of_one() {
        let k = NostrKeys::from_hex(&"01".repeat(32)).expect("a key");
        let (url, body) = ("https://admin.test/operator/communities/members", br#"{"action":"add"}"#);
        let header = nip98_header(&k, "POST", url, Some(body), 1000);
        assert!(verify_nip98(&header, url, body, &k.pubkey(), 1000).expect("good").has_nonce);
        assert_ne!(header, nip98_header(&k, "POST", url, Some(body), 1000), "each has a nonce of its own");
        assert_eq!(format!("{k:?}"), format!("NostrKeys({})", k.pubkey()), "never the secret key");
        for bad in ["", "01", &"0".repeat(64), &"zz".repeat(32), &"01".repeat(33)] {
            assert!(NostrKeys::from_hex(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn attestation() {
        let owner = NostrKeys::generate();
        let agent = NostrKeys::generate();
        let msg: [u8; 32] = Sha256::digest(format!("nostr:agent-auth:{}:", agent.pubkey())).into();
        let sig = SECP256K1.sign_schnorr(&Message::from_digest(msg), &owner.keypair);
        let tag = json!(["auth", owner.pubkey(), "", hex::encode(sig.as_ref())]).to_string();
        assert_eq!(verify_attestation(&tag, &agent.pubkey()).unwrap(), owner.pubkey());
        assert!(verify_attestation(&tag, &NostrKeys::generate().pubkey()).is_err());
    }
}
