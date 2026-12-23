//! The server's ES256 signing keys and the tokens they sign (DESIGN.md
//! section 7): one key in use and one standby, sealed at rest, published in
//! the key set before they sign, rotated and revoked by operator commands.

use crate::seal::{Purpose, Sealer};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::Generate;
use rand::RngCore;
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::sync::Arc;
use tokio::sync::RwLock;

const KEYS_LOCK: i64 = 0x6273_692d_6b65_7973; // "bsi-keys"

#[derive(Clone)]
pub struct KeyEntry {
    pub kid: String,
    pub state: String,
    pub jwk: Value,
    pub published_at: Option<i64>,
    pub publish_until: Option<i64>,
    signer: Option<Arc<SigningKey>>,
}

#[derive(Clone, Default)]
pub struct KeySet {
    pub counter: i64,
    pub entries: Vec<KeyEntry>,
    /// Set when the keys changed and could not be opened: the key set route
    /// answers 503 and nothing is signed (section 7).
    pub broken: bool,
}

pub type SharedKeys = Arc<RwLock<KeySet>>;

pub(crate) fn jwk_for(kid: &str, key: &SigningKey) -> Value {
    let point = key.verifying_key().to_sec1_point(false);
    json!({
        "kty": "EC",
        "crv": "P-256",
        "x": B64U.encode(point.x().expect("x")),
        "y": B64U.encode(point.y().expect("y")),
        "kid": kid,
        "use": "sig",
        "alg": "ES256",
    })
}

async fn insert_key(tx: &mut Transaction<'_, Postgres>, sealer: &Sealer, state: &str) -> Result<String> {
    let mut id = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut id);
    let kid = hex::encode(id);
    let key = SigningKey::generate();
    let sealed = sealer.seal(Purpose::Signing, &["signing_keys", &kid], &key.to_bytes());
    sqlx::query(
        "insert into signing_keys (kid, public_jwk, private_sealed, state, created_at, active_since)
         select $1, $2, $3, $4, now, case when $4 = 'active' then now end
         from (select floor(extract(epoch from clock_timestamp()))::bigint as now) t",
    )
    .bind(&kid)
    .bind(jwk_for(&kid, &key))
    .bind(sealed)
    .bind(state)
    .execute(&mut **tx)
    .await?;
    Ok(kid)
}

async fn bump_counter(tx: &mut Transaction<'_, Postgres>) -> Result<()> {
    sqlx::query("update server_state set key_counter = key_counter + 1 where id = 1").execute(&mut **tx).await?;
    Ok(())
}

/// Makes sure one key in use and one standby exist. Under an advisory lock,
/// so two servers starting together make one pair.
pub async fn ensure_keys(pool: &PgPool, sealer: &Sealer) -> Result<bool> {
    let mut tx = pool.begin().await?;
    sqlx::query("select pg_advisory_xact_lock($1)").bind(KEYS_LOCK).execute(&mut *tx).await?;
    let states: Vec<String> =
        sqlx::query_scalar("select state from signing_keys where state in ('active','standby')").fetch_all(&mut *tx).await?;
    let mut changed = false;
    if !states.iter().any(|s| s == "active") {
        promote(&mut tx, sealer).await?;
        changed = true;
    }
    let has_standby: bool =
        sqlx::query_scalar("select exists (select 1 from signing_keys where state = 'standby')").fetch_one(&mut *tx).await?;
    if !has_standby {
        insert_key(&mut tx, sealer, "standby").await?;
        changed = true;
    }
    if changed {
        bump_counter(&mut tx).await?;
    }
    tx.commit().await?;
    Ok(changed)
}

/// Loads every key that may be published, opening the private halves of the
/// key in use and the standby.
pub async fn load(pool: &PgPool, sealer: &Sealer) -> Result<KeySet> {
    let counter = crate::db::key_counter(pool).await?;
    let rows = sqlx::query(
        "select kid, public_jwk, private_sealed, state, published_at, publish_until
         from signing_keys where state <> 'revoked' order by created_at",
    )
    .fetch_all(pool)
    .await?;
    let mut entries = vec![];
    for r in rows {
        let kid: String = r.get(0);
        let state: String = r.get(3);
        let signer = if state == "active" || state == "standby" {
            let sealed: Vec<u8> = r.get(2);
            let raw = sealer
                .open(Purpose::Signing, &["signing_keys", &kid], &sealed)
                .with_context(|| format!("opening signing key {kid}"))?;
            Some(Arc::new(SigningKey::from_slice(&raw).map_err(|_| anyhow!("signing key {kid} is malformed"))?))
        } else {
            None
        };
        entries.push(KeyEntry { kid, state, jwk: r.get(1), published_at: r.get(4), publish_until: r.get(5), signer });
    }
    Ok(KeySet { counter, entries, broken: false })
}

impl KeySet {
    /// Whether this is the whole set `counter` stands for: loaded, and with
    /// the publication of the key in use and the standby recorded.
    pub fn current(&self, counter: i64) -> bool {
        !self.broken
            && self.counter == counter
            && !self.entries.is_empty()
            && self.entries.iter().all(|e| e.published_at.is_some() || !matches!(e.state.as_str(), "active" | "standby"))
    }

    /// The set the relay fetches: every key it may still need.
    pub fn jwks(&self, now: i64) -> Value {
        let keys: Vec<Value> = self
            .entries
            .iter()
            .filter(|e| match e.state.as_str() {
                "active" | "standby" => true,
                "retired" => e.publish_until.map(|t| t > now).unwrap_or(false),
                _ => false,
            })
            .map(|e| e.jwk.clone())
            .collect();
        json!({ "keys": keys })
    }

    /// The key in use, if it has been published long enough to sign.
    /// Otherwise the seconds until it may.
    pub fn signer(&self, now: i64, wait: i64) -> std::result::Result<(String, Arc<SigningKey>), i64> {
        if self.broken {
            return Err(10);
        }
        let Some(e) = self.entries.iter().find(|e| e.state == "active") else { return Err(10) };
        let Some(published) = e.published_at else { return Err(wait.max(1)) };
        let ready_at = published + wait;
        if now < ready_at {
            return Err(ready_at - now);
        }
        Ok((e.kid.clone(), e.signer.clone().expect("active key is open")))
    }
}

/// Puts the standby in use, or a new key when there is none.
async fn promote(tx: &mut Transaction<'_, Postgres>, sealer: &Sealer) -> Result<()> {
    let promoted = sqlx::query(
        "update signing_keys set state = 'active', active_since = floor(extract(epoch from clock_timestamp()))::bigint
         where state = 'standby'",
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if promoted == 0 {
        insert_key(tx, sealer, "active").await?;
    }
    Ok(())
}

/// Records the first publication time of every key in the set this process
/// serves, only where the row has none (section 7).
pub async fn mark_published(pool: &PgPool) -> Result<u64> {
    Ok(sqlx::query(
        "update signing_keys set published_at = floor(extract(epoch from clock_timestamp()))::bigint
         where published_at is null and state in ('active','standby')",
    )
    .execute(pool)
    .await?
    .rows_affected())
}

/// Signs a compact JWS with ES256.
pub fn sign_jws(typ: &str, kid: &str, key: &SigningKey, claims: &Value) -> String {
    let header = json!({ "alg": "ES256", "typ": typ, "kid": kid });
    let input = format!(
        "{}.{}",
        B64U.encode(serde_json::to_vec(&header).expect("json")),
        B64U.encode(serde_json::to_vec(claims).expect("json"))
    );
    let sig: Signature = key.sign(input.as_bytes());
    format!("{input}.{}", B64U.encode(sig.to_bytes()))
}

/// When a rotation by itself is due: the key in use has signed for `in_use`
/// seconds, and the standby has been published for `published`, so it may
/// sign at once.
#[derive(Clone, Copy)]
pub struct Due {
    pub in_use: i64,
    pub published: i64,
}

/// Retires the key in use, promotes the standby and makes a new standby.
/// With `due`, only if that holds, which is read under the lock so that
/// several processes rotate once. Says whether it rotated.
pub async fn rotate(pool: &PgPool, sealer: &Sealer, lifetime: i64, due: Option<Due>) -> Result<bool> {
    let mut tx = pool.begin().await?;
    sqlx::query("select pg_advisory_xact_lock($1)").bind(KEYS_LOCK).execute(&mut *tx).await?;
    let now = crate::db::now(&mut *tx).await?;
    if let Some(d) = due {
        let is_due: bool = sqlx::query_scalar(
            "select exists (select 1 from signing_keys where state = 'active' and active_since <= $1)
                and exists (select 1 from signing_keys where state = 'standby' and published_at <= $2)",
        )
        .bind(now - d.in_use)
        .bind(now - d.published)
        .fetch_one(&mut *tx)
        .await?;
        if !is_due {
            return Ok(false);
        }
    }
    let latest_exp: Option<i64> = sqlx::query_scalar("select max(latest_exp) from accounts").fetch_one(&mut *tx).await?;
    let until = latest_exp.unwrap_or(0).max(now + lifetime);
    sqlx::query("update signing_keys set state = 'retired', publish_until = $1 where state = 'active'")
        .bind(until)
        .execute(&mut *tx)
        .await?;
    promote(&mut tx, sealer).await?;
    insert_key(&mut tx, sealer, "standby").await?;
    bump_counter(&mut tx).await?;
    tx.commit().await?;
    Ok(true)
}

/// Removes one key from the set at once (a key that may have leaked).
pub async fn revoke(pool: &PgPool, sealer: &Sealer, kid: &str) -> Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("select pg_advisory_xact_lock($1)").bind(KEYS_LOCK).execute(&mut *tx).await?;
    let state: Option<String> =
        sqlx::query_scalar("select state from signing_keys where kid = $1").bind(kid).fetch_optional(&mut *tx).await?;
    let Some(state) = state else { bail!("no key {kid}") };
    sqlx::query("update signing_keys set state = 'revoked' where kid = $1").bind(kid).execute(&mut *tx).await?;
    if state == "active" {
        promote(&mut tx, sealer).await?;
    }
    if state == "active" || state == "standby" {
        insert_key(&mut tx, sealer, "standby").await?;
    }
    bump_counter(&mut tx).await?;
    tx.commit().await?;
    Ok(())
}

/// Replaces every key: used by `keys reset` and `recover`.
pub async fn replace_all(tx: &mut Transaction<'_, Postgres>, sealer: &Sealer) -> Result<()> {
    sqlx::query("select pg_advisory_xact_lock($1)").bind(KEYS_LOCK).execute(&mut **tx).await?;
    sqlx::query("update signing_keys set state = 'revoked' where state <> 'revoked'").execute(&mut **tx).await?;
    insert_key(tx, sealer, "active").await?;
    insert_key(tx, sealer, "standby").await?;
    bump_counter(tx).await?;
    Ok(())
}

pub async fn list(pool: &PgPool) -> Result<Vec<(String, String, i64, Option<i64>, Option<i64>)>> {
    let rows = sqlx::query("select kid, state, created_at, published_at, publish_until from signing_keys order by created_at")
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4))).collect())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// RFC 6979, appendix A.2.5: a P-256 key, and its signature of "sample"
    /// with SHA-256.
    #[test]
    fn signs_as_the_standard_says() {
        let secret = hex::decode("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721").unwrap();
        let key = SigningKey::from_slice(&secret).unwrap();
        assert_eq!(key.to_bytes().as_slice(), secret);
        let sig: Signature = key.sign(b"sample");
        assert_eq!(
            hex::encode(sig.to_bytes()),
            "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
             f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
        );
        let jwk = jwk_for("k", &key);
        let hex_of = |name: &str| hex::encode(B64U.decode(jwk[name].as_str().unwrap()).unwrap());
        assert_eq!(hex_of("x"), "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6");
        assert_eq!(hex_of("y"), "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299");
    }

    /// A set as `load` makes it: each key's state and publication time.
    pub(crate) fn a_set(counter: i64, keys: &[(&str, Option<i64>)]) -> KeySet {
        let entry = |(i, (state, published_at)): (usize, &(&str, Option<i64>))| {
            let (kid, key) = (format!("k{i}"), SigningKey::generate());
            let jwk = jwk_for(&kid, &key);
            let signer = matches!(*state, "active" | "standby").then(|| Arc::new(key));
            KeyEntry { kid, state: state.to_string(), jwk, published_at: *published_at, publish_until: None, signer }
        };
        KeySet { counter, entries: keys.iter().enumerate().map(entry).collect(), broken: false }
    }

    #[test]
    fn a_key_set_is_current_once_it_is_loaded_and_its_publication_recorded() {
        let whole = [("active", Some(5)), ("standby", Some(5))];
        assert!(a_set(2, &whole).current(2));
        assert!(!a_set(1, &whole).current(2), "the keys have changed since");
        assert!(!KeySet { broken: true, ..a_set(2, &whole) }.current(2), "they could not be loaded");
        assert!(!KeySet::default().current(0), "none were loaded yet");
        assert!(!a_set(2, &[("active", None), ("standby", Some(5))]).current(2), "the key in use is not recorded");
        assert!(!a_set(2, &[("active", Some(5)), ("standby", None)]).current(2), "the standby is not");
        assert!(a_set(2, &[("active", Some(5)), ("standby", Some(5)), ("retired", None)]).current(2), "it signs no more");
    }

    #[test]
    fn a_token_verifies_with_its_published_key_and_no_other() {
        let (key, other) = (SigningKey::generate(), SigningKey::generate());
        let token = sign_jws("nip-fi+jwt", "k", &key, &json!({ "sub": "someone", "exp": 4_000_000_000i64 }));
        let read = |key: &SigningKey| {
            let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_value(jwk_for("k", key)).unwrap();
            let mut v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
            v.validate_aud = false;
            jsonwebtoken::decode::<Value>(&token, &jsonwebtoken::DecodingKey::from_jwk(&jwk).unwrap(), &v)
        };
        let good = read(&key).expect("verifies");
        assert_eq!((good.header.typ.as_deref(), good.header.kid.as_deref()), (Some("nip-fi+jwt"), Some("k")));
        assert_eq!(good.claims["sub"], "someone");
        assert!(read(&other).is_err());
    }
}
