//! What a serving process holds, and the helpers the routes share.

use crate::api::ApiError;
use crate::config::Config;
use crate::oidc::Provider;
use crate::seal::Sealer;
use crate::signing::{self, SharedKeys};
use anyhow::Result;
use p256::ecdsa::SigningKey;
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use uuid::Uuid;

pub struct App {
    pub cfg: Config,
    pub pool: PgPool,
    pub sealer: Sealer,
    pub keys: SharedKeys,
    pub provider: Provider,
    /// A client for each relay, by its URL: a relay's `ca_file` vouches for
    /// that relay alone.
    pub relay_http: HashMap<String, reqwest::Client>,
    /// Set while the database's identity differs from the recorded one.
    /// Shared with the pool, whose new connections check it (DESIGN.md section 14).
    pub refusing: Arc<AtomicBool>,
    /// Whether the last check, every five seconds, reached the database.
    /// `/readyz` answers from it, from memory (DESIGN.md section 14).
    pub database_reached: AtomicBool,
    pub instance: Uuid,
    /// Rate limits (DESIGN.md section 14), counted in this process.
    pub limits: crate::limits::Limits,
    /// Tells a credential this server gave out from a made-up one.
    pub recogniser: crate::recognise::Recogniser,
    /// Where a request's client address comes from (DESIGN.md section 14).
    pub proxies: crate::proxies::Proxies,
    /// `rules::fingerprint` of the rules this process judges by.
    pub rules_fingerprint: String,
    /// Tells the workers that send to relays that something new is due
    /// (`wake`).
    pub due: tokio::sync::watch::Sender<()>,
}

pub type AppState = Arc<App>;

impl App {
    /// With a directory, the workers that send to relays start on what is new
    /// at once (DESIGN.md section 19). Without one they keep to their timers.
    pub fn wake(&self) {
        if self.cfg.directory.is_some() {
            self.due.send_replace(());
        }
    }

    /// Writes this process's counters for `status` (DESIGN.md section 14), one row
    /// per process. Only this timer writes them: a request changes numbers
    /// in memory alone.
    pub async fn write_counters(&self, one_address: Option<std::net::IpAddr>) -> Result<()> {
        let now = crate::db::now(&self.pool).await?;
        sqlx::query(
            "insert into process_counters (instance, started_at, seen_at, proxy_faults, rate_limited, failed_refused, unlisted_forwarded)
             values ($1, $2, $2, $3, $4, $5, $6)
             on conflict (instance) do update
             set seen_at = $2, proxy_faults = $3, rate_limited = $4, failed_refused = $5, unlisted_forwarded = $6",
        )
        .bind(self.instance)
        .bind(now)
        .bind(self.proxies.faults.load(Ordering::Relaxed) as i64)
        .bind(self.limits.refused() as i64)
        .bind(self.limits.refused_by(crate::limits::Class::Failed) as i64)
        .bind(self.proxies.unlisted.load(Ordering::Relaxed) as i64)
        .execute(&self.pool)
        .await?;
        if let Some(ip) = one_address {
            sqlx::query("update process_counters set one_address = $2, one_address_at = $3 where instance = $1")
                .bind(self.instance)
                .bind(ip.to_string())
                .bind(now)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    pub fn refusing(&self) -> bool {
        self.refusing.load(Ordering::Relaxed)
    }

    /// Loads the keys again unless the set at hand is `counter`'s, opened and
    /// published (DESIGN.md section 7). `serve` calls this every five
    /// seconds, so whatever fails here, on a passing database error or for
    /// good, is tried again until it works.
    pub async fn refresh_keys(&self, counter: i64) -> Result<()> {
        if self.keys.read().await.current(counter) {
            return Ok(());
        }
        let set = match signing::load(&self.pool, &self.sealer).await {
            Ok(set) => set,
            Err(e) => {
                // The keys have changed and this process does not know how:
                // one may have been revoked. So whatever the reason, it
                // publishes none and signs with none until they load.
                let mut k = self.keys.write().await;
                if !k.broken || k.counter != counter {
                    tracing::error!(error = %format!("{e:#}"), "the signing keys changed and could not be loaded; issuing stops until they are");
                }
                k.broken = true;
                k.counter = counter;
                return Ok(());
            }
        };
        if std::mem::replace(&mut *self.keys.write().await, set).broken {
            tracing::warn!("the signing keys are loaded again");
        }
        // Served from here on, so their publication may be recorded, and the
        // times are read back. If either fails, the set stays unfinished.
        signing::mark_published(&self.pool).await?;
        let set = signing::load(&self.pool, &self.sealer).await?;
        *self.keys.write().await = set;
        Ok(())
    }

    /// The key to sign with now, inside an issuing transaction: reads the
    /// counter, loads the keys if they changed, and refuses with 503 and
    /// `Retry-After` while a new key waits out its publication time. A load
    /// that failed is left to `serve`: each request holds a connection
    /// already, and would take a second one for every new try.
    pub async fn signer(&self, tx: &mut Transaction<'_, Postgres>, now: i64) -> Result<(String, Arc<SigningKey>), ApiError> {
        let counter = crate::db::key_counter(&mut **tx).await?;
        let changed = {
            let k = self.keys.read().await;
            k.counter != counter || k.entries.is_empty()
        };
        if changed {
            self.refresh_keys(counter).await?;
        }
        let keys = self.keys.read().await;
        keys.signer(now, self.cfg.publish_wait()).map_err(|wait| ApiError::retry("issuance_unavailable", wait.clamp(1, 600)))
    }
}

pub fn random_token(prefix: &str) -> String {
    use base64::Engine;
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    format!("{prefix}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
}

pub fn hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

pub const SESSION_PREFIX: &str = "bsi_s_";
pub const GRANT_PREFIX: &str = "bsi_g_";

#[derive(sqlx::FromRow, Clone, Debug)]
pub struct Account {
    pub id: Uuid,
    pub email: Option<String>,
    pub status: String,
    pub nostr_pubkey: Option<String>,
    pub auth_counter: i64,
    pub latest_iat: Option<i64>,
    pub latest_exp: Option<i64>,
    pub cutoff: Option<i64>,
    pub last_check_at: Option<i64>,
    pub fresh_login_after: Option<i64>,
    pub has_refresh: bool,
    /// The rules' fingerprint at the last check or sign-in (DESIGN.md section 10).
    pub last_check_rules: Option<String>,
    /// The deadline of a refused token whose refusal is held (DESIGN.md section 10).
    pub refusal_held_until: Option<i64>,
    pub provider_issuer: String,
    /// The value the directory's `externalId` is compared with, and the claim
    /// it came from (DESIGN.md section 19).
    pub match_claim: Option<String>,
    pub match_value: Option<String>,
}

pub const ACCOUNT_COLS: &str = "id, email, status, nostr_pubkey, auth_counter, latest_iat, latest_exp, \
    cutoff, last_check_at, fresh_login_after, (refresh_sealed is not null) as has_refresh, last_check_rules, \
    refusal_held_until, provider_issuer, match_claim, match_value";

pub async fn lock_account(tx: &mut Transaction<'_, Postgres>, id: Uuid) -> Result<Option<Account>, sqlx::Error> {
    sqlx::query_as::<_, Account>(&format!("select {ACCOUNT_COLS} from accounts where id = $1 for update"))
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
}

pub async fn account(pool: &PgPool, id: Uuid) -> Result<Option<Account>, sqlx::Error> {
    sqlx::query_as::<_, Account>(&format!("select {ACCOUNT_COLS} from accounts where id = $1"))
        .bind(id)
        .fetch_optional(pool)
        .await
}

/// A revocation cutoff not yet passed: 503 with the seconds left, 1 to 10
/// (DESIGN.md section 10).
pub fn cutoff_check(now: i64, cutoff: Option<i64>) -> Result<(), ApiError> {
    match cutoff {
        Some(c) if now <= c => Err(ApiError::retry("issuance_unavailable", (c - now + 1).clamp(1, 10))),
        _ => Ok(()),
    }
}

/// Records an issue time and an expiry on the account; both only move forward.
pub async fn record_issue(tx: &mut Transaction<'_, Postgres>, id: Uuid, iat: i64, exp: i64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "update accounts set latest_iat = greatest(coalesce(latest_iat, 0), $2),
         latest_exp = greatest(coalesce(latest_exp, 0), $3) where id = $1",
    )
    .bind(id)
    .bind(iat)
    .bind(exp)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Ends the account's sessions that are past the limit for a session with no
/// key, `unlinked_session_seconds`, before a key is linked. The limit is
/// read only while the account has no key, so without this a key linked from
/// one session would bring the lapsed ones back until their own expiry.
/// `keep` is the session that links the key.
pub async fn end_lapsed_sessions(tx: &mut Transaction<'_, Postgres>, id: Uuid, now: i64, limit: i64, keep: &[u8]) -> Result<()> {
    let ended = sqlx::query("delete from sessions where account_id = $1 and created_at + $3 <= $2 and session_hash <> $4")
        .bind(id)
        .bind(now)
        .bind(limit)
        .bind(keep)
        .execute(&mut **tx)
        .await?
        .rows_affected();
    if ended > 0 {
        crate::db::audit(&mut **tx, Some(id), "lapsed-sessions-ended", serde_json::json!({ "sessions": ended })).await?;
    }
    Ok(())
}

/// Records a proof's single use. False when it was used before.
pub async fn use_proof(tx: &mut Transaction<'_, Postgres>, route: &str, event_id: &str, now: i64) -> Result<bool, sqlx::Error> {
    let n = sqlx::query("insert into proof_replays (route, event_id, accepted_at) values ($1, $2, $3) on conflict do nothing")
        .bind(route)
        .bind(event_id)
        .bind(now)
        .execute(&mut **tx)
        .await?
        .rows_affected();
    Ok(n == 1)
}

pub fn rfc3339(t: i64) -> String {
    let at = time::OffsetDateTime::from_unix_timestamp(t).expect("time");
    at.format(&time::format_description::well_known::Rfc3339).expect("time")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::tests::a_set;
    use crate::test_app::TestApp;
    use axum::http::Method;

    #[tokio::test]
    async fn keys_that_could_not_be_loaded_are_not_used_and_are_tried_again() {
        let t = TestApp::new().await;
        let get = async |path: &str| t.ask("192.0.2.1", Method::GET, path, &[], "").await.status().as_u16();
        t.app.database_reached.store(true, Ordering::Relaxed);
        *t.app.keys.write().await = a_set(1, &[("active", Some(1000)), ("standby", Some(1000))]);
        t.app.refresh_keys(1).await.expect("nothing to do");
        assert_eq!(t.reached(), 0, "the set at hand is the one asked for");
        assert!(t.app.keys.read().await.signer(2000, 60).is_ok());
        assert_eq!((get("/.well-known/jwks.json").await, get("/readyz").await), (200, 200));

        // The keys changed, one may have been revoked, and the database fails.
        t.app.refresh_keys(2).await.expect("the load is tried again later");
        assert_eq!(t.reached(), 1);
        assert!(t.app.keys.read().await.signer(2000, 60).is_err(), "the old key signs no more");
        assert_eq!((get("/.well-known/jwks.json").await, get("/readyz").await), (503, 503));

        // Five seconds later, with the counter still at 2.
        t.app.refresh_keys(2).await.expect("the load is tried again later");
        assert_eq!(t.reached(), 2, "tried again");

        // Loaded, but the publication could not be recorded: unfinished too.
        *t.app.keys.write().await = a_set(2, &[("active", None), ("standby", None)]);
        t.app.refresh_keys(2).await.expect("the load is tried again later");
        assert_eq!(t.reached(), 3, "tried again");
    }

    #[tokio::test]
    async fn without_a_directory_the_senders_keep_to_their_timers() {
        let mut app = TestApp::new().await.app;
        let woken = |app: &App| {
            let due = app.due.subscribe();
            app.wake();
            due.has_changed().expect("the sender is there")
        };
        assert!(woken(&app));
        Arc::get_mut(&mut app).expect("nobody else has it").cfg.directory = None;
        assert!(!woken(&app));
    }

    #[test]
    fn times_are_rfc_3339_in_utc_to_the_second() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_798_053_746), "2026-12-23T19:22:26Z");
        assert_eq!(rfc3339(1_835_395_200), "2028-02-29T00:00:00Z");
    }
}
