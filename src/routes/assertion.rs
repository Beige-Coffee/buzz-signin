//! Relay assertion (DESIGN.md 6.4), checks in the order the design gives.

use crate::api::{self, ApiError, ApiResult, Auth};
use crate::app::{cutoff_check, end_lapsed_sessions, hash, lock_account, record_issue, use_proof, AppState};
use crate::config::relay_audience;
use crate::routes::session::live_session;
use crate::signing::sign_jws;
use axum::extract::{Request, State};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionBody {
    pub relay_url: String,
    pub nostr_pubkey: String,
}

pub async fn issue(State(app): State<AppState>, req: Request) -> ApiResult {
    let (parts, body) = req.into_parts();
    let h = &parts.headers;
    let auth = api::authorization(h);
    // 1. Neither header: session_required.
    if matches!(auth, Auth::Missing) && !api::has(h, "dpop") {
        return Err(ApiError::new(401, "session_required"));
    }
    // 2. Header rules.
    if api::has(h, "dpop") || matches!(auth, Auth::DPoP) {
        return Err(ApiError::new(401, "invalid_dpop_proof"));
    }
    let Auth::Bearer(token) = auth else { return Err(ApiError::bad()) };
    let proof_header = api::values(h, "nostr-authorization");
    if proof_header.len() != 1 || !api::content_type_is(h, "application/json") || api::has(h, "content-encoding") {
        return Err(ApiError::bad());
    }
    let proof_header = proof_header[0].to_str().map_err(|_| ApiError::new(403, "invalid_proof"))?.to_string();
    // 3. Size.
    let bytes = api::body(h, body, 4096).await?;
    // 4. Session.
    let now = crate::db::now(&app.pool).await?;
    let session = live_session(&app, &token, now).await?;
    // 5. Body.
    let b: AssertionBody = api::strict_json(&bytes)?;
    if !api::is_hex64(&b.nostr_pubkey) {
        return Err(ApiError::bad());
    }
    // 6. Relay, compared as an exact string.
    if app.cfg.relay(&b.relay_url).is_none() {
        return Err(ApiError::new(403, "authorization_denied"));
    }
    // 7. The proof.
    let url = app.cfg.endpoint("/v1/identity/assertions");
    let proof = crate::nostr::verify_nip98(&proof_header, &url, &bytes, &b.nostr_pubkey, now)
        .map_err(|_| ApiError::new(403, "invalid_proof"))?;
    // 8. The provider check.
    let acct = crate::app::account(&app.pool, session.account_id).await?.ok_or_else(|| ApiError::new(401, "session_expired"))?;
    crate::checker::ensure_current(&app, &acct, ApiError::new(401, "session_expired")).await?;
    // 9. One transaction under the account's lock.
    let mut tx = app.pool.begin().await?;
    let acct = lock_account(&mut tx, session.account_id).await?.ok_or_else(|| ApiError::new(401, "session_expired"))?;
    let still: Option<(i64, i64, i64)> =
        sqlx::query_as("select auth_counter, expires_at, created_at from sessions where session_hash = $1")
            .bind(hash(&token))
            .fetch_optional(&mut *tx)
            .await?;
    let Some((counter, expires_at, created_at)) = still else { return Err(ApiError::new(401, "session_expired")) };
    if acct.status != "active" || counter != acct.auth_counter {
        return Err(ApiError::new(401, "session_expired"));
    }
    let now = crate::db::now(&mut *tx).await?;
    if now >= expires_at || (acct.nostr_pubkey.is_none() && now >= created_at + app.cfg.unlinked_session_seconds) {
        return Err(ApiError::new(401, "session_expired"));
    }
    cutoff_check(now, acct.cutoff)?;
    let (kid, key) = app.signer(&mut tx, now).await?;
    if proof.has_nonce && !use_proof(&mut tx, "assertion", &proof.event_id, now).await? {
        return Err(ApiError::new(403, "invalid_proof"));
    }
    match &acct.nostr_pubkey {
        Some(k) if k == &b.nostr_pubkey => {}
        Some(_) => return Err(ApiError::new(403, "binding_mismatch")),
        None => {
            let known: bool = sqlx::query_scalar("select exists (select 1 from key_roles where pubkey = $1)")
                .bind(&b.nostr_pubkey)
                .fetch_one(&mut *tx)
                .await?;
            if known {
                return Err(ApiError::new(403, "binding_mismatch"));
            }
            sqlx::query("insert into key_roles (pubkey, role, account_id, created_at) values ($1, 'person', $2, $3)")
                .bind(&b.nostr_pubkey)
                .bind(acct.id)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(|_| ApiError::new(403, "binding_mismatch"))?;
            sqlx::query("update accounts set nostr_pubkey = $2 where id = $1")
                .bind(acct.id)
                .bind(&b.nostr_pubkey)
                .execute(&mut *tx)
                .await?;
            crate::db::audit(&mut *tx, Some(acct.id), "key-link", json!({ "pubkey": b.nostr_pubkey })).await?;
            end_lapsed_sessions(&mut tx, acct.id, now, app.cfg.unlinked_session_seconds, &hash(&token)).await?;
            // Listed as active: the new key goes on the member lists.
            crate::directory::settle_account(&mut tx, &app.cfg, acct.id, &[]).await?;
        }
    }
    let exp = (now + app.cfg.assertion_lifetime_seconds).min(expires_at);
    record_issue(&mut tx, acct.id, now, exp).await?;
    tx.commit().await?;
    app.wake();
    // The app connects as soon as it has its assertion, so its person is put
    // on that relay's member list first (DESIGN.md section 19).
    crate::members::before_assertion(&app, &b.relay_url, &b.nostr_pubkey).await;
    if app.cfg.directory.is_some() {
        // That can take seconds, in which the person may have left.
        live_session(&app, &token, crate::db::now(&app.pool).await?).await?;
    }
    // 10. Signed after the commit.
    let claims = json!({
        "iss": app.cfg.public_url,
        "sub": acct.id.to_string(),
        "aud": relay_audience(&b.relay_url),
        "iat": now,
        "exp": exp,
        "nostr_pubkey": b.nostr_pubkey,
    });
    let jws = sign_jws("nip-fi+jwt", &kid, &key, &claims);
    tracing::info!(account = %acct.id, relay = b.relay_url, exp, "assertion issued");
    api::ok(json!({ "assertion": jws, "nostr_pubkey": b.nostr_pubkey, "expires_at": exp }))
}
