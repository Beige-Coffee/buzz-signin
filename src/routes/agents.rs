//! Agents (DESIGN.md 6.5 to 6.7): grant, assertion and revocation.

use crate::api::{self, ApiError, ApiResult, Auth};
use crate::app::{cutoff_check, hash, lock_account, random_token, record_issue, use_proof, AppState, GRANT_PREFIX};
use crate::config::relay_audience;
use crate::limits::Class;
use crate::revoke::{revoke_agent_locked, AgentRevoke};
use crate::routes::assertion::AssertionBody;
use crate::routes::session::{live_session, session_token};
use crate::routes::OutOfFailures;
use crate::signing::sign_jws;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use serde_json::json;
use uuid::Uuid;

const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const SUBJECT_TYPE: &str = "urn:nostr:params:oauth:token-type:nip-fa-session";
const GRANT_TOKEN_TYPE: &str = "urn:nostr:params:oauth:token-type:nip-fi-agent-grant";

pub async fn grant(State(app): State<AppState>, req: Request) -> ApiResult {
    let (parts, body) = req.into_parts();
    let h = &parts.headers;
    if api::has(h, "authorization") || api::has(h, "cookie") {
        return Err(ApiError::bad());
    }
    if api::has(h, "dpop") {
        return Err(ApiError::new(401, "invalid_dpop_proof"));
    }
    let proof_header = api::values(h, "nostr-authorization");
    if proof_header.len() != 1 || !api::content_type_is(h, "application/x-www-form-urlencoded") || api::has(h, "content-encoding")
    {
        return Err(ApiError::bad());
    }
    let proof_header = proof_header[0].to_str().map_err(|_| ApiError::bad())?.to_string();
    let bytes = api::body(h, body, 8192).await?;
    let f = api::form(
        &bytes,
        &["grant_type", "subject_token", "subject_token_type", "requested_token_type", "agent_pubkey", "owner_attestation"],
        true,
    )?;
    if f["grant_type"] != GRANT_TYPE || f["subject_token_type"] != SUBJECT_TYPE || f["requested_token_type"] != GRANT_TOKEN_TYPE {
        return Err(ApiError::bad());
    }
    let agent = f["agent_pubkey"].clone();
    if !api::is_hex64(&agent) {
        return Err(ApiError::bad());
    }
    if !app.cfg.agents_enabled {
        return Err(ApiError::new(403, "agent_unsupported"));
    }
    // Counted per session (DESIGN.md section 14), before any database work.
    if let Some(wait) = app.limits.take(Class::Session, crate::limits::secret_key(&f["subject_token"])) {
        app.limits.note_refused(Class::Session);
        return Err(ApiError::limited(wait));
    }
    // From an address out of failed checks, only a session this server gave out.
    if let Some(&OutOfFailures(wait)) = parts.extensions.get() {
        if !app.recogniser.gave_out(&f["subject_token"]).await {
            app.limits.note_refused(Class::Failed);
            return Err(ApiError::limited(wait));
        }
    }
    // The proof comes before any database work, all but its time.
    let url = app.cfg.endpoint("/v1/nip-fi/agent-grant");
    let proof = crate::nostr::verify_nip98_but_time(&proof_header, &url, &bytes, &agent).map_err(|_| ApiError::bad())?;
    // From here on a refusal has cost a read. This route's answer to a proof
    // out of time and to a session that is not live is a 400, which is
    // counted as a failed credential all the same; database trouble stays a
    // 503.
    let failed = || ApiError { failed_credential: true, ..ApiError::bad() };
    let now = crate::db::now(&app.pool).await?;
    if !proof.in_time(now) {
        return Err(failed());
    }
    let session_token = f["subject_token"].clone();
    let session = live_session(&app, &session_token, now).await.map_err(|e| match e.status {
        StatusCode::UNAUTHORIZED => failed(),
        _ => e,
    })?;
    let owner = crate::app::account(&app.pool, session.account_id).await?.ok_or_else(ApiError::bad)?;
    crate::checker::ensure_current(&app, &owner, ApiError::bad()).await?;
    let mut tx = app.pool.begin().await?;
    let owner = lock_account(&mut tx, session.account_id).await?.ok_or_else(ApiError::bad)?;
    let still: Option<(i64, i64)> = sqlx::query_as("select auth_counter, expires_at from sessions where session_hash = $1")
        .bind(hash(&session_token))
        .fetch_optional(&mut *tx)
        .await?;
    let now = crate::db::now(&mut *tx).await?;
    match still {
        Some((counter, expires)) if counter == owner.auth_counter && now < expires && owner.status == "active" => {}
        _ => return Err(ApiError::bad()),
    }
    if !use_proof(&mut tx, "agent-grant", &proof.event_id, now).await? {
        return Err(ApiError::bad());
    }
    let owner_key =
        crate::nostr::verify_attestation(&f["owner_attestation"], &agent).map_err(|_| ApiError::new(400, "invalid_grant"))?;
    if owner.nostr_pubkey.as_deref() != Some(owner_key.as_str()) {
        return Err(ApiError::new(400, "invalid_grant"));
    }
    let role: Option<(String, Uuid, Option<i64>)> =
        sqlx::query_as("select role, account_id, retired_at from key_roles where pubkey = $1")
            .bind(&agent)
            .fetch_optional(&mut *tx)
            .await?;
    match &role {
        None => {
            let count: i64 = sqlx::query_scalar("select count(*) from agents where account_id = $1 and revoked_at is null")
                .bind(owner.id)
                .fetch_one(&mut *tx)
                .await?;
            if count >= app.cfg.max_agents_per_owner {
                return Err(ApiError::new(429, "rate_limited"));
            }
            sqlx::query("insert into key_roles (pubkey, role, account_id, created_at) values ($1, 'agent', $2, $3)")
                .bind(&agent)
                .bind(owner.id)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(|_| ApiError::new(400, "invalid_grant"))?;
            sqlx::query("insert into agents (agent_pubkey, account_id, owner_pubkey, created_at) values ($1, $2, $3, $4)")
                .bind(&agent)
                .bind(owner.id)
                .bind(&owner_key)
                .bind(now)
                .execute(&mut *tx)
                .await?;
        }
        Some((r, acct, retired)) if r == "agent" && *acct == owner.id && retired.is_none() => {
            let revoked: Option<Option<i64>> = sqlx::query_scalar("select revoked_at from agents where agent_pubkey = $1")
                .bind(&agent)
                .fetch_optional(&mut *tx)
                .await?;
            if !matches!(revoked, Some(None)) {
                return Err(ApiError::new(400, "invalid_grant"));
            }
        }
        _ => return Err(ApiError::new(400, "invalid_grant")),
    }
    sqlx::query("delete from agent_grants where agent_pubkey = $1").bind(&agent).execute(&mut *tx).await?;
    let token = random_token(GRANT_PREFIX);
    sqlx::query(
        "insert into agent_grants (grant_hash, agent_pubkey, auth_counter, last_used_at, final_expiry, created_at)
         values ($1, $2, $3, $4, $5, $4)",
    )
    .bind(hash(&token))
    .bind(&agent)
    .bind(owner.auth_counter)
    .bind(now)
    .bind(now + app.cfg.grant_max_seconds)
    .execute(&mut *tx)
    .await?;
    crate::db::audit(&mut *tx, Some(owner.id), "agent-grant", json!({ "agent": agent })).await?;
    tx.commit().await?;
    api::ok(json!({
        "access_token": token,
        "issued_token_type": GRANT_TOKEN_TYPE,
        "token_type": "N_A",
        "expires_in": app.cfg.grant_idle_seconds,
        "nostr_owner_pubkey": owner_key,
        "nip_fi_issuer": app.cfg.public_url,
    }))
}

async fn drop_grant(app: &AppState, grant_hash: &[u8]) {
    let _ = sqlx::query("delete from agent_grants where grant_hash = $1").bind(grant_hash).execute(&app.pool).await;
}

pub async fn assertion(State(app): State<AppState>, req: Request) -> ApiResult {
    let (parts, body) = req.into_parts();
    let h = &parts.headers;
    let token = match api::authorization(h) {
        Auth::Bearer(t) => t,
        Auth::Missing | Auth::Other => return Err(ApiError::new(401, "invalid_grant")),
        Auth::Repeated | Auth::DPoP => return Err(ApiError::bad()),
    };
    let proof_header = api::values(h, "nostr-authorization");
    if proof_header.len() != 1 || !api::content_type_is(h, "application/json") || api::has(h, "content-encoding") {
        return Err(ApiError::bad());
    }
    let proof_header = proof_header[0].to_str().map_err(|_| ApiError::new(403, "invalid_proof"))?.to_string();
    let bytes = api::body(h, body, 4096).await?;
    let b: AssertionBody = api::strict_json(&bytes)?;
    if !api::is_hex64(&b.nostr_pubkey) {
        return Err(ApiError::bad());
    }
    if !app.cfg.agents_enabled {
        return Err(ApiError::new(403, "agent_unsupported"));
    }
    let grant_hash = hash(&token);
    let row: Option<(String, i64, i64, i64, Uuid, String, Option<i64>)> = sqlx::query_as(
        "select g.agent_pubkey, g.auth_counter, g.last_used_at, g.final_expiry, a.account_id, a.owner_pubkey, a.revoked_at
         from agent_grants g join agents a on a.agent_pubkey = g.agent_pubkey where g.grant_hash = $1",
    )
    .bind(&grant_hash)
    .fetch_optional(&app.pool)
    .await?;
    let Some((agent, counter, last_used, final_expiry, owner_id, owner_key, revoked_at)) = row else {
        return Err(ApiError::new(401, "invalid_grant"));
    };
    if b.nostr_pubkey != agent {
        return Err(ApiError::bad());
    }
    if app.cfg.relay(&b.relay_url).is_none() {
        return Err(ApiError::new(403, "authorization_denied"));
    }
    let now = crate::db::now(&app.pool).await?;
    let url = app.cfg.endpoint("/v1/nip-fi/agent-assertion");
    let proof =
        crate::nostr::verify_nip98(&proof_header, &url, &bytes, &agent, now).map_err(|_| ApiError::new(403, "invalid_proof"))?;
    let owner = crate::app::account(&app.pool, owner_id).await?;
    let grant_dead = |o: &crate::app::Account, now: i64| {
        o.status != "active"
            || o.auth_counter != counter
            || revoked_at.is_some()
            || now >= final_expiry
            || now >= last_used + app.cfg.grant_idle_seconds
    };
    let Some(owner) = owner.filter(|o| !grant_dead(o, now)) else {
        drop_grant(&app, &grant_hash).await;
        return Err(ApiError::new(401, "invalid_grant"));
    };
    crate::checker::ensure_current(&app, &owner, ApiError::new(401, "invalid_grant")).await?;
    let mut tx = app.pool.begin().await?;
    let owner = lock_account(&mut tx, owner_id).await?.ok_or_else(|| ApiError::new(401, "invalid_grant"))?;
    let again: Option<(i64, i64, i64)> =
        sqlx::query_as("select auth_counter, last_used_at, final_expiry from agent_grants where grant_hash = $1 for update")
            .bind(&grant_hash)
            .fetch_optional(&mut *tx)
            .await?;
    let now = crate::db::now(&mut *tx).await?;
    let revoked: Option<i64> =
        sqlx::query_scalar("select revoked_at from agents where agent_pubkey = $1").bind(&agent).fetch_one(&mut *tx).await?;
    let live = again.filter(|&(c, lu, fe)| {
        c == owner.auth_counter
            && now < fe
            && now < lu + app.cfg.grant_idle_seconds
            && owner.status == "active"
            && revoked.is_none()
    });
    let Some((_, _, grant_ends)) = live else {
        drop(tx);
        drop_grant(&app, &grant_hash).await;
        return Err(ApiError::new(401, "invalid_grant"));
    };
    cutoff_check(now, owner.cutoff)?;
    let (kid, key) = app.signer(&mut tx, now).await?;
    if !use_proof(&mut tx, "agent-assertion", &proof.event_id, now).await? {
        return Err(ApiError::bad());
    }
    let exp = (now + app.cfg.assertion_lifetime_seconds).min(grant_ends);
    record_issue(&mut tx, owner.id, now, exp).await?;
    sqlx::query("update agent_grants set last_used_at = $2 where grant_hash = $1")
        .bind(&grant_hash)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let claims = json!({
        "iss": app.cfg.public_url,
        "sub": owner.id.to_string(),
        "aud": relay_audience(&b.relay_url),
        "iat": now,
        "exp": exp,
        "nostr_pubkey": agent,
        "nostr_owner_pubkey": owner_key,
    });
    let jws = sign_jws("nip-fi-agent+jwt", &kid, &key, &claims);
    tracing::info!(account = %owner.id, agent, exp, "agent assertion issued");
    api::ok(json!({ "assertion": jws, "nostr_pubkey": agent, "expires_at": exp }))
}

pub async fn revoke(State(app): State<AppState>, req: Request) -> ApiResult {
    let (parts, body) = req.into_parts();
    let h = &parts.headers;
    let token = session_token(h)?;
    if !api::content_type_is(h, "application/x-www-form-urlencoded") || api::has(h, "content-encoding") {
        return Err(ApiError::bad());
    }
    let bytes = api::body(h, body, 1024).await?;
    let f = api::form(&bytes, &["agent_pubkey"], true)?;
    let agent = f["agent_pubkey"].clone();
    if !api::is_hex64(&agent) {
        return Err(ApiError::bad());
    }
    let now = crate::db::now(&app.pool).await?;
    let session = live_session(&app, &token, now).await?;
    let mut tx = app.pool.begin().await?;
    let owner = lock_account(&mut tx, session.account_id).await?.ok_or_else(|| ApiError::new(401, "session_expired"))?;
    let still: Option<(i64, i64)> = sqlx::query_as("select auth_counter, expires_at from sessions where session_hash = $1")
        .bind(hash(&token))
        .fetch_optional(&mut *tx)
        .await?;
    let now = crate::db::now(&mut *tx).await?;
    match still {
        Some((c, e)) if c == owner.auth_counter && now < e && owner.status == "active" => {}
        _ => return Err(ApiError::new(401, "session_expired")),
    }
    match revoke_agent_locked(&mut tx, &app.cfg, &owner, &agent, "owner").await? {
        AgentRevoke::NotFound => Err(ApiError::new(404, "agent_not_found")),
        AgentRevoke::Revoked | AgentRevoke::AlreadyRevoked => {
            tx.commit().await?;
            api::ok(json!({ "revoked": true }))
        }
    }
}
