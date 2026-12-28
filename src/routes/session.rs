//! Code exchange (6.2), session check (6.3) and sign-out (6.9).

use crate::api::{self, ApiError, ApiResult, Auth};
use crate::app::{hash, lock_account, random_token, rfc3339, AppState, SESSION_PREFIX};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangeBody {
    code: String,
    handoff_secret: String,
}

pub async fn exchange(State(app): State<AppState>, req: Request) -> ApiResult {
    let (parts, body) = req.into_parts();
    let h = &parts.headers;
    if api::has(h, "dpop") || matches!(api::authorization(h), Auth::DPoP) {
        return Err(ApiError::new(400, "invalid_dpop_proof"));
    }
    if !api::content_type_is(h, "application/json") || api::has(h, "content-encoding") {
        return Err(ApiError::bad());
    }
    let bytes = api::body(h, body, 4096).await?;
    let b: ExchangeBody = api::strict_json(&bytes)?;
    let code_hash = hash(&b.code);
    let owner: Option<Uuid> = sqlx::query_scalar("select account_id from login_codes where code_hash = $1")
        .bind(&code_hash)
        .fetch_optional(&app.pool)
        .await?;
    let Some(account_id) = owner else { return Err(ApiError::new(400, "invalid_grant")) };
    let mut tx = app.pool.begin().await?;
    let Some(acct) = lock_account(&mut tx, account_id).await? else { return Err(ApiError::new(400, "invalid_grant")) };
    let now = crate::db::now(&mut *tx).await?;
    let used: Option<(i64, Vec<u8>, i64)> = sqlx::query_as(
        "update login_codes set used_at = $2 where code_hash = $1 and used_at is null
         returning auth_counter, challenge, expires_at",
    )
    .bind(&code_hash)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((counter, challenge, expires_at)) = used else {
        tx.commit().await?;
        return Err(ApiError::new(400, "invalid_grant"));
    };
    let secret_hash = Sha256::digest(b.handoff_secret.as_bytes());
    let secret_ok: bool = secret_hash.as_slice().ct_eq(&challenge).into();
    if !secret_ok || now >= expires_at || acct.status != "active" || acct.auth_counter != counter {
        tx.commit().await?;
        return Err(ApiError::new(400, "invalid_grant"));
    }
    let mut expires = now + app.cfg.session_lifetime_seconds;
    if !acct.has_refresh {
        expires = expires.min(now + 86400);
    }
    let token = random_token(SESSION_PREFIX);
    sqlx::query(
        "insert into sessions (session_hash, account_id, auth_counter, expires_at, email, created_at)
         values ($1, $2, $3, $4, $5, $6)",
    )
    .bind(hash(&token))
    .bind(acct.id)
    .bind(counter)
    .bind(expires)
    .bind(&acct.email)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    crate::db::audit(&mut *tx, Some(acct.id), "session", json!({ "expires_at": expires })).await?;
    tx.commit().await?;
    let mut out = json!({ "session_token": token, "expires_at": rfc3339(expires) });
    if let Some(e) = &acct.email {
        out["email"] = json!(e);
    }
    api::ok(out)
}

/// The session as the session check judges it (6.3).
pub fn session_token(h: &HeaderMap) -> Result<String, ApiError> {
    if api::has(h, "dpop") {
        return Err(ApiError::new(401, "invalid_dpop_proof"));
    }
    match api::authorization(h) {
        Auth::Bearer(t) => Ok(t),
        Auth::DPoP => Err(ApiError::new(401, "invalid_dpop_proof")),
        _ => Err(ApiError::new(401, "session_required")),
    }
}

#[derive(sqlx::FromRow, Clone)]
pub struct Live {
    pub account_id: Uuid,
    pub expires_at: i64,
    pub email: Option<String>,
}

/// Finds a live session: 401 `session_required` when unknown, 401
/// `session_expired` when ended, revoked, or unlinked past its window.
pub async fn live_session(app: &AppState, token: &str, now: i64) -> Result<Live, ApiError> {
    let row: Option<(Uuid, i64, i64, Option<String>, i64, String, i64, Option<String>)> = sqlx::query_as(
        "select s.account_id, s.auth_counter, s.expires_at, s.email, s.created_at, a.status, a.auth_counter, a.nostr_pubkey
         from sessions s join accounts a on a.id = s.account_id where s.session_hash = $1",
    )
    .bind(hash(token))
    .fetch_optional(&app.pool)
    .await?;
    let Some((account_id, counter, expires_at, email, created_at, status, acct_counter, key)) = row else {
        return Err(ApiError::new(401, "session_required"));
    };
    if now >= expires_at || status != "active" || counter != acct_counter {
        return Err(ApiError::new(401, "session_expired"));
    }
    if key.is_none() && now >= created_at + app.cfg.unlinked_session_seconds {
        return Err(ApiError::new(401, "session_expired"));
    }
    Ok(Live { account_id, expires_at, email })
}

pub async fn check(State(app): State<AppState>, req: Request) -> ApiResult {
    let token = session_token(req.headers())?;
    let now = crate::db::now(&app.pool).await?;
    let s = live_session(&app, &token, now).await?;
    api::ok(json!({ "expires_at": rfc3339(s.expires_at), "email": s.email, "profile_projection": null }))
}

/// The sessions a sign-out names. Only a token in the form this server
/// gives out reaches the database.
pub fn to_end(app: &AppState, h: &HeaderMap) -> Vec<String> {
    let mut tokens = vec![];
    if let Auth::Bearer(t) = api::authorization(h) {
        tokens.push(t);
    }
    if app.cfg.accept_app_signout_header {
        if let Some(t) = api::single(h, "x-bb-session-credential") {
            tokens.push(t.trim().to_string());
        }
    }
    tokens.dedup();
    tokens.retain(|t| t.starts_with(SESSION_PREFIX));
    tokens
}

pub async fn logout(State(app): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let h = &parts.headers;
    if let Err(e) = api::body(h, body, 1024).await {
        return e.into_response();
    }
    let mut unknown = false;
    for t in to_end(&app, h) {
        let ended = sqlx::query_scalar("delete from sessions where session_hash = $1 returning account_id")
            .bind(hash(&t))
            .fetch_optional(&app.pool)
            .await;
        match ended {
            Ok(Some(id)) => {
                let _ = crate::db::audit(&app.pool, Some(id), "logout", json!({})).await;
            }
            Ok(None) => unknown = true,
            Err(_) => {}
        }
    }
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::NO_CONTENT;
    if unknown {
        // The caller is told nothing, and the address pays for the read.
        r.extensions_mut().insert(api::FailedCredential);
    }
    r
}
