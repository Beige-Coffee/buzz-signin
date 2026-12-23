//! Telling the relay (DESIGN.md section 10): each queued command is claimed
//! for 60 seconds, signed afresh for every send, and resent every minute
//! until the relay has answered 200 at its recorded `until` and that time
//! has passed. The relay's own 400 starts the lowered-`until` steps.

use crate::app::App;
use crate::config::{relay_audience, relay_authority};
use crate::signing::sign_jws;
use anyhow::Result;
use rand::RngCore;
use serde_json::json;

pub struct Sent {
    pub status: u16,
    pub relay_400: bool,
    pub iat: i64,
}

/// Signs and posts one disconnect command.
pub async fn send(app: &App, relay_url: &str, target: &str, until: i64, revoke_through: Option<i64>) -> Result<Option<Sent>> {
    let (Some(relay), Some(http)) = (app.cfg.relay(relay_url), app.relay_http.get(relay_url)) else {
        anyhow::bail!("relay {relay_url} is not configured");
    };
    let mut tx = app.pool.begin().await?;
    let iat = crate::db::now(&mut *tx).await?;
    let signer = app.signer(&mut tx, iat).await;
    tx.commit().await?;
    if app.refusing() {
        anyhow::bail!("the database is not the one recorded");
    }
    let Ok((kid, key)) = signer else { return Ok(None) };
    let mut jti = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut jti);
    let mut claims = json!({
        "iss": app.cfg.public_url,
        "sub": app.cfg.principal,
        "aud": relay_audience(relay_url),
        "iat": iat,
        "exp": iat + 60,
        "jti": hex::encode(jti),
        "method": "POST",
        "path": "/api/nip-fi/disconnect",
        "cmd": "disconnect",
        "target_pubkey": target,
        "until": until,
    });
    if let Some(t) = revoke_through {
        claims["revoke_through"] = json!(t);
    }
    let token = sign_jws("nip-fi-command+jwt", &kid, &key, &claims);
    let base = relay.command_url.clone().unwrap_or_else(|| relay_audience(relay_url));
    let url = format!("{}/api/nip-fi/disconnect", base.trim_end_matches('/'));
    crate::net::check_url(&url, crate::net::Policy::Relay)?;
    let resp = http
        .post(&url)
        .header("host", relay_authority(relay_url))
        .header("content-type", "application/json")
        .header("nostr-federated-identity", format!("Bearer {token}"))
        .body(json!({ "pubkey": target }).to_string())
        .send()
        .await;
    let resp = match resp {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(relay = relay_url, error = %e, "disconnect command not delivered");
            return Ok(Some(Sent { status: 0, relay_400: false, iat }));
        }
    };
    let status = resp.status().as_u16();
    let plain = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("text/plain"))
        .unwrap_or(false);
    let body = crate::net::read_limited(resp, 4096).await.unwrap_or_default();
    let relay_400 = status == 400 && plain && body == b"bad request\n";
    Ok(Some(Sent { status, relay_400, iat }))
}

/// The most commands one round sends.
const ROUND: i64 = 20;

#[derive(sqlx::FromRow)]
struct Due {
    id: i64,
    next_attempt_at: i64,
    target_pubkey: String,
    until_at: i64,
    revoke_through: Option<i64>,
}

/// Gives back commands this round claimed and did not send.
async fn give_back(app: &App, rows: &[Due], why: Option<&str>) -> Result<()> {
    let ids: Vec<i64> = rows.iter().map(|r| r.id).collect();
    sqlx::query("update relay_commands set claimed_until = null, last_result = coalesce($2, last_result) where id = any($1)")
        .bind(ids)
        .bind(why)
        .execute(&app.pool)
        .await?;
    Ok(())
}

/// One round for one relay, over its commands that are due: those it has not
/// yet accepted, and the minute's re-sends of those it has. A new command
/// is due from the start, so it goes before any that has been tried, and the
/// others go in the order they fell due. So a new revoke waits neither
/// behind the re-sends of a `recover` that named many people nor behind
/// commands the relay keeps refusing, and none of those holds up the rest.
///
/// Every relay has rounds of its own, on a timer of its own (`main.rs`), so
/// one that does not answer holds up no other. Such a relay's round ends at
/// the first send, and the next tick tries the next command. Returns whether
/// another round should follow at once: this one was full, and the relay
/// accepted something in it. A command that has been tried is not due again
/// for a minute, so that goes on only until all have had their turn.
pub async fn round(app: &App, relay_url: &str) -> Result<bool> {
    let now = crate::db::now(&app.pool).await?;
    let mut rows: Vec<Due> = sqlx::query_as(
        "update relay_commands set claimed_until = $1 + 60 where id in (
            select id from relay_commands
            where relay_url = $2 and next_attempt_at <= $1 and (claimed_until is null or claimed_until < $1)
              and (delivered_at is null or until_at > $1)
            order by next_attempt_at, id limit $3 for update skip locked)
         returning id, next_attempt_at, target_pubkey, until_at, revoke_through",
    )
    .bind(now)
    .bind(relay_url)
    .bind(ROUND)
    .fetch_all(&app.pool)
    .await?;
    rows.sort_by_key(|r| (r.next_attempt_at, r.id));
    let mut any_accepted = false;
    for (i, row) in rows.iter().enumerate() {
        let (id, target, until, through) = (row.id, &row.target_pubkey, row.until_at, row.revoke_through);
        let lifetime = app.cfg.assertion_lifetime_seconds;
        let mut result;
        let first = send(app, relay_url, target, until, through).await?;
        let Some(first) = first else {
            // No key may sign yet: try again at the next tick.
            give_back(app, &rows[i..], Some("waiting for a signing key")).await?;
            return Ok(false);
        };
        let mut delivered = first.status == 200;
        result = format!("{}", first.status);
        if first.relay_400 && until > first.iat {
            // Step 2: until = issue time plus the lifetime, or the recorded until.
            let mut accepted = false;
            if until > first.iat + lifetime {
                if let Some(s) = send(app, relay_url, target, until.min(first.iat + lifetime), through).await? {
                    accepted = s.status == 200;
                    result = format!("400, then {} at lifetime", s.status);
                }
            }
            // Step 3: three minutes.
            if !accepted && until > first.iat + 180 {
                if let Some(s) = send(app, relay_url, target, first.iat + 180, through).await? {
                    accepted = s.status == 200;
                    result = format!("{result}, then {} at 3 minutes", s.status);
                }
            }
            // Step 4: a time long past, which closes connections and blocks nothing.
            if !accepted {
                if let Some(s) = send(app, relay_url, target, 0, through).await? {
                    result = format!("{result}, then {} at 0", s.status);
                }
            }
            delivered = false;
        }
        let now = crate::db::now(&app.pool).await?;
        sqlx::query(
            "update relay_commands set claimed_until = null, attempts = attempts + 1, last_result = $2,
             last_sent_at = $3, next_attempt_at = $3 + 60,
             delivered_at = case when $4 then coalesce(delivered_at, $3) else delivered_at end
             where id = $1",
        )
        .bind(id)
        .bind(&result)
        .bind(now)
        .bind(delivered)
        .execute(&app.pool)
        .await?;
        tracing::info!(command = id, relay = relay_url, target, until, result, "disconnect command sent");
        any_accepted |= delivered;
        // No answer, or one that asks for fewer requests: enough for now.
        if first.status == 0 || first.status == 429 {
            give_back(app, &rows[i + 1..], None).await?;
            return Ok(false);
        }
    }
    Ok(any_accepted && rows.len() as i64 == ROUND)
}
