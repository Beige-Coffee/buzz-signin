//! Checking with the provider (DESIGN.md section 10): one process at a time
//! per account, by a 60-second lease; no transaction open during the call;
//! a refused token or claims that fail the rules revoke. A refusal soon
//! after the person's own sign-in, while its sign-in mark is set, is held
//! until the mark's hold ends instead, and a token the sign-in brings
//! settles it.

use crate::api::ApiError;
use crate::app::{Account, App, AppState};
use crate::oidc::Refresh;
use crate::revoke::{self, Kind};
use crate::seal::Purpose;
use anyhow::Result;
use serde_json::json;
use sqlx::{Executor, Postgres, Transaction};
use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use uuid::Uuid;

/// No more than this many provider checks run at once in a process
/// (DESIGN.md section 14). The design fixes no number: 8 is half the pool, and a
/// check holds a connection only for its short queries.
pub const CHECKS_AT_ONCE: usize = 8;
static TURNS: Semaphore = Semaphore::const_new(CHECKS_AT_ONCE);

/// The accounts with a check waiting for its turn or running in this
/// process, so that requests for one account share one check
/// (DESIGN.md section 10) and a check waiting for its turn is not queued twice.
static PENDING: LazyLock<Mutex<HashSet<Uuid>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

struct Pending(Uuid);

impl Drop for Pending {
    fn drop(&mut self) {
        PENDING.lock().expect("pending").remove(&self.0);
    }
}

/// The lease's length (section 10, step 1).
const LEASE: Duration = Duration::from_secs(60);

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Current,
    Revoked,
    Unavailable,
    Busy,
    NoToken,
    /// Refused while a sign-in mark's hold lasts: the token is deleted and
    /// the refusal held until the hold ends.
    Held,
    /// An answer about a token no longer stored, after the lease passed on,
    /// or claims older than the ones a sign-in judged: nothing was applied.
    Dropped,
}

/// Who asks for a check: the sign-in's own presentation of the stored token
/// (DESIGN.md 6.1, step 5), or anything else (the timer, a request).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum By {
    SignIn,
    Other,
}

/// A hold ends this long after the sign-in's login attempt began: the
/// attempt's 10 minutes (6.1) and one more.
pub const HOLD_SECONDS: i64 = 660;
/// An account with a stored token and a sign-in mark whose hold has not
/// ended is due for a check this long after the mark, which leaves the
/// sign-in time to finish.
pub const MARK_CHECK_AFTER: i64 = 10;
/// The timer looks this often, in seconds, for held refusals whose deadline
/// has passed.
pub const HELD_EVERY: u64 = 10;

/// The deadline a refusal is held to: the hold's end, while a sign-in mark
/// is set and its hold has not ended. None: the refusal revokes at once.
fn held_until(mark: Option<Uuid>, hold_until: Option<i64>, now: i64) -> Option<i64> {
    match (mark, hold_until) {
        (Some(_), Some(end)) if now < end => Some(end),
        _ => None,
    }
}

/// Whether claims that fail the rules revoke. They do whether the mark is
/// set or not, except at the sign-in's own check, whose person was judged
/// on fresh claims a moment earlier, and at a check that claimed the
/// account before the current mark was set: its claims may be older than
/// the sign-in's, so they are dropped and the mark stays set.
fn rules_failure_revokes(by: By, mark_at_claim: Option<Uuid>, mark_now: Option<Uuid>) -> bool {
    if by == By::SignIn {
        return false;
    }
    match mark_now {
        None => true,
        Some(m) => mark_at_claim == Some(m),
    }
}

/// What the row says under its lock, before a check's answer is applied.
#[derive(sqlx::FromRow)]
struct Locked {
    lease_owner: Option<Uuid>,
    token_count: i64,
    signin_mark: Option<Uuid>,
    signin_hold_until: Option<i64>,
}

impl Locked {
    /// Whether this process still holds the lease and the token it asked
    /// about is still the stored one (section 10).
    fn ours(&self, app: &App, count: i64) -> bool {
        self.lease_owner == Some(app.instance) && self.token_count == count
    }
}

async fn locked_state(tx: &mut Transaction<'_, Postgres>, id: Uuid) -> Result<Option<Locked>> {
    Ok(sqlx::query_as("select lease_owner, token_count, signin_mark, signin_hold_until from accounts where id = $1 for update")
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?)
}

async fn release(app: &App, id: Uuid, extra: &str) -> Result<()> {
    sqlx::query(&format!(
        "update accounts set lease_owner = null, lease_until = null {extra} where id = $1 and lease_owner = $2"
    ))
    .bind(id)
    .bind(app.instance)
    .execute(&app.pool)
    .await?;
    Ok(())
}

/// Ends a check that could not be made, whatever stopped it. The time is
/// kept on the account, so nothing asks again for a minute (DESIGN.md section 10).
async fn not_made(app: &App, id: Uuid) -> Result<Outcome> {
    let now = crate::db::now(&app.pool).await?;
    release(app, id, &format!(", unavailable_at = {now}")).await?;
    Ok(Outcome::Unavailable)
}

/// Step 3's write of a new refresh token, which is not under the pool's
/// few-second wait (DESIGN.md section 14): it keeps trying until the lease ends,
/// since the provider may already have retired the token it replaces.
/// Returns the rows written: 0 when the lease or the count has moved.
async fn store_token(app: &App, id: Uuid, sealed: &[u8], count: i64, lease_ends: Instant) -> Result<u64> {
    loop {
        let r = sqlx::query(
            "update accounts set refresh_sealed = $3, token_count = token_count + 1
             where id = $1 and lease_owner = $2 and token_count = $4",
        )
        .bind(id)
        .bind(app.instance)
        .bind(sealed)
        .bind(count)
        .execute(&app.pool)
        .await;
        match r {
            Ok(done) => return Ok(done.rows_affected()),
            Err(e) if Instant::now() + Duration::from_secs(1) < lease_ends => {
                tracing::warn!(account = %id, error = %e, "storing the new refresh token failed; trying again inside the lease");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(e) => {
                tracing::error!(account = %id, error = %e, "the new refresh token could not be stored before the lease ended");
                return Err(e.into());
            }
        }
    }
}

/// Gives the lease back inside `tx` if it is still this process's.
async fn release_in(tx: &mut Transaction<'_, Postgres>, app: &App, id: Uuid) -> Result<()> {
    sqlx::query("update accounts set lease_owner = null, lease_until = null where id = $1 and lease_owner = $2")
        .bind(id)
        .bind(app.instance)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn check(app: &App, id: Uuid) -> Result<Outcome> {
    check_by(app, id, By::Other).await
}

pub async fn check_by(app: &App, id: Uuid, by: By) -> Result<Outcome> {
    if !PENDING.lock().expect("pending").insert(id) {
        return Ok(Outcome::Busy);
    }
    let _pending = Pending(id);
    // A check waits for its turn before it claims the lease, so the wait
    // takes nothing from the lease's 60 seconds (DESIGN.md section 14).
    let _turn = TURNS.acquire().await?;
    // Taken before the database clock is read, so this process's end of
    // the lease is never later than the one it records.
    let lease_ends = Instant::now() + LEASE;
    let now = crate::db::now(&app.pool).await?;
    let claimed: Option<(i64, Option<Vec<u8>>, Option<String>, String, Option<i64>, Option<Uuid>)> = sqlx::query_as(
        "update accounts set lease_owner = $2, lease_until = $3
         where id = $1 and status = 'active' and (lease_until is null or lease_until < $4)
         returning token_count, refresh_sealed, refresh_client_id, provider_subject, unavailable_at, signin_mark",
    )
    .bind(id)
    .bind(app.instance)
    .bind(now + LEASE.as_secs() as i64)
    .bind(now)
    .fetch_optional(&app.pool)
    .await?;
    let Some((count, sealed, client, subject, unavailable_at, mark)) = claimed else { return Ok(Outcome::Busy) };
    // Nothing read from a database other than the recorded one goes to the
    // provider (DESIGN.md section 14).
    if app.refusing() {
        return Ok(Outcome::Unavailable);
    }
    if unavailable_at.map(|t| t > now - 60).unwrap_or(false) {
        release(app, id, "").await?;
        return Ok(Outcome::Unavailable);
    }
    let Some(sealed) = sealed else {
        release(app, id, "").await?;
        return Ok(Outcome::NoToken);
    };
    if client.as_deref() != Some(app.cfg.oidc.client_id.as_str()) {
        // Never present a token issued to another client: delete it.
        release(app, id, ", refresh_sealed = null, refresh_client_id = null, token_count = token_count + 1").await?;
        return Ok(Outcome::NoToken);
    }
    let token = match app.sealer.open(Purpose::Refresh, &["accounts", &id.to_string()], &sealed) {
        Ok(t) => String::from_utf8_lossy(&t).to_string(),
        Err(e) => {
            tracing::warn!(account = %id, error = %e, "refresh token does not open");
            return not_made(app, id).await;
        }
    };
    let mut answer = app.provider.refresh(&token).await;
    if let Refresh::NoAnswer { timed_out, .. } = &answer {
        // A lost answer: present the same token once more inside the lease.
        if *timed_out {
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        answer = app.provider.refresh(&token).await;
    }
    let mut count = count;
    match answer {
        Refresh::Refused(why) => {
            tracing::info!(account = %id, why, "provider refused the refresh token");
            refused(app, id, count).await
        }
        Refresh::Unavailable(why) | Refresh::NoAnswer { detail: why, .. } => {
            tracing::warn!(account = %id, why, "provider unavailable");
            not_made(app, id).await
        }
        Refresh::Ok(tokens) => {
            if let Some(new) = &tokens.refresh_token {
                if new != &token {
                    let sealed = app.sealer.seal(Purpose::Refresh, &["accounts", &id.to_string()], new.as_bytes());
                    let n = store_token(app, id, &sealed, count, lease_ends).await?;
                    if n == 0 {
                        release(app, id, "").await?;
                        return Ok(Outcome::Busy);
                    }
                    count += 1;
                }
            }
            let claims = match &tokens.id_token {
                Some(t) => match app.provider.validate_id_token(t, None, Some(&subject)).await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!(account = %id, error = %e, "refreshed ID token failed validation");
                        return not_made(app, id).await;
                    }
                },
                None => match tokens.access_token.as_deref() {
                    Some(at) => match app.provider.userinfo(at, &subject).await {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::warn!(account = %id, error = %e, "the refresh brought no ID token, and UserInfo gave no claims");
                            return not_made(app, id).await;
                        }
                    },
                    None => {
                        tracing::warn!(account = %id, "the refresh brought neither an ID token nor an access token");
                        return not_made(app, id).await;
                    }
                },
            };
            let claims = match app.provider.complete_claims(&app.cfg.access.rules, claims, tokens.access_token.as_deref()).await {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(account = %id, error = %format!("{e:#}"), "provider unavailable");
                    return not_made(app, id).await;
                }
            };
            if let Err(why) = crate::rules::judge(&app.cfg.oidc, &app.cfg.access.rules, &claims) {
                tracing::info!(account = %id, why, "fresh claims fail the rules");
                return rules_failed(app, id, count, by, mark).await;
            }
            let kept = crate::rules::kept(&app.cfg.access.rules, &claims);
            let now = crate::db::now(&app.pool).await?;
            // The token is accepted: the mark is cleared if this check
            // claimed the account after it was set (section 10).
            let n = sqlx::query(
                "update accounts set last_check_at = $3, last_check_claims = $4, unavailable_at = null,
                 lease_owner = null, lease_until = null, last_check_rules = $6,
                 signin_mark_at = case when signin_mark = $7 then null else signin_mark_at end,
                 signin_hold_until = case when signin_mark = $7 then null else signin_hold_until end,
                 signin_mark = case when signin_mark = $7 then null else signin_mark end
                 where id = $1 and lease_owner = $2 and token_count = $5",
            )
            .bind(id)
            .bind(app.instance)
            .bind(now)
            .bind(kept)
            .bind(count)
            .bind(&app.rules_fingerprint)
            .bind(mark)
            .execute(&app.pool)
            .await?
            .rows_affected();
            if n == 0 {
                release(app, id, "").await?;
                return Ok(Outcome::Busy);
            }
            crate::db::audit(
                &app.pool,
                Some(id),
                "provider-check",
                json!({ "result": "current", "rules": app.rules_fingerprint }),
            )
            .await?;
            Ok(Outcome::Current)
        }
    }
}

/// A refused token (section 10). An answer that arrives after the lease has
/// passed to another process, or about a token that is no longer the stored
/// one, is dropped. While a sign-in mark is set and its hold has not ended,
/// the token is deleted, nobody is revoked, and the refusal is held with
/// the hold's end as its deadline. Otherwise the account is revoked.
async fn refused(app: &App, id: Uuid, count: i64) -> Result<Outcome> {
    let mut tx = app.pool.begin().await?;
    let Some(row) = locked_state(&mut tx, id).await? else { return Ok(Outcome::Dropped) };
    if !row.ours(app, count) {
        tracing::info!(account = %id, "a refusal of a token that is no longer stored was dropped");
        release_in(&mut tx, app, id).await?;
        tx.commit().await?;
        return Ok(Outcome::Dropped);
    }
    let now = crate::db::now(&mut *tx).await?;
    if let Some(deadline) = held_until(row.signin_mark, row.signin_hold_until, now) {
        sqlx::query(
            "update accounts set refresh_sealed = null, refresh_client_id = null, token_count = token_count + 1,
             refusal_held_until = greatest(coalesce(refusal_held_until, 0), $2), lease_owner = null, lease_until = null
             where id = $1",
        )
        .bind(id)
        .bind(deadline)
        .execute(&mut *tx)
        .await?;
        crate::db::audit(&mut *tx, Some(id), "provider-refusal-held", json!({ "deadline": deadline })).await?;
        tx.commit().await?;
        tracing::info!(account = %id, deadline, "a refusal after the person's sign-in is held until its deadline");
        return Ok(Outcome::Held);
    }
    let Some(acct) = crate::app::lock_account(&mut tx, id).await? else { return Ok(Outcome::Dropped) };
    revoke::revoke_locked(&mut tx, &app.cfg, &acct, Kind::Provider, "provider-check").await?;
    tx.commit().await?;
    Ok(Outcome::Revoked)
}

/// Fresh claims that fail the rules (section 10): applied, like any result,
/// only while the lease is this process's and the token count is where it
/// left it, and then only as `rules_failure_revokes` says.
async fn rules_failed(app: &App, id: Uuid, count: i64, by: By, mark: Option<Uuid>) -> Result<Outcome> {
    let mut tx = app.pool.begin().await?;
    let Some(row) = locked_state(&mut tx, id).await? else { return Ok(Outcome::Dropped) };
    if !row.ours(app, count) || !rules_failure_revokes(by, mark, row.signin_mark) {
        tracing::info!(account = %id, "claims dropped: the account has moved on, or a sign-in judged fresher ones");
        release_in(&mut tx, app, id).await?;
        tx.commit().await?;
        return Ok(Outcome::Dropped);
    }
    let Some(acct) = crate::app::lock_account(&mut tx, id).await? else { return Ok(Outcome::Dropped) };
    revoke::revoke_locked(&mut tx, &app.cfg, &acct, Kind::Rules, "provider-check").await?;
    tx.commit().await?;
    Ok(Outcome::Revoked)
}

/// Sets a new sign-in mark (DESIGN.md 6.1, steps 3 and 6), with the time,
/// whose hold ends at `hold_until`; a later hold already set is kept.
pub async fn set_mark<'e, E: Executor<'e, Database = Postgres>>(e: E, id: Uuid, hold_until: i64) -> Result<()> {
    sqlx::query(
        "update accounts set signin_mark = $2, signin_mark_at = floor(extract(epoch from clock_timestamp()))::bigint,
         signin_hold_until = greatest(coalesce(signin_hold_until, 0), $3) where id = $1",
    )
    .bind(id)
    .bind(Uuid::new_v4())
    .bind(hold_until)
    .execute(e)
    .await?;
    Ok(())
}

/// Acts on a held refusal whose deadline has passed: the account is revoked
/// like any other whose token the provider refused. False when there was
/// none to act on.
pub async fn settle_held(app: &App, id: Uuid) -> Result<bool> {
    let mut tx = app.pool.begin().await?;
    let Some(acct) = crate::app::lock_account(&mut tx, id).await? else { return Ok(false) };
    let now = crate::db::now(&mut *tx).await?;
    match acct.refusal_held_until {
        Some(deadline) if now > deadline => {
            tracing::info!(account = %id, deadline, "a held refusal reached its deadline");
            revoke::revoke_locked(&mut tx, &app.cfg, &acct, Kind::Provider, "provider-check").await?;
            tx.commit().await?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// The timer's own search for held refusals whose deadline has passed: such
/// an account has no token left, so `round` never sees it (section 10).
pub async fn held_round(app: &App) -> Result<usize> {
    let now = crate::db::now(&app.pool).await?;
    let held: Vec<Uuid> =
        sqlx::query_scalar("select id from accounts where refusal_held_until < $1 order by refusal_held_until limit 50")
            .bind(now)
            .fetch_all(&app.pool)
            .await?;
    let n = held.len();
    for id in held {
        if let Err(e) = settle_held(app, id).await {
            tracing::warn!(account = %id, error = %e, "acting on a held refusal failed");
        }
    }
    Ok(n)
}

/// Whether a check of this account is running: its lease is held, by any
/// process, or a check waits for its turn in this one.
async fn being_checked(app: &App, id: Uuid) -> bool {
    if PENDING.lock().expect("pending").contains(&id) {
        return true;
    }
    let leased: Result<Option<bool>, sqlx::Error> = sqlx::query_scalar(
        "select lease_until is not null and lease_until >= floor(extract(epoch from clock_timestamp()))::bigint
         from accounts where id = $1",
    )
    .bind(id)
    .fetch_optional(&app.pool)
    .await;
    matches!(leased, Ok(Some(true)))
}

/// The sign-in's own check (DESIGN.md 6.1, step 5), when the provider sent
/// no refresh token: the stored one is presented now, under the lease,
/// however recently it was last checked. A check already running is waited
/// for as a request waits, and then the token is presented if one is left.
/// The check runs to its end as a task of its own; the sign-in waits up to
/// 8 seconds for it and otherwise goes on with the stored token in place.
pub async fn present_at_sign_in(app: &AppState, id: Uuid) -> Outcome {
    for tries in 0..2 {
        let a = app.clone();
        let task = tokio::spawn(async move { check_by(&a, id, By::SignIn).await });
        let outcome = match tokio::time::timeout(Duration::from_secs(8), task).await {
            Ok(Ok(Ok(o))) => o,
            Ok(Ok(Err(e))) => {
                tracing::warn!(account = %id, error = %e, "the sign-in's check failed");
                return Outcome::Unavailable;
            }
            Ok(Err(e)) => {
                tracing::warn!(account = %id, error = %e, "the sign-in's check stopped");
                return Outcome::Unavailable;
            }
            Err(_) => {
                tracing::info!(account = %id, "no answer in the seconds a sign-in waits; the stored token stays");
                return Outcome::Unavailable;
            }
        };
        if outcome != Outcome::Busy || tries == 1 {
            return outcome;
        }
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if !being_checked(app, id).await {
                break;
            }
        }
    }
    Outcome::Busy
}

/// Makes sure the account's check is current before anything is issued
/// (6.4 step 8). `revoked` is the denial a revoked account gets here.
pub async fn ensure_current(app: &AppState, acct: &Account, revoked: ApiError) -> Result<(), ApiError> {
    let now = crate::db::now(&app.pool).await?;
    let fresh = |last: Option<i64>, window: i64| last.map(|t| t >= now - window).unwrap_or(false);
    let reread;
    let mut acct = acct;
    if let Some(deadline) = acct.refusal_held_until {
        if now <= deadline {
            return while_held(app, acct, revoked).await;
        }
        // A request after the deadline acts on the refusal itself.
        if settle_held(app, acct.id).await? {
            return Err(revoked);
        }
        // Settled another way meanwhile: go on with the account as it is now.
        match crate::app::account(&app.pool, acct.id).await? {
            Some(a) if a.status == "active" && a.auth_counter == acct.auth_counter && a.refusal_held_until.is_none() => {
                reread = a;
                acct = &reread;
            }
            _ => return Err(revoked),
        }
    }
    // Judged by other rules: checked again before anything more is issued
    // (DESIGN.md section 10), with no grace if the check cannot be made.
    let rules_changed = acct.last_check_rules.as_deref() != Some(app.rules_fingerprint.as_str());
    if rules_changed && !acct.has_refresh {
        return after_rejudge(app, acct, revoked, now).await;
    }
    if !acct.has_refresh {
        // The 24-hour rule (section 10).
        return if fresh(acct.last_check_at, 86400) { Ok(()) } else { Err(ApiError::retry("issuance_unavailable", 30)) };
    }
    if !rules_changed && fresh(acct.last_check_at, app.cfg.check_interval_connected_seconds) {
        return Ok(());
    }
    // The request waits a few seconds and does not hold the call, which
    // runs to its end as a task of its own (DESIGN.md section 10): a check dropped
    // between the provider's answer and step 3 would lose a new token.
    let task = tokio::spawn({
        let app = app.clone();
        let id = acct.id;
        async move { check(&app, id).await }
    });
    let outcome = tokio::time::timeout(Duration::from_secs(8), task).await;
    match outcome {
        Ok(Ok(Ok(Outcome::Current))) => Ok(()),
        Ok(Ok(Ok(Outcome::Revoked))) => Err(revoked),
        Ok(Ok(Ok(Outcome::Held))) => while_held(app, acct, revoked).await,
        Ok(Ok(Ok(Outcome::NoToken))) if rules_changed => after_rejudge(app, acct, revoked, now).await,
        Ok(Ok(Ok(Outcome::NoToken))) => {
            if fresh(acct.last_check_at, 86400) {
                Ok(())
            } else {
                Err(ApiError::retry("issuance_unavailable", 30))
            }
        }
        Ok(Ok(Ok(Outcome::Busy | Outcome::Dropped))) => {
            // Another check or a sign-in is at work: wait a few seconds for
            // its result.
            for _ in 0..10 {
                tokio::time::sleep(Duration::from_millis(500)).await;
                if let Some(a) = crate::app::account(&app.pool, acct.id).await? {
                    if a.status != "active" || a.auth_counter != acct.auth_counter {
                        return Err(revoked);
                    }
                    let held = a.last_check_at.is_some() && a.refusal_held_until.map(|d| d >= now).unwrap_or(false);
                    if (held || fresh(a.last_check_at, app.cfg.check_interval_connected_seconds))
                        && a.last_check_rules.as_deref() == Some(app.rules_fingerprint.as_str())
                    {
                        return Ok(());
                    }
                }
            }
            Err(ApiError::retry("issuance_unavailable", 5))
        }
        _ if rules_changed => Err(ApiError::retry("issuance_unavailable", 30)),
        _ => {
            if fresh(acct.last_check_at, 3600) {
                Ok(())
            } else {
                Err(ApiError::retry("issuance_unavailable", 30))
            }
        }
    }
}

/// `ensure_current` for an account whose refusal is held: it is served as
/// before until the deadline. The hold counts as a current check, and the
/// 24-hour rule does not apply to it (DESIGN.md section 10). Other rules are
/// tried on its kept claims first, as for any account with no token to
/// check with. An account they could not judge has no last check any more
/// and waits for its next sign-in.
async fn while_held(app: &App, acct: &Account, revoked: ApiError) -> Result<(), ApiError> {
    let judged = if acct.last_check_rules.as_deref() != Some(app.rules_fingerprint.as_str()) {
        rejudge(app, acct.id).await?
    } else if acct.last_check_at.is_some() {
        Rejudged::Allowed
    } else {
        Rejudged::Undecided
    };
    match judged {
        Rejudged::Allowed => Ok(()),
        Rejudged::Revoked => Err(revoked),
        Rejudged::Undecided => Err(ApiError::retry("issuance_unavailable", 30)),
        Rejudged::Recheck => Err(ApiError::retry("issuance_unavailable", 1)),
    }
}

/// `ensure_current` for an account judged by other rules that has no refresh
/// token to check with: `rejudge`, then the 24-hour rule.
async fn after_rejudge(app: &App, acct: &Account, revoked: ApiError, now: i64) -> Result<(), ApiError> {
    match rejudge(app, acct.id).await? {
        Rejudged::Allowed => {
            if acct.last_check_at.map(|t| t >= now - 86400).unwrap_or(false) {
                Ok(())
            } else {
                Err(ApiError::retry("issuance_unavailable", 30))
            }
        }
        Rejudged::Revoked => Err(revoked),
        Rejudged::Undecided => Err(ApiError::retry("issuance_unavailable", 30)),
        // A sign-in stored a token meanwhile: the next request checks with it.
        Rejudged::Recheck => Err(ApiError::retry("issuance_unavailable", 1)),
    }
}

/// What `rejudge` did with an account.
#[derive(Debug, PartialEq, Eq)]
pub enum Rejudged {
    /// Allowed on its kept claims, or judged by these rules meanwhile.
    Allowed,
    /// Revoked, now or before.
    Revoked,
    /// Its sessions ended and its check is overdue: its next sign-in decides.
    Undecided,
    /// It has a refresh token now, to check with.
    Recheck,
}

/// An account judged by other rules, with no refresh token to check with:
/// the rules this process holds, on the claims kept from its last check or
/// sign-in (DESIGN.md section 10). A rule that allows lets it carry on under the
/// 24-hour rule. No rule allowing, with every claim the rules test kept,
/// revokes it. No rule allowing, with a claim a rule tests never kept, is
/// no answer: its sessions end, its check is overdue, so its agents get 503
/// `issuance_unavailable`, and its next sign-in decides.
pub async fn rejudge(app: &App, id: Uuid) -> Result<Rejudged> {
    let fp = app.rules_fingerprint.as_str();
    let mut tx = app.pool.begin().await?;
    let Some(acct) = crate::app::lock_account(&mut tx, id).await? else { return Ok(Rejudged::Revoked) };
    if acct.status != "active" {
        return Ok(Rejudged::Revoked);
    }
    if acct.has_refresh {
        return Ok(Rejudged::Recheck);
    }
    if acct.last_check_rules.as_deref() == Some(fp) {
        return Ok(if acct.last_check_at.is_some() { Rejudged::Allowed } else { Rejudged::Undecided });
    }
    let kept: Option<serde_json::Value> =
        sqlx::query_scalar("select last_check_claims from accounts where id = $1").bind(id).fetch_one(&mut *tx).await?;
    let kept = kept.unwrap_or_else(|| json!({}));
    let out = match crate::rules::rejudge(&app.cfg.oidc, &app.cfg.access.rules, &kept) {
        crate::rules::Verdict::Allowed => {
            sqlx::query("update accounts set last_check_rules = $2 where id = $1").bind(id).bind(fp).execute(&mut *tx).await?;
            crate::db::audit(&mut *tx, Some(id), "rules-change", json!({ "result": "allowed", "rules": fp })).await?;
            Rejudged::Allowed
        }
        crate::rules::Verdict::Refused(why) => {
            tracing::info!(account = %id, why, "kept claims fail the new rules");
            revoke::revoke_locked(&mut tx, &app.cfg, &acct, Kind::Rules, "rules-change").await?;
            sqlx::query("update accounts set last_check_rules = $2 where id = $1").bind(id).bind(fp).execute(&mut *tx).await?;
            crate::db::audit(&mut *tx, Some(id), "rules-change", json!({ "result": "refused", "why": why, "rules": fp })).await?;
            Rejudged::Revoked
        }
        crate::rules::Verdict::Undecided => {
            let ended =
                sqlx::query("delete from sessions where account_id = $1").bind(id).execute(&mut *tx).await?.rows_affected();
            sqlx::query("update accounts set last_check_at = null, last_check_rules = $2 where id = $1")
                .bind(id)
                .bind(fp)
                .execute(&mut *tx)
                .await?;
            crate::db::audit(
                &mut *tx,
                Some(id),
                "rules-change",
                json!({ "result": "undecided", "sessions_ended": ended, "rules": fp }),
            )
            .await?;
            Rejudged::Undecided
        }
    };
    tx.commit().await?;
    Ok(out)
}

/// At the start: every account judged by other rules that has something
/// live, a session or an agent grant, and no refresh token is judged now,
/// so that a person the new rules cannot judge is sent to sign in at once.
/// An account with a refresh token is checked with the provider at its
/// next request, before anything is issued to it (`ensure_current`).
pub async fn after_rules_change(app: &App) -> Result<()> {
    let fp = app.rules_fingerprint.as_str();
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "select a.id from accounts a
         where a.status = 'active' and a.refresh_sealed is null and a.last_check_rules is distinct from $1
           and (exists (select 1 from sessions s where s.account_id = a.id)
                or exists (select 1 from agent_grants g join agents ag on ag.agent_pubkey = g.agent_pubkey
                           where ag.account_id = a.id))",
    )
    .bind(fp)
    .fetch_all(&app.pool)
    .await?;
    let (mut allowed, mut revoked, mut undecided) = (0, 0, 0);
    for id in ids {
        match rejudge(app, id).await? {
            Rejudged::Allowed => allowed += 1,
            Rejudged::Revoked => revoked += 1,
            Rejudged::Undecided => undecided += 1,
            Rejudged::Recheck => {}
        }
    }
    let to_check: i64 = sqlx::query_scalar(
        "select count(*) from accounts where status = 'active' and refresh_sealed is not null
         and last_check_rules is distinct from $1",
    )
    .bind(fp)
    .fetch_one(&app.pool)
    .await?;
    tracing::info!(
        rules = fp,
        allowed,
        revoked,
        undecided,
        to_check,
        "accounts judged by other rules: those without a refresh token judged on their kept claims, the rest checked with the provider before anything more is issued"
    );
    Ok(())
}

/// An account's place inside an interval, from the last eight hex digits
/// of its id (random in every UUID version this server makes). The timer's
/// query computes the same in SQL.
pub fn place(id: Uuid, interval: i64) -> i64 {
    let s = id.simple().to_string();
    i64::from_str_radix(&s[s.len() - 8..], 16).expect("hex") % interval.max(1)
}

/// The timer: every account with a stored token whose check is due. Each
/// account has its own place inside the interval (DESIGN.md section 14): a check
/// falls due at the account's place in each interval, the latest such time
/// at or before now, if the last check came before it. Checks that ran
/// together, after a restart or an outage, therefore fall due apart at the
/// next turn of the interval. The round's checks run at once, up to
/// `CHECKS_AT_ONCE`, and the round waits for every one of them, so the next
/// round starts a tick after the slowest. While the provider answers, an
/// account's checks are therefore about an interval apart, plus up to a
/// tick. While a provider request hangs, they can be up to about 43 s
/// further apart: a check that gets no answer waits out the client's 20 s
/// timeout (`oidc.rs`), tries once more 3 s later (`check`), and every check
/// that falls due meanwhile waits for the next round.
///
/// An account with a sign-in mark whose hold has not ended is due ten
/// seconds after the mark, whatever its place, and such accounts go first
/// (section 10). The others go by the time they were last tried, so accounts
/// whose checks keep failing cannot keep the rest from theirs.
pub async fn round(app: &AppState) -> Result<usize> {
    let now = crate::db::now(&app.pool).await?;
    let due: Vec<Uuid> = sqlx::query_scalar(
        "select id from (
           select id, last_check_at, unavailable_at,
                  case when coalesce(latest_exp, 0) > $1 then $2 else $3 end as every,
                  signin_mark is not null and coalesce(signin_hold_until > $1 and signin_mark_at <= $1 - $4, false) as marked
           from accounts where status = 'active' and refresh_sealed is not null
           and (lease_until is null or lease_until < $1)
           and (unavailable_at is null or unavailable_at < $1 - 60)) a
         where marked or last_check_at is null or last_check_at <
               $1 - (($1 - ('x' || right(id::text, 8))::bit(32)::bigint % every) % every)
         order by marked desc, greatest(last_check_at, unavailable_at) nulls first limit 50",
    )
    .bind(now)
    .bind(app.cfg.check_interval_connected_seconds.max(1))
    .bind(app.cfg.check_interval_idle_seconds.max(1))
    .bind(MARK_CHECK_AFTER)
    .fetch_all(&app.pool)
    .await?;
    let n = due.len();
    let mut set = tokio::task::JoinSet::new();
    for id in due {
        let app = app.clone();
        set.spawn(async move { (id, check(&app, id).await) });
    }
    while let Some(done) = set.join_next().await {
        match done {
            Ok((id, Ok(o))) => tracing::debug!(account = %id, outcome = ?o, "provider check"),
            Ok((id, Err(e))) => tracing::warn!(account = %id, error = %e, "provider check failed"),
            Err(e) => tracing::warn!(error = %e, "provider check task failed"),
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_accounts_place_is_its_ids_last_eight_hex_digits() {
        let id = Uuid::parse_str("6f1c2a3b-0000-4000-8000-0000000000ff").unwrap();
        assert_eq!(place(id, 900), 255);
        let id = Uuid::parse_str("6f1c2a3b-0000-4000-8000-0000ffffffff").unwrap();
        assert_eq!(place(id, 3600), 4294967295 % 3600);
        assert_eq!(place(id, 0), 0);
    }

    #[test]
    fn a_refusal_is_held_only_while_a_marks_hold_lasts() {
        let m = Some(Uuid::new_v4());
        assert_eq!(held_until(m, Some(1000), 999), Some(1000));
        assert_eq!(held_until(m, Some(1000), 1000), None);
        assert_eq!(held_until(m, Some(1000), 1001), None);
        // No mark, or a mark without a hold: revoked at once.
        assert_eq!(held_until(None, Some(1000), 10), None);
        assert_eq!(held_until(m, None, 10), None);
    }

    #[test]
    fn claims_that_fail_the_rules() {
        let (m1, m2) = (Some(Uuid::new_v4()), Some(Uuid::new_v4()));
        // No mark: they revoke.
        assert!(rules_failure_revokes(By::Other, None, None));
        assert!(rules_failure_revokes(By::Other, m1, None));
        // A check that claimed after the mark was set: they revoke.
        assert!(rules_failure_revokes(By::Other, m1, m1));
        // One that claimed before it, or before a newer mark: dropped.
        assert!(!rules_failure_revokes(By::Other, None, m1));
        assert!(!rules_failure_revokes(By::Other, m1, m2));
        // The sign-in's own check never revokes.
        assert!(!rules_failure_revokes(By::SignIn, m1, m1));
        assert!(!rules_failure_revokes(By::SignIn, None, None));
    }

    #[test]
    fn a_held_refusal_is_acted_on_inside_the_default_connected_interval() {
        assert!(HOLD_SECONDS + (HELD_EVERY as i64) <= 900);
    }
}
