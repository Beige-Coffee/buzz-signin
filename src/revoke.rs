//! Ending access (DESIGN.md section 10): under the account's lock, the
//! counter goes up, the cutoff is set, the refresh token is deleted, and
//! one disconnect command per relay is queued in the same transaction.

use crate::app::{lock_account, Account};
use crate::config::Config;
use anyhow::{bail, Result};
use serde_json::json;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `users revoke`
    Revoke,
    /// `users block`
    Block,
    /// `users unlink`: also retires the person's key and their agents' keys,
    /// and the next sign-in needs a new provider login.
    Unlink,
    /// The provider refused the refresh token.
    Provider,
    /// Fresh claims failed the access rules.
    Rules,
    /// The directory switched the person off or deleted them.
    Directory,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Revoke => "revoke",
            Kind::Block => "block",
            Kind::Unlink => "unlink",
            Kind::Provider => "provider-refused",
            Kind::Rules => "rules-refused",
            Kind::Directory => "directory-left",
        }
    }
}

pub struct Outcome {
    pub commands: Vec<(String, String, i64, Option<i64>)>,
    pub cutoff: i64,
}

pub async fn queue_command(
    tx: &mut Transaction<'_, Postgres>,
    cfg: &Config,
    target: &str,
    until: i64,
    revoke_through: Option<i64>,
    reason: &str,
    now: i64,
) -> Result<Vec<(String, String, i64, Option<i64>)>> {
    let mut out = vec![];
    for r in &cfg.relays {
        sqlx::query(
            "insert into relay_commands (relay_url, target_pubkey, until_at, revoke_through, reason, created_at, next_attempt_at)
             values ($1, $2, $3, $4, $5, $6, 0)",
        )
        .bind(&r.url)
        .bind(target)
        .bind(until)
        .bind(revoke_through)
        .bind(reason)
        .bind(now)
        .execute(&mut **tx)
        .await?;
        out.push((r.url.clone(), target.to_string(), until, revoke_through));
    }
    Ok(out)
}

/// Revokes inside a transaction the caller holds, with the account locked.
pub async fn revoke_locked(
    tx: &mut Transaction<'_, Postgres>,
    cfg: &Config,
    acct: &Account,
    kind: Kind,
    actor: &str,
) -> Result<Outcome> {
    let now = crate::db::now(&mut **tx).await?;
    let cutoff = now.max(acct.latest_iat.unwrap_or(0));
    let status = if kind == Kind::Block { "blocked" } else { acct.status.as_str() };
    sqlx::query(
        "update accounts set auth_counter = auth_counter + 1, cutoff = greatest(coalesce(cutoff, 0), $2),
         status = $3,
         token_count = token_count + (case when refresh_sealed is null then 0 else 1 end),
         refresh_sealed = null, refresh_client_id = null, lease_owner = null, lease_until = null,
         signin_mark = null, signin_mark_at = null, signin_hold_until = null, refusal_held_until = null
         where id = $1",
    )
    .bind(acct.id)
    .bind(cutoff)
    .bind(status)
    .execute(&mut **tx)
    .await?;
    sqlx::query("delete from sessions where account_id = $1").bind(acct.id).execute(&mut **tx).await?;
    sqlx::query("delete from agent_grants where agent_pubkey in (select agent_pubkey from agents where account_id = $1)")
        .bind(acct.id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("delete from login_codes where account_id = $1 and used_at is null").bind(acct.id).execute(&mut **tx).await?;
    let mut commands = vec![];
    // Nothing was ever issued: nothing to remove at the relay.
    if let (Some(key), Some(_), Some(exp)) = (&acct.nostr_pubkey, acct.latest_iat, acct.latest_exp) {
        let through = if kind == Kind::Unlink { None } else { Some(cutoff) };
        commands = queue_command(tx, cfg, key, exp, through, kind.name(), now).await?;
    }
    let mut retired_agents: Vec<String> = vec![];
    if kind == Kind::Unlink {
        sqlx::query(
            "update key_roles set retired_at = $2 where account_id = $1 and retired_at is null and role in ('person','agent')",
        )
        .bind(acct.id)
        .bind(now)
        .execute(&mut **tx)
        .await?;
        retired_agents = sqlx::query_scalar(
            "update agents set revoked_at = $2 where account_id = $1 and revoked_at is null returning agent_pubkey",
        )
        .bind(acct.id)
        .bind(now)
        .fetch_all(&mut **tx)
        .await?;
        // The device was lost: whoever holds it may still be signed in at the
        // provider in its browser, so the next sign-in needs a provider login
        // made after now (routes/login.rs, fresh_enough).
        sqlx::query("update accounts set nostr_pubkey = null, fresh_login_after = $2 where id = $1")
            .bind(acct.id)
            .bind(now)
            .execute(&mut **tx)
            .await?;
    }
    // The other kinds are no leave: the keys stay on the member lists
    // (DESIGN.md section 19).
    if matches!(kind, Kind::Block | Kind::Unlink | Kind::Directory) {
        crate::directory::settle_account(tx, cfg, acct.id, &retired_agents).await?;
    }
    crate::db::audit(
        &mut **tx,
        Some(acct.id),
        kind.name(),
        json!({ "actor": actor, "cutoff": cutoff, "commands": commands.len() }),
    )
    .await?;
    tracing::info!(account = %acct.id, action = kind.name(), actor, cutoff, commands = commands.len(), "access ended");
    Ok(Outcome { commands, cutoff })
}

pub async fn revoke(pool: &PgPool, cfg: &Config, id: Uuid, kind: Kind, actor: &str) -> Result<Outcome> {
    let mut tx = pool.begin().await?;
    let Some(acct) = lock_account(&mut tx, id).await? else { bail!("no account {id}") };
    let out = revoke_locked(&mut tx, cfg, &acct, kind, actor).await?;
    tx.commit().await?;
    Ok(out)
}

/// Lets a blocked person sign in again. It can't undo a leave: whom the
/// directory doesn't list as active stays off the member lists and out.
pub async fn unblock(pool: &PgPool, cfg: &Config, id: Uuid, actor: &str) -> Result<()> {
    let mut tx = pool.begin().await?;
    let Some(_) = lock_account(&mut tx, id).await? else { bail!("no account {id}") };
    sqlx::query("update accounts set status = 'active' where id = $1").bind(id).execute(&mut *tx).await?;
    crate::directory::settle_account(&mut tx, cfg, id, &[]).await?;
    crate::db::audit(&mut *tx, Some(id), "unblock", json!({ "actor": actor })).await?;
    tx.commit().await?;
    Ok(())
}

/// For a provider that sends no `auth_time`, such as Google with its
/// "Session age claims" setting off: after an admin has ended all of the
/// person's sessions at the provider (Google: the Admin SDK's
/// users.signOut), the unlink's need for a provider login newer than itself
/// is cleared, so the next sign-in is let in (DESIGN.md 6.1). Returns the
/// unlink time it cleared, if one was waiting.
pub async fn allow_login(pool: &PgPool, id: Uuid, actor: &str) -> Result<Option<i64>> {
    let mut tx = pool.begin().await?;
    let Some(acct) = lock_account(&mut tx, id).await? else { bail!("no account {id}") };
    let was = acct.fresh_login_after;
    if was.is_some() {
        sqlx::query("update accounts set fresh_login_after = null where id = $1").bind(id).execute(&mut *tx).await?;
        crate::db::audit(&mut *tx, Some(id), "allow-login", json!({ "actor": actor, "unlinked_at": was })).await?;
        tracing::info!(account = %id, actor, unlinked_at = was, "the next sign-in needs no new provider login");
    }
    tx.commit().await?;
    Ok(was)
}

pub enum AgentRevoke {
    Revoked,
    AlreadyRevoked,
    NotFound,
}

/// Revokes one agent under its owner's lock (section 10): grants deleted,
/// key retired for good, a whole-key command queued. Counter and cutoff stay.
pub async fn revoke_agent_locked(
    tx: &mut Transaction<'_, Postgres>,
    cfg: &Config,
    owner: &Account,
    agent: &str,
    actor: &str,
) -> Result<AgentRevoke> {
    let row: Option<(Option<i64>,)> =
        sqlx::query_as("select revoked_at from agents where agent_pubkey = $1 and account_id = $2 for update")
            .bind(agent)
            .bind(owner.id)
            .fetch_optional(&mut **tx)
            .await?;
    let Some((revoked_at,)) = row else { return Ok(AgentRevoke::NotFound) };
    if revoked_at.is_some() {
        return Ok(AgentRevoke::AlreadyRevoked);
    }
    let now = crate::db::now(&mut **tx).await?;
    sqlx::query("delete from agent_grants where agent_pubkey = $1").bind(agent).execute(&mut **tx).await?;
    sqlx::query("update agents set revoked_at = $2 where agent_pubkey = $1").bind(agent).bind(now).execute(&mut **tx).await?;
    sqlx::query("update key_roles set retired_at = $2 where pubkey = $1 and retired_at is null")
        .bind(agent)
        .bind(now)
        .execute(&mut **tx)
        .await?;
    let until = owner.latest_exp.unwrap_or(now).max(now);
    let n = queue_command(tx, cfg, agent, until, None, "agent-revoke", now).await?.len();
    crate::db::audit(&mut **tx, Some(owner.id), "agent-revoke", json!({ "actor": actor, "agent": agent, "commands": n })).await?;
    Ok(AgentRevoke::Revoked)
}

/// `recover` (section 14): after a restore that went back in time. Ends
/// every session and grant, advances every counter and cutoff, deletes the
/// refresh tokens, tells each relay to drop every known key for one full
/// assertion lifetime, replaces the signing keys and records the database.
pub async fn recover(pool: &PgPool, cfg: &Config, sealer: &crate::seal::Sealer) -> Result<(usize, usize, u64)> {
    let mut tx = pool.begin().await?;
    let ids: Vec<Uuid> = sqlx::query_scalar("select id from accounts order by id for update").fetch_all(&mut *tx).await?;
    let now = crate::db::now(&mut *tx).await?;
    let mut commands = 0;
    for id in &ids {
        let Some(acct) = lock_account(&mut tx, *id).await? else { continue };
        let cutoff = now.max(acct.latest_iat.unwrap_or(0));
        sqlx::query(
            "update accounts set auth_counter = auth_counter + 1, cutoff = greatest(coalesce(cutoff,0), $2),
             token_count = token_count + (case when refresh_sealed is null then 0 else 1 end),
             refresh_sealed = null, refresh_client_id = null, lease_owner = null, lease_until = null,
             signin_mark = null, signin_mark_at = null, signin_hold_until = null, refusal_held_until = null
             where id = $1",
        )
        .bind(acct.id)
        .bind(cutoff)
        .execute(&mut *tx)
        .await?;
        if let Some(key) = &acct.nostr_pubkey {
            let until = now + cfg.assertion_lifetime_seconds;
            commands += queue_command(&mut tx, cfg, key, until, Some(cutoff), "recover", now).await?.len();
        }
    }
    sqlx::query("delete from sessions").execute(&mut *tx).await?;
    sqlx::query("delete from agent_grants").execute(&mut *tx).await?;
    sqlx::query("delete from login_codes").execute(&mut *tx).await?;
    crate::signing::replace_all(&mut tx, sealer).await?;
    let held = crate::directory::hold(&mut tx, now).await?;
    crate::db::audit(&mut *tx, None, "recover", json!({ "accounts": ids.len(), "commands": commands })).await?;
    tx.commit().await?;
    let mut c = pool.acquire().await?;
    let identity = crate::db::read_identity(&mut c).await?;
    crate::db::record_identity(&mut c, &identity).await?;
    if let Some((before, after)) = crate::db::check_timeline(&mut c).await? {
        println!("the database's timeline changed from {before} to {after}; recorded");
    }
    Ok((ids.len(), commands, held))
}
