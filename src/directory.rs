//! Directory sync (DESIGN.md section 19): who the company's directory lists,
//! what a join and a leave do here, and the record of every key that was to
//! go on or come off a member list. `routes/scim.rs` takes the directory's
//! requests, `members.rs` tells the relays. Nothing in this file waits for a
//! relay.
//!
//! Locks, in this order everywhere: the directory's rows, the `externalId`
//! (an advisory lock, sorted when there are two), the account.

use crate::app::{lock_account, Account, App};
use crate::config::Config;
use crate::members::STRAY_SECONDS;
use crate::revoke::{self, Kind};
use anyhow::Result;
use serde::Serialize;
use sqlx::{PgPool, Postgres, Transaction};
use std::collections::HashSet;
use std::io::Write;
use uuid::Uuid;

type Tx<'a> = Transaction<'a, Postgres>;

/// Whether a key belongs on a member list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Joined,
    Left,
}

impl Event {
    pub fn name(self) -> &'static str {
        match self {
            Event::Joined => "joined",
            Event::Left => "left",
        }
    }
}

const OVERTAKEN: &str = "a later change overtook this one before it was done";
const RESTORED: &str = "the database was restored before this was done, so it was dropped";
const NOT_TRIED: &str = "not sent yet";

/// One person as the directory lists them. Nothing else it sends is kept.
#[derive(sqlx::FromRow, Clone, Debug, PartialEq, Eq)]
pub struct Person {
    pub id: Uuid,
    pub user_name: String,
    pub external_id: Option<String>,
    pub active: bool,
    pub created_at: i64,
    pub changed_at: i64,
}

pub const PERSON_COLS: &str = "id, user_name, external_id, active, created_at, changed_at";

/// What the directory said last about an `externalId`.
#[derive(sqlx::FromRow, Clone, Debug)]
struct Standing {
    external_id: String,
    user_name: String,
    active: bool,
    /// Not heard from the directory since the database was restored.
    held: bool,
}

/// The value of the claim `match_claim` names, from the signed ID token. A
/// string or a whole number counts, and nothing else.
pub fn match_value(cfg: &Config, id_token: &serde_json::Value) -> Option<String> {
    let v = crate::rules::claim(id_token, &cfg.directory.as_ref()?.match_claim)?;
    match v {
        serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        serde_json::Value::Number(n) if n.is_i64() || n.is_u64() => Some(n.to_string()),
        _ => None,
    }
}

/// The value an account is matched by: only one from today's provider and
/// today's `match_claim` says anything about today's directory.
fn matched<'a>(cfg: &Config, acct: &'a Account) -> Option<&'a str> {
    let d = cfg.directory.as_ref()?;
    let ours = acct.provider_issuer == cfg.oidc.issuer && acct.match_claim.as_deref() == Some(d.match_claim.as_str());
    acct.match_value.as_deref().filter(|_| ours)
}

/// One `externalId` at a time: a leave and a sign-in of the same person never
/// pass each other, also when no account exists yet for a lock to be on.
async fn lock_external(tx: &mut Tx<'_>, external_id: &str) -> Result<()> {
    sqlx::query("select pg_advisory_xact_lock(hashtextextended($1, 7266))").bind(external_id).execute(&mut **tx).await?;
    Ok(())
}

async fn standing(tx: &mut Tx<'_>, external_id: &str) -> Result<Option<Standing>> {
    Ok(sqlx::query_as("select external_id, user_name, active, held from directory_standing where external_id = $1")
        .bind(external_id)
        .fetch_optional(&mut **tx)
        .await?)
}

/// Whether somebody with this value has left, or did after `began`, when
/// their sign-in began, and is back. A new value the directory has never
/// listed doesn't bring back an account whose earlier value has left: only
/// the directory does that.
async fn has_left(tx: &mut Tx<'_>, value: &str, before: Option<&str>, began: i64) -> Result<bool> {
    let find = "select not active or coalesce(left_ms >= $2, false) from directory_standing where external_id = $1";
    for v in [Some(value), before].into_iter().flatten() {
        if let Some(left) = sqlx::query_scalar(find).bind(v).bind(began).fetch_optional(&mut **tx).await? {
            return Ok(left);
        }
    }
    Ok(false)
}

/// Before a sign-in goes any further: whether the directory says this person
/// has left. Then whatever access the account still has ends too, which can
/// be some when this sign-in is the first to show who the person is.
pub async fn refuse_left(pool: &PgPool, cfg: &Config, subject: &str, value: Option<&str>, began: i64) -> Result<bool> {
    if cfg.directory.is_none() {
        return Ok(false);
    }
    let find = "select id from accounts where provider_issuer = $1 and provider_subject = $2";
    let id: Option<Uuid> = sqlx::query_scalar(find).bind(&cfg.oidc.issuer).bind(subject).fetch_optional(pool).await?;
    let before = match id {
        Some(id) => crate::app::account(pool, id).await?.and_then(|a| matched(cfg, &a).map(str::to_string)),
        None => None,
    };
    let Some(value) = value.map(str::to_string).or(before.clone()) else {
        tracing::warn!("an ID token has no claim that match_claim names, so the directory can't be asked about this person");
        return Ok(false);
    };
    let mut tx = pool.begin().await?;
    lock_external(&mut tx, &value).await?;
    if !has_left(&mut tx, &value, before.as_deref(), began).await? {
        return Ok(false);
    }
    if let (Some(id), true) = (id, standing(&mut tx, &value).await?.is_some()) {
        if let Some(acct) = lock_account(&mut tx, id).await? {
            if matched(cfg, &acct) != Some(value.as_str()) {
                store_match(&mut tx, cfg, id, &value).await?;
                revoke::revoke_locked(&mut tx, cfg, &acct, Kind::Directory, "sign-in").await?;
            }
        }
    }
    tx.commit().await?;
    Ok(true)
}

async fn store_match(tx: &mut Tx<'_>, cfg: &Config, id: Uuid, value: &str) -> Result<()> {
    let Some(d) = &cfg.directory else { return Ok(()) };
    sqlx::query("update accounts set match_claim = $2, match_value = $3 where id = $1")
        .bind(id)
        .bind(&d.match_claim)
        .bind(value)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// At the start of the sign-in's own transaction, before it touches the
/// account: waits for a leave of the same person that is under way.
pub async fn lock_for_sign_in(tx: &mut Tx<'_>, cfg: &Config, value: Option<&str>) -> Result<()> {
    match value {
        Some(v) if cfg.directory.is_some() => lock_external(tx, v).await,
        _ => Ok(()),
    }
}

/// Inside the sign-in's transaction, with the account locked: records who the
/// person is to the directory, and puts their key where it belongs. False
/// when the directory says they have left; the sign-in then ends.
pub async fn at_sign_in(tx: &mut Tx<'_>, cfg: &Config, acct: &Account, value: Option<&str>, began: i64) -> Result<bool> {
    if cfg.directory.is_none() {
        return Ok(true);
    }
    let before = matched(cfg, acct).map(str::to_string);
    let Some(value) = value.map(str::to_string).or_else(|| before.clone()) else { return Ok(true) };
    if has_left(tx, &value, before.as_deref(), began).await? {
        return Ok(false);
    }
    if before.as_deref() == Some(value.as_str()) {
        return Ok(true);
    }
    store_match(tx, cfg, acct.id, &value).await?;
    if standing(tx, &value).await?.is_some() {
        settle_account(tx, cfg, acct.id, &[]).await?;
    } else if let Some(old) = before {
        // Listed under the old value and not under the new one: the key went
        // on a member list in the name of somebody this no longer is.
        if let Some(old) = standing(tx, &old).await? {
            let now = crate::db::now(&mut **tx).await?;
            for key in keys_of(tx, acct.id).await? {
                for relay in cfg.member_lists() {
                    queue(tx, &relay.url, &key.pubkey, Event::Left, &old, now, false).await?;
                }
            }
        }
    }
    Ok(true)
}

#[derive(sqlx::FromRow, Clone, Debug)]
struct Key {
    pubkey: String,
    role: String,
    retired_at: Option<i64>,
}

async fn keys_of(tx: &mut Tx<'_>, account: Uuid) -> Result<Vec<Key>> {
    Ok(sqlx::query_as("select pubkey, role, retired_at from key_roles where account_id = $1 order by created_at, pubkey")
        .bind(account)
        .fetch_all(&mut **tx)
        .await?)
}

/// Where each key of a listed person belongs: `present` when the directory
/// lists them as active and no admin blocks them. A key retired by `users
/// unlink` belongs on no list. An agent's key is never put on one, and it
/// comes off with its owner (`agents_off` names those that `unlink` retires).
fn places(present: bool, current: Option<&str>, keys: &[Key], agents_off: &[String]) -> Vec<(String, Event)> {
    let mut out = vec![];
    for k in keys {
        let event = if k.role == "person" {
            if present && k.retired_at.is_none() && current == Some(k.pubkey.as_str()) {
                Event::Joined
            } else {
                Event::Left
            }
        } else if !present || agents_off.contains(&k.pubkey) {
            Event::Left
        } else {
            continue;
        };
        out.push((k.pubkey.clone(), event));
    }
    out
}

/// Queues what has to change on the member lists for one account, whose row
/// the caller has locked. Nothing for a person the directory has never listed.
pub async fn settle_account(tx: &mut Tx<'_>, cfg: &Config, id: Uuid, agents_off: &[String]) -> Result<()> {
    if cfg.directory.is_none() {
        return Ok(());
    }
    let Some(acct) = lock_account(tx, id).await? else { return Ok(()) };
    let Some(value) = matched(cfg, &acct) else { return Ok(()) };
    let Some(who) = standing(tx, value).await? else { return Ok(()) };
    let present = who.active && acct.status == "active";
    let keys = keys_of(tx, id).await?;
    let now = crate::db::now(&mut **tx).await?;
    for (pubkey, event) in places(present, acct.nostr_pubkey.as_deref(), &keys, agents_off) {
        // After a restore nobody goes on a list by what the old data says.
        if event == Event::Joined && who.held {
            continue;
        }
        for relay in cfg.member_lists() {
            queue(tx, &relay.url, &pubkey, event, &who, now, false).await?;
        }
    }
    Ok(())
}

/// The newest change of one key at one relay that no later one overtook.
#[derive(sqlx::FromRow)]
struct Latest {
    id: i64,
    event: String,
    done_at: Option<i64>,
}

async fn latest(tx: &mut Tx<'_>, relay: &str, pubkey: &str) -> Result<Option<Latest>> {
    Ok(sqlx::query_as(
        "select id, event, done_at from member_changes where relay_url = $1 and pubkey = $2 and overtaken_at is null
         order by id desc limit 1 for update",
    )
    .bind(relay)
    .bind(pubkey)
    .fetch_optional(&mut **tx)
    .await?)
}

/// Records that a key is to go on or come off a relay's member list, unless
/// that is what its last change says already. `differs`: the list was seen to
/// say otherwise, so it is a change even so. The account that has the key is
/// locked, so changes of one key come one after another.
async fn queue(tx: &mut Tx<'_>, relay: &str, pubkey: &str, event: Event, who: &Standing, now: i64, differs: bool) -> Result<()> {
    if let Some(last) = latest(tx, relay, pubkey).await? {
        if last.event == event.name() && (last.done_at.is_none() || !differs) {
            // Somebody may have put the key back by hand since it came off,
            // which is on no record here: the removal goes out once more.
            if event == Event::Left && last.done_at.is_some() {
                sqlx::query(
                    "update member_changes set stray_until = greatest(stray_until, $2), next_attempt_at = $2 where id = $1",
                )
                .bind(last.id)
                .bind(now)
                .execute(&mut **tx)
                .await?;
            }
            return Ok(());
        }
        if last.done_at.is_none() {
            sqlx::query("update member_changes set overtaken_at = $2, problem = $3 where id = $1")
                .bind(last.id)
                .bind(now)
                .bind(OVERTAKEN)
                .execute(&mut **tx)
                .await?;
        }
    }
    // An earlier change that was to be sent once more no longer holds.
    sqlx::query("update member_changes set stray_until = null where relay_url = $1 and pubkey = $2 and stray_until is not null")
        .bind(relay)
        .bind(pubkey)
        .execute(&mut **tx)
        .await?;
    // A request for the opposite that got no answer may still be acted on,
    // after this one: until it no longer can, this one is sent again.
    sqlx::query(
        "insert into member_changes (event, user_name, external_id, pubkey, relay_url, due_at, next_attempt_at, stray_until)
         values ($1, $2, $3, $4, $5, $6, $6,
                 (select max(greatest(sent_at, lost_at)) + $7 from member_changes
                  where relay_url = $5 and pubkey = $4 and event <> $1 and greatest(sent_at, lost_at) + $7 > $6))",
    )
    .bind(event.name())
    .bind(&who.user_name)
    .bind(&who.external_id)
    .bind(pubkey)
    .bind(relay)
    .bind(now)
    .bind(STRAY_SECONDS)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Why a change the directory asked for was not made.
#[derive(Debug)]
pub enum WriteError {
    /// No such person.
    NotFound,
    /// The user name or the `externalId` is another person's.
    Taken,
    /// The request itself is wrong (`routes/scim.rs`).
    Bad(crate::scim::ScimError),
    Other(anyhow::Error),
}

impl From<anyhow::Error> for WriteError {
    fn from(e: anyhow::Error) -> Self {
        WriteError::Other(e)
    }
}

impl From<sqlx::Error> for WriteError {
    fn from(e: sqlx::Error) -> Self {
        match e.as_database_error() {
            Some(d) if d.is_unique_violation() => WriteError::Taken,
            _ => WriteError::Other(e.into()),
        }
    }
}

/// What the directory asks for.
#[derive(Clone, Debug)]
pub enum Change {
    Create(crate::scim::Wanted),
    Put(Uuid, crate::scim::Wanted),
    Patch(Uuid, Vec<crate::scim::Edit>),
    Delete(Uuid),
}

/// Makes one change, whole or not at all, and everything that follows from it
/// here: a person who has left loses their sessions in the same transaction.
/// Returns the person as listed now, or nothing for a deleted one.
pub async fn change(app: &App, what: &Change) -> std::result::Result<Option<Person>, WriteError> {
    let mut tries = 0;
    let out = loop {
        match change_once(&app.pool, &app.cfg, what).await {
            // Two changes that waited on each other: Postgres ended one.
            Err(WriteError::Other(e)) if tries < 3 && is_deadlock(&e) => tries += 1,
            other => break other?,
        }
    };
    app.wake();
    Ok(out)
}

fn is_deadlock(e: &anyhow::Error) -> bool {
    let code = e.downcast_ref::<sqlx::Error>().and_then(|e| e.as_database_error()).and_then(|d| d.code().map(|c| c.to_string()));
    matches!(code.as_deref(), Some("40P01" | "40001"))
}

impl Change {
    /// Whether the request itself says that the person is active or not.
    fn says_active(&self) -> bool {
        match self {
            Change::Create(_) | Change::Delete(_) => true,
            Change::Put(_, w) => w.active.is_some(),
            Change::Patch(_, edits) => edits.iter().any(|e| matches!(e, crate::scim::Edit::Active(_))),
        }
    }
}

async fn change_once(pool: &PgPool, cfg: &Config, what: &Change) -> std::result::Result<Option<Person>, WriteError> {
    let mut tx = pool.begin().await?;
    let before: Option<Person> = match what {
        Change::Create(_) => None,
        Change::Put(id, _) | Change::Patch(id, _) | Change::Delete(id) => Some(
            sqlx::query_as(&format!("select {PERSON_COLS} from directory_people where id = $1 for update"))
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(WriteError::NotFound)?,
        ),
    };
    let now = crate::db::now(&mut *tx).await?;
    let after: Option<Person> = match (what, &before) {
        (Change::Create(w), _) => {
            let user_name = w.user_name.clone().ok_or_else(|| WriteError::Bad(crate::scim::ScimError::no_user_name()))?;
            let external_id = w.external_id.clone().flatten();
            let active = w.active.unwrap_or(true);
            Some(Person { id: Uuid::new_v4(), user_name, external_id, active, created_at: now, changed_at: now })
        }
        (Change::Put(_, w), Some(p)) => Some(w.over(p)),
        (Change::Patch(_, edits), Some(p)) => {
            let mut p = p.clone();
            for e in edits {
                e.apply(&mut p);
            }
            Some(p)
        }
        _ => None,
    };
    if let (Some(b), Some(a)) = (&before, &after) {
        if a.active && !b.active && a.external_id == b.external_id {
            tracing::warn!(entry = %a.id, "the directory lists an entry as active again. If its user name has passed to somebody else, its externalId has to be theirs (OPERATORS.md, Directory sync)");
        }
    }
    if let Some(p) = after.as_ref().filter(|p| before.as_ref() != Some(p)) {
        // A company gives a leaver's user name to somebody new. The old entry
        // stays, for the directory knows its id, but it isn't found by that
        // name any more, nor active under it again. Before the `externalId`
        // is locked, for it is a second row.
        sqlx::query("update directory_people set user_name_key = null where user_name_key = $1 and id <> $2 and not active")
            .bind(p.user_name.to_lowercase())
            .bind(p.id)
            .execute(&mut *tx)
            .await?;
    }
    let old_id = before.as_ref().and_then(|p| p.external_id.clone());
    let new_id = after.as_ref().and_then(|p| p.external_id.clone());
    let mut ids: Vec<&String> = old_id.iter().chain(new_id.iter()).collect();
    ids.sort();
    ids.dedup();
    for id in ids {
        lock_external(&mut tx, id).await?;
    }
    let after = match after {
        None => {
            sqlx::query("delete from directory_people where id = $1")
                .bind(before.as_ref().map(|p| p.id))
                .execute(&mut *tx)
                .await?;
            None
        }
        Some(p) if before.as_ref() == Some(&p) => Some(p),
        Some(mut p) => {
            p.changed_at = now;
            sqlx::query(
                "insert into directory_people as old (id, user_name, user_name_key, external_id, active, created_at, changed_at)
                 values ($1, $2, $3, $4, $5, $6, $7)
                 on conflict (id) do update set user_name = $2, external_id = $4, active = $5, changed_at = $7, user_name_key =
                   case when old.user_name_key is null and old.user_name = $2 and not $5 then null else $3 end",
            )
            .bind(p.id)
            .bind(&p.user_name)
            .bind(p.user_name.to_lowercase())
            .bind(&p.external_id)
            .bind(p.active)
            .bind(p.created_at)
            .bind(p.changed_at)
            .execute(&mut *tx)
            .await?;
            Some(p)
        }
    };
    // After a restore only a request that says itself whether the person is
    // active settles that. Any other leaves the old data's word as it was.
    let mut held = false;
    if !what.says_active() {
        for id in [&old_id, &new_id].into_iter().flatten() {
            held |= standing(&mut tx, id).await?.is_some_and(|s| s.held);
        }
    }
    // Whoever had the old `externalId` has left, as if deleted.
    if let (Some(old), Some(p)) = (&old_id, &before) {
        if new_id.as_ref() != Some(old) {
            say(&mut tx, cfg, &Standing { external_id: old.clone(), user_name: p.user_name.clone(), active: false, held: false })
                .await?;
        }
    }
    if let (Some(new), Some(p)) = (&new_id, &after) {
        say(&mut tx, cfg, &Standing { external_id: new.clone(), user_name: p.user_name.clone(), active: p.active, held }).await?;
    }
    tx.commit().await?;
    Ok(after)
}

/// Records what the directory says about an `externalId` now, and acts on it
/// for every account that is this person.
async fn say(tx: &mut Tx<'_>, cfg: &Config, s: &Standing) -> Result<()> {
    let Some(d) = &cfg.directory else { return Ok(()) };
    let before = standing(tx, &s.external_id).await?;
    let was = before.as_ref().map(|w| w.active);
    let held = before.is_some_and(|w| w.held);
    sqlx::query(
        "insert into directory_standing as old (external_id, user_name, active, held, left_ms)
         values ($1, $2, $3, $4, case when not $3 then floor(extract(epoch from clock_timestamp()) * 1000)::bigint end)
         on conflict (external_id) do update
         set user_name = $2, active = $3, held = $4, left_ms = coalesce(excluded.left_ms, old.left_ms)",
    )
    .bind(&s.external_id)
    .bind(&s.user_name)
    .bind(s.active)
    .bind(s.held)
    .execute(&mut **tx)
    .await?;
    if held && s.held {
        return Ok(());
    }
    let accounts: Vec<Uuid> = sqlx::query_scalar(
        "select id from accounts where provider_issuer = $1 and match_claim = $2 and match_value = $3 order by id for update",
    )
    .bind(&cfg.oidc.issuer)
    .bind(&d.match_claim)
    .bind(&s.external_id)
    .fetch_all(&mut **tx)
    .await?;
    for id in accounts {
        if !s.active && was != Some(false) {
            if let Some(acct) = lock_account(tx, id).await? {
                revoke::revoke_locked(tx, cfg, &acct, Kind::Directory, "directory").await?;
            }
        } else {
            settle_account(tx, cfg, id, &[]).await?;
        }
    }
    Ok(())
}

/// Part of `recover`: from here on what the restored data says about people
/// changes no member list, until the directory has said it again. Then a key
/// goes on the lists once more also where the old record says it is on them,
/// for it may have come off since. Returns how many people that is.
pub async fn hold(tx: &mut Tx<'_>, now: i64) -> Result<u64> {
    let held = sqlx::query("update directory_standing set held = true").execute(&mut **tx).await?.rows_affected();
    sqlx::query(
        "update member_changes set stray_until = null, problem = case when done_at is null then $2 end,
           overtaken_at = case when done_at is null or event = 'joined' then $1 end
         where overtaken_at is null and (done_at is null or event = 'joined' or stray_until is not null)",
    )
    .bind(now)
    .bind(RESTORED)
    .execute(&mut **tx)
    .await?;
    Ok(held)
}

/// `directory confirm`: an admin vouches for what the restored data says.
/// The running server compares every list within seconds.
pub async fn confirm(pool: &PgPool) -> Result<u64> {
    let mut tx = pool.begin().await?;
    let n = sqlx::query("update directory_standing set held = false where held").execute(&mut *tx).await?.rows_affected();
    sqlx::query("update member_lists set asked = asked + 1").execute(&mut *tx).await?;
    crate::db::audit(&mut *tx, None, "directory-confirm", serde_json::json!({ "people": n })).await?;
    tx.commit().await?;
    Ok(n)
}

/// Before the server serves: brings what is stored in line with the
/// configuration, which may have gained, lost or changed its directory or a
/// relay since the server last ran.
pub async fn prepare(app: &App) -> Result<()> {
    let Some(d) = &app.cfg.directory else { return Ok(()) };
    let issuer = &app.cfg.oidc.issuer;
    // The subject is on every account, also on one from before this version.
    if d.match_claim == "sub" {
        sqlx::query(
            "update accounts set match_claim = 'sub', match_value = provider_subject
             where provider_issuer = $1 and (match_claim is distinct from 'sub' or match_value is distinct from provider_subject)",
        )
        .bind(issuer)
        .execute(&app.pool)
        .await?;
    }
    // Somebody the directory says has left, with access from a time when this
    // server didn't know that.
    let left: Vec<Uuid> = sqlx::query_scalar(
        "select a.id from accounts a join directory_standing s on s.external_id = a.match_value and not s.active
         where a.provider_issuer = $1 and a.match_claim = $2
           and (a.refresh_sealed is not null
                or exists (select 1 from sessions x where x.account_id = a.id)
                or exists (select 1 from login_codes c where c.account_id = a.id and c.used_at is null)
                or exists (select 1 from agent_grants g join agents ag on ag.agent_pubkey = g.agent_pubkey where ag.account_id = a.id))",
    )
    .bind(issuer)
    .bind(&d.match_claim)
    .fetch_all(&app.pool)
    .await?;
    for id in left {
        revoke::revoke(&app.pool, &app.cfg, id, Kind::Directory, "start").await?;
    }
    // So that `directory confirm` can ask before the first comparison is done.
    for r in app.cfg.member_lists() {
        sqlx::query("insert into member_lists (relay_url) values ($1) on conflict do nothing")
            .bind(&r.url)
            .execute(&app.pool)
            .await?;
    }
    // A change left waiting for a relay that was out of the configuration may
    // not be what the directory says any more. Only those that differ from it
    // are looked at: thousands can wait for a relay that is down. An agent's
    // key still comes off, as it did from the other lists.
    let waiting: Vec<Uuid> = sqlx::query_scalar(
        "select distinct a.id from member_changes m join key_roles k on k.pubkey = m.pubkey and k.role = 'person'
         join accounts a on a.id = k.account_id
         join directory_standing s on s.external_id = a.match_value
         where m.done_at is null and m.overtaken_at is null and a.provider_issuer = $1 and a.match_claim = $2
           and (m.event = 'left') = (s.active and a.status = 'active' and k.retired_at is null
                                     and a.nostr_pubkey is not distinct from k.pubkey)",
    )
    .bind(issuer)
    .bind(&d.match_claim)
    .fetch_all(&app.pool)
    .await?;
    for id in waiting {
        let mut tx = app.pool.begin().await?;
        settle_account(&mut tx, &app.cfg, id, &[]).await?;
        tx.commit().await?;
    }
    Ok(())
}

/// Compares a member list with what the directory said, and queues what
/// differs. `on_list` was read from the relay at `read_at` or later. Returns
/// how many keys were out of place.
pub async fn compare(app: &App, relay: &str, on_list: &HashSet<String>, read_at: i64) -> Result<usize> {
    let Some(d) = &app.cfg.directory else { return Ok(0) };
    let rows: Vec<(Uuid, String, Option<String>, bool, String, String, Option<i64>)> = sqlx::query_as(
        "select a.id, a.status, a.nostr_pubkey, s.active, k.pubkey, k.role, k.retired_at
         from accounts a join directory_standing s on s.external_id = a.match_value
         join key_roles k on k.account_id = a.id
         where a.provider_issuer = $1 and a.match_claim = $2 and not s.held order by a.id",
    )
    .bind(&app.cfg.oidc.issuer)
    .bind(&d.match_claim)
    .fetch_all(&app.pool)
    .await?;
    let differs = |places: &[(String, Event)]| places.iter().any(|(k, e)| (*e == Event::Joined) != on_list.contains(k));
    // Without a lock first: nearly everybody is in place.
    let mut look: Vec<Uuid> = vec![];
    for of_one in rows.chunk_by(|a, b| a.0 == b.0) {
        let (id, status, current, active, ..) = &of_one[0];
        let keys: Vec<Key> = of_one.iter().map(|r| Key { pubkey: r.4.clone(), role: r.5.clone(), retired_at: r.6 }).collect();
        // Retired agents count here too; `off_with_unlink` looks closer below.
        let agents: Vec<String> =
            keys.iter().filter(|k| k.role == "agent" && k.retired_at.is_some()).map(|k| k.pubkey.clone()).collect();
        if differs(&places(*active && status == "active", current.as_deref(), &keys, &agents)) {
            look.push(*id);
        }
    }
    let mut found = 0;
    for id in look {
        let mut tx = app.pool.begin().await?;
        let Some(acct) = lock_account(&mut tx, id).await? else { continue };
        let Some(value) = matched(&app.cfg, &acct) else { continue };
        let Some(who) = standing(&mut tx, value).await?.filter(|s| !s.held) else { continue };
        let keys = keys_of(&mut tx, id).await?;
        let agents_off = off_with_unlink(&mut tx, relay, &keys).await?;
        let now = crate::db::now(&mut *tx).await?;
        for (pubkey, event) in places(who.active && acct.status == "active", acct.nostr_pubkey.as_deref(), &keys, &agents_off) {
            if (event == Event::Joined) == on_list.contains(&pubkey) {
                continue;
            }
            // On its way already, or done after the list was read.
            let last = latest(&mut tx, relay, &pubkey).await?;
            if last.is_some_and(|l| l.event == event.name() && l.done_at.is_none_or(|t| t >= read_at)) {
                continue;
            }
            queue(&mut tx, relay, &pubkey, event, &who, now, true).await?;
            found += 1;
        }
        tx.commit().await?;
    }
    Ok(found)
}

/// Agents' keys that came off this list with `users unlink` and stay off:
/// retired for good, and taken off by this server before.
async fn off_with_unlink(tx: &mut Tx<'_>, relay: &str, keys: &[Key]) -> Result<Vec<String>> {
    let retired: Vec<&str> =
        keys.iter().filter(|k| k.role == "agent" && k.retired_at.is_some()).map(|k| k.pubkey.as_str()).collect();
    Ok(sqlx::query_scalar(
        "select distinct pubkey from member_changes
         where relay_url = $1 and pubkey = any($2) and event = 'left' and overtaken_at is null",
    )
    .bind(relay)
    .bind(retired)
    .fetch_all(&mut **tx)
    .await?)
}

/// A name for one line of a terminal: a directory may send any character.
fn printable(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// The lines `status` prints about the directory: none without one.
pub async fn status_lines(pool: &PgPool, cfg: &Config) -> Result<Vec<String>> {
    let Some(d) = &cfg.directory else { return Ok(vec![]) };
    let (active, inactive): (i64, i64) =
        sqlx::query_as("select count(*) filter (where active), count(*) filter (where not active) from directory_people")
            .fetch_one(pool)
            .await?;
    let mut out = vec![format!("directory: {active} active, {inactive} inactive")];
    let held: i64 = sqlx::query_scalar("select count(*) from directory_standing where held").fetch_one(pool).await?;
    if held > 0 {
        out.push(format!(
            "restored database: {held} people change no member list until the directory says again whether they are active, or you run `directory confirm`"
        ));
    }
    // Whom a leave or a block takes off no list yet.
    let unmatched: i64 = sqlx::query_scalar(
        "select count(*) from accounts where nostr_pubkey is not null
         and (provider_issuer <> $1 or match_claim is distinct from $2 or match_value is null)",
    )
    .bind(&cfg.oidc.issuer)
    .bind(&d.match_claim)
    .fetch_one(pool)
    .await?;
    if unmatched > 0 {
        out.push(format!(
            "not matched: {unmatched} people have a key, and no sign-in of theirs has shown a value for match_claim {} yet, so the directory can't cut them off",
            printable(&d.match_claim)
        ));
    }
    for r in cfg.member_lists() {
        let waiting: i64 = sqlx::query_scalar(
            "select count(*) from member_changes where relay_url = $1 and done_at is null and overtaken_at is null and not owner",
        )
        .bind(&r.url)
        .fetch_one(pool)
        .await?;
        out.push(format!("member list {}: {waiting} waiting", r.url));
        let compared: Option<(Option<i64>, Option<String>)> =
            sqlx::query_as("select compared_at, problem from member_lists where relay_url = $1")
                .bind(&r.url)
                .fetch_optional(pool)
                .await?;
        if let Some((at, Some(problem))) = compared {
            let last = at.map(crate::app::rfc3339).unwrap_or("never".into());
            out.push(format!("comparing {} failed: {problem}; last compared {last}", r.url));
        }
    }
    for r in cfg.member_lists() {
        let owners: Vec<(String, bool)> = sqlx::query_as(
            "select distinct m.user_name, coalesce(s.active, false) from member_changes m
             left join directory_standing s on s.external_id = m.external_id
             where relay_url = $1 and done_at is null and overtaken_at is null and owner order by 1",
        )
        .bind(&r.url)
        .fetch_all(pool)
        .await?;
        for (name, active) in owners {
            // Listed as active: an admin blocked them or retired their key.
            let why = if active { "is blocked or has a new key" } else { "has left" };
            out.push(format!("owner {}: {} {why} but owns the community, so name another owner", r.url, printable(&name)));
        }
    }
    Ok(out)
}

/// What the directory says about one account, for `users show`.
pub async fn show_line(pool: &PgPool, cfg: &Config, acct: &Account) -> Result<Option<String>> {
    let Some(d) = &cfg.directory else { return Ok(None) };
    let Some(value) = matched(cfg, acct) else {
        return Ok(Some(format!("directory: not matched yet; it will be at the next sign-in, by the claim {}", d.match_claim)));
    };
    let mut tx = pool.begin().await?;
    let said = match standing(&mut tx, value).await? {
        None => "never listed".to_string(),
        Some(s) => format!("{} {}", printable(&s.user_name), if s.active { "active" } else { "has left" }),
    };
    Ok(Some(format!("directory: {} {}: {said}", d.match_claim, printable(value))))
}

#[derive(Serialize)]
struct Line<'a> {
    event: &'a str,
    user_name: &'a str,
    external_id: &'a str,
    pubkey: &'a str,
    relay: &'a str,
    due_at: String,
    done_at: Option<String>,
    problem: Option<&'a str>,
}

/// `directory log`: the record, one JSON object per line, oldest first.
pub async fn print_log(pool: &PgPool, cfg: &Config, out: &mut impl Write) -> Result<()> {
    let mut after = 0i64;
    loop {
        let rows: Vec<(i64, String, String, String, String, String, i64, Option<i64>, Option<String>)> = sqlx::query_as(
            "select id, event, user_name, external_id, pubkey, relay_url, due_at, done_at, problem
             from member_changes where id > $1 order by id limit 1000",
        )
        .bind(after)
        .fetch_all(pool)
        .await?;
        let Some(last) = rows.last() else { return Ok(()) };
        after = last.0;
        for (_, event, user_name, external_id, pubkey, relay, due, done, problem) in &rows {
            let kept = cfg.member_lists().any(|r| &r.url == relay);
            let problem = match (done, problem.as_deref()) {
                (Some(_), _) => None,
                (None, Some(p @ (OVERTAKEN | RESTORED))) => Some(p),
                (None, _) if !kept => {
                    Some("not sent: the configuration doesn't have this Buzz server with its operator settings")
                }
                (None, p) => Some(p.unwrap_or(NOT_TRIED)),
            };
            let due_at = crate::app::rfc3339(*due);
            let done_at = done.map(crate::app::rfc3339);
            let line = Line { event, user_name, external_id, pubkey, relay, due_at, done_at, problem };
            let written =
                serde_json::to_writer(&mut *out, &line).map_err(std::io::Error::from).and_then(|_| out.write_all(b"\n"));
            match written {
                // Whoever reads this has seen enough, as `head` does.
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => return Ok(()),
                other => other?,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(pubkey: &str, role: &str, retired_at: Option<i64>) -> Key {
        Key { pubkey: pubkey.into(), role: role.into(), retired_at }
    }

    #[test]
    fn where_the_keys_of_a_listed_person_belong() {
        use Event::*;
        let keys = [key("old", "person", Some(5)), key("now", "person", None), key("bot", "agent", None)];
        let at = |present, agents_off: &[String]| places(present, Some("now"), &keys, agents_off);
        assert_eq!(at(true, &[]), [("old".to_string(), Left), ("now".to_string(), Joined)], "an agent's key is left alone");
        assert_eq!(at(false, &[]), [("old".to_string(), Left), ("now".to_string(), Left), ("bot".to_string(), Left)]);
        assert_eq!(at(true, &["bot".to_string()]).last().unwrap(), &("bot".to_string(), Left), "retired by unlink");
        assert!(places(true, None, &[], &[]).is_empty(), "never signed in: no key to put anywhere");
    }

    #[test]
    fn the_match_value_is_a_string_or_a_whole_number() {
        use serde_json::json;
        let mut cfg: Config = toml::from_str(include_str!("../stack/signin.toml")).unwrap();
        let claims = json!({"sub": "s1", "oid": "o1", "n": 7, "list": ["x"], "blank": " ", "deep": {"id": "d1"}});
        assert_eq!(match_value(&cfg, &claims), None, "no directory");
        for (claim, want) in [
            ("sub", Some("s1")),
            ("oid", Some("o1")),
            ("n", Some("7")),
            ("deep.id", Some("d1")),
            ("list", None),
            ("blank", None),
            ("no", None),
        ] {
            cfg.directory = Some(toml::from_str(&format!("token_files = [\"/t\"]\nmatch_claim = \"{claim}\"")).unwrap());
            assert_eq!(match_value(&cfg, &claims).as_deref(), want, "{claim}");
        }
    }

    #[test]
    fn a_name_keeps_to_its_line() {
        assert_eq!(printable("kim\n\u{1b}[31m"), "kim??[31m");
    }
}
