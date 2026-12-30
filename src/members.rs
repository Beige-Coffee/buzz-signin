//! Telling the relays who belongs on their member lists (DESIGN.md section
//! 19), through Buzz's operator API: `POST` and `GET
//! /operator/communities/members`, each request signed with the operator's
//! key (NIP-98). `directory.rs` says what is to change; this file sends it
//! until the relay confirms it, and reads each list to compare it.

use crate::app::{App, AppState};
use crate::config::Relay;
use crate::directory;
use anyhow::{bail, Result};
use reqwest::Method;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::time::Duration;
use tokio::task::JoinSet;
use tokio::time::Instant;

const PATH: &str = "/operator/communities/members";
/// Requests under way at one relay at a time.
const AT_ONCE: usize = 8;
/// A change that was not confirmed is due again after this long. With the
/// longest request (10 s) and the worker's pause that stays under a minute.
/// With hundreds waiting for a relay that fails, each also waits its turn
/// (`worker`).
const AGAIN: i64 = 30;
/// A claim outlasts the longest request. One whose process was killed runs
/// out, and another process or the next start takes the change up.
const CLAIM: i64 = 20;
/// How long after it was sent a request may still be acted on: the relay
/// takes a signature for 120 seconds by its own clock, which may be as much
/// behind, and then has to get to it.
pub const STRAY_SECONDS: i64 = 270;
/// How long an app waits for its person's join before it gets its assertion
/// anyway.
const APP_WAITS: Duration = Duration::from_secs(5);

/// What came of one request.
#[derive(Debug, PartialEq)]
enum Reply {
    Ok(Value),
    /// It never reached the relay.
    NotSent(String),
    /// The relay may or may not have acted on it.
    Lost(String),
    /// The relay refused it: status, code, and what that means.
    Refused {
        status: u16,
        code: String,
        problem: String,
    },
}

impl Reply {
    fn problem(&self) -> Option<&str> {
        match self {
            Reply::Ok(_) => None,
            Reply::NotSent(p) | Reply::Lost(p) | Reply::Refused { problem: p, .. } => Some(p),
        }
    }
}

/// A refusal in plain words, for `directory log` and `status`.
fn refusal(status: u16, code: &str) -> String {
    match (status, code) {
        (409, "is_owner") => "this key owns the community, so name another owner".into(),
        (401, _) => "the Buzz server refused the signature: operator_origin must be exactly its RELAY_OPERATOR_API_ORIGIN, and the two clocks must agree within two minutes".into(),
        (403, "community_not_served") => "the Buzz server doesn't serve the community that community_id names".into(),
        (403, _) => "the key in operator_key_file is not an operator of this Buzz server".into(),
        (404, "community_not_found") => "the Buzz server has no community with this community_id".into(),
        (404 | 405, _) => "the Buzz server has no operator API for members at this address: it may be too old, or the address wrong".into(),
        (429, _) => "the Buzz server asked for fewer requests".into(),
        (503, "revoke_incomplete") => "off the member list, but the Buzz server has not closed every open connection yet".into(),
        (s, _) => format!("the Buzz server answered {s}"),
    }
}

/// One signed request to a relay's operator API, at its `command_url` when it
/// has one and at `operator_origin` otherwise. The relay checks the signature
/// against `operator_origin` either way, and knows the route by that host.
async fn call(http: &reqwest::Client, relay: &Relay, method: Method, query: &str, body: Option<Value>, now: i64) -> Reply {
    let Some(op) = relay.operator() else { return Reply::NotSent("no operator settings".into()) };
    let base = relay.command_url.as_deref().unwrap_or(op.origin).trim_end_matches('/');
    let url = format!("{base}{PATH}{query}");
    if let Err(e) = crate::net::check_url(&url, crate::net::Policy::Relay) {
        return Reply::NotSent(e.to_string());
    }
    let body = body.map(|b| b.to_string());
    let signed_for = format!("{}{PATH}{query}", op.origin);
    let auth = crate::nostr::nip98_header(op.keys, method.as_str(), &signed_for, body.as_deref().map(str::as_bytes), now);
    let host = op.origin.split_once("://").map_or(op.origin, |o| o.1);
    let mut req = http.request(method, &url).header("host", host).header("authorization", auth);
    if let Some(b) = body {
        req = req.header("content-type", "application/json").body(b);
    }
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) if e.is_connect() => return Reply::NotSent("the Buzz server can't be reached".into()),
        Err(e) if e.is_timeout() => return Reply::Lost("the Buzz server didn't answer in time".into()),
        Err(_) => return Reply::Lost("the connection to the Buzz server broke off".into()),
    };
    let status = resp.status().as_u16();
    let Ok(raw) = crate::net::read_limited(resp, 1024 * 1024).await else {
        return Reply::Lost("the Buzz server's answer broke off".into());
    };
    let answer: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    if status == 200 {
        return Reply::Ok(answer);
    }
    let code = answer.get("code").and_then(Value::as_str).unwrap_or("").to_string();
    Reply::Refused { status, problem: refusal(status, &code), code }
}

/// One page of a relay's member list: the keys, and where the next begins.
async fn page(
    http: &reqwest::Client,
    relay: &Relay,
    after: Option<&str>,
    limit: usize,
    now: i64,
) -> Result<(Vec<String>, Option<String>)> {
    let Some(op) = relay.operator() else { bail!("no operator settings") };
    let after_param = after.map(|a| format!("&after={a}")).unwrap_or_default();
    let query = format!("?community_id={}&limit={limit}{after_param}", op.community);
    let answer = match call(http, relay, Method::GET, &query, None, now).await {
        Reply::Ok(v) => v,
        other => bail!("{}", other.problem().unwrap_or("no answer")),
    };
    let unreadable = "the Buzz server's member list can't be read: its answer has another form";
    let Some(members) = answer.get("members").and_then(Value::as_array) else { bail!(unreadable) };
    let mut keys = vec![];
    for m in members {
        match m.get("pubkey").and_then(Value::as_str) {
            Some(k) => keys.push(k.to_ascii_lowercase()),
            None => bail!(unreadable),
        }
    }
    let next = match answer.get("next_after") {
        Some(Value::String(s)) if crate::nostr::is_hex64(s) && after.is_none_or(|a| s.as_str() > a) => Some(s.clone()),
        Some(Value::Null) => None,
        // Without a readable end the list isn't whole, and nobody is judged
        // by half a list.
        _ => bail!(unreadable),
    };
    Ok((keys, next))
}

/// Whether the operator API answers, for `check-config`.
pub async fn probe(http: &reqwest::Client, relay: &Relay) -> Result<()> {
    page(http, relay, None, 1, time::OffsetDateTime::now_utc().unix_timestamp()).await.map(|_| ())
}

/// A change this process has claimed.
#[derive(sqlx::FromRow, Debug)]
struct Claimed {
    id: i64,
    event: String,
    pubkey: String,
    /// When it was claimed, which tells this claim from any other.
    sent_at: i64,
}

/// Claims up to `n` changes that are due. A leave goes before a join, so it
/// doesn't wait behind the first few thousand people, and that goes for one
/// that is sent once more, too. Such a change stays due until the relay has
/// confirmed it after the last moment an earlier request could take effect.
async fn claim(app: &App, relay: &str, n: usize) -> Result<Vec<Claimed>> {
    let now = crate::db::now(&app.pool).await?;
    Ok(sqlx::query_as(
        "update member_changes set claimed_until = $2 + $4, lost_at = coalesce(sent_at, lost_at), sent_at = $2
         where id in (
            select id from member_changes
            where relay_url = $1 and overtaken_at is null and next_attempt_at <= $2
              and (claimed_until is null or claimed_until <= $2) and (done_at is null or stray_until is not null)
            order by (event = 'joined'), (done_at is not null), next_attempt_at, id
            limit $3 for update skip locked)
         returning id, event, pubkey, sent_at",
    )
    .bind(relay)
    .bind(now)
    .bind(n as i64)
    .bind(CLAIM)
    .fetch_all(&app.pool)
    .await?)
}

/// Sends one claimed change and records what came of it. Returns whether the
/// relay deals with such requests now, so that the next may follow at once.
async fn send(app: &App, relay_url: &str, c: &Claimed) -> Result<bool> {
    let (Some(relay), Some(http)) = (app.cfg.relay(relay_url), app.relay_http.get(relay_url)) else {
        bail!("relay {relay_url} is not configured")
    };
    let Some(op) = relay.operator() else { bail!("relay {relay_url} has no operator settings") };
    // Still this process's to send, and not overtaken since: a computer that
    // slept in between must not send what is out of date.
    let now: Option<i64> = sqlx::query_scalar(
        "select t.now from member_changes, (select floor(extract(epoch from clock_timestamp()))::bigint as now) t
         where id = $1 and sent_at = $2 and overtaken_at is null and (done_at is null or stray_until is not null)
           and t.now < $2 + $3",
    )
    .bind(c.id)
    .bind(c.sent_at)
    .bind(CLAIM / 2)
    .fetch_optional(&app.pool)
    .await?;
    let Some(now) = now else { return Ok(true) };
    // Nothing read from a database other than the recorded one is sent.
    if app.refusing() {
        bail!("the database is not the one recorded");
    }
    let action = if c.event == "joined" { "add" } else { "remove" };
    let body = json!({ "community_id": op.community, "pubkey": c.pubkey, "action": action });
    let mut reply = call(http, relay, Method::POST, "", Some(body), now).await;
    // Only the relay's own confirmation counts, not a 200 from something else.
    if let Reply::Ok(v) = &reply {
        let ours =
            v.get("pubkey").and_then(Value::as_str) == Some(c.pubkey.as_str()) && v.get("changed").is_some_and(Value::is_boolean);
        if !ours {
            reply = Reply::Lost("something other than the Buzz server's operator API answered".into());
        }
    }
    let ok = matches!(reply, Reply::Ok(_));
    let changed = matches!(&reply, Reply::Ok(v) if v.get("changed") == Some(&Value::Bool(true)));
    let owner = matches!(&reply, Reply::Refused { status: 409, code, .. } if code == "is_owner");
    // After a server error or a proxy's, the request may still have its effect.
    let known = match &reply {
        Reply::Ok(_) | Reply::NotSent(_) => true,
        Reply::Lost(_) => false,
        Reply::Refused { status, .. } => *status < 500,
    };
    // Anything else is likely to be the same for the next change.
    let answered = match &reply {
        Reply::Ok(_) => true,
        Reply::Refused { status, code, .. } => *status == 409 || code == "revoke_incomplete",
        _ => false,
    };
    let now = crate::db::now(&app.pool).await?;
    sqlx::query(
        "update member_changes set attempts = attempts + 1,
           claimed_until = case when sent_at = $8 then null else claimed_until end,
           lost_at = case when $3 then lost_at else greatest(lost_at, $8) end,
           sent_at = case when sent_at = $8 then null else sent_at end,
           stray_until = case when $4 and stray_until <= $8 then null else stray_until end,
           next_attempt_at = $2 + case when done_at is not null then 15 when $4 then 5 else $7 end,
           done_at = case when $4 and ($9 or done_at is null) then $2 else done_at end,
           owner = case when $4 then false else owner or $5 end,
           problem = case when $4 or done_at is not null then null when overtaken_at is not null then problem else $6 end
         where id = $1",
    )
    .bind(c.id)
    .bind(now)
    .bind(known)
    .bind(ok)
    .bind(owner)
    .bind(reply.problem())
    .bind(AGAIN)
    .bind(c.sent_at)
    .bind(changed)
    .execute(&app.pool)
    .await?;
    match reply.problem() {
        None => tracing::info!(change = c.id, relay = relay_url, action, "member list changed"),
        Some(problem) => tracing::warn!(change = c.id, relay = relay_url, action, problem, "member list change not confirmed"),
    }
    Ok(answered)
}

/// Sends one relay's changes for as long as the server runs. Every relay has
/// a worker of its own, so one that is down holds up no other. Up to
/// `AT_ONCE` requests are under way, and a slow one holds up only its own
/// place. While the relay gives no answer, or refuses this server altogether, new
/// requests go out at a pace that keeps asking it without flooding it.
pub async fn worker(app: AppState, relay: String) {
    let mut due = app.due.subscribe();
    let mut under_way: JoinSet<bool> = JoinSet::new();
    let mut quiet_until = Instant::now();
    loop {
        let mut pause = Duration::from_secs(2);
        if !app.refusing() && Instant::now() >= quiet_until && under_way.len() < AT_ONCE {
            match claim(&app, &relay, AT_ONCE - under_way.len()).await {
                Ok(rows) => {
                    for c in rows {
                        let (app, relay) = (app.clone(), relay.clone());
                        under_way.spawn(async move {
                            send(&app, &relay, &c).await.unwrap_or_else(|e| {
                                tracing::warn!(relay, change = c.id, error = %e, "sending a member list change failed");
                                false
                            })
                        });
                    }
                }
                Err(e) => tracing::warn!(relay, error = %e, "looking for member list changes failed"),
            }
        } else if quiet_until > Instant::now() {
            pause = quiet_until - Instant::now();
        }
        tokio::select! {
            Some(done) = under_way.join_next(), if !under_way.is_empty() => {
                quiet_until = Instant::now();
                if !done.unwrap_or(false) {
                    quiet_until += Duration::from_secs(2);
                }
            }
            changed = due.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            _ = tokio::time::sleep(pause) => {}
        }
    }
}

/// Reads one relay's member list at once and then at every interval, and
/// queues what differs. A list that could not be read is tried again within
/// a minute, however long the interval.
pub async fn comparer(app: AppState, relay: String) {
    let every = Duration::from_secs(app.cfg.directory.as_ref().map(|d| d.compare_interval_seconds).unwrap_or(3600));
    loop {
        if app.refusing() {
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        // Read first: a comparison asked for from here on is one more.
        let asked = asked_for(&app, &relay).await;
        let result = compare(&app, &relay).await;
        let problem = match &result {
            Ok(0) => None,
            Ok(found) => {
                tracing::warn!(relay, found, "the member list differed from the directory; putting it right");
                app.wake();
                None
            }
            Err(e) => {
                tracing::warn!(relay, error = %format!("{e:#}"), "the member list could not be compared");
                Some(format!("{e:#}"))
            }
        };
        let noted = sqlx::query(
            "insert into member_lists (relay_url, compared_at, problem)
             values ($1, case when $2::text is null then floor(extract(epoch from clock_timestamp()))::bigint end, $2)
             on conflict (relay_url) do update
             set compared_at = coalesce(excluded.compared_at, member_lists.compared_at), problem = excluded.problem",
        )
        .bind(&relay)
        .bind(&problem)
        .execute(&app.pool)
        .await;
        if let Err(e) = noted {
            tracing::debug!(relay, error = %e, "the comparison could not be recorded");
        }
        let next = Instant::now() + if problem.is_some() { every.min(Duration::from_secs(30)) } else { every };
        while Instant::now() < next {
            tokio::time::sleep((next - Instant::now()).min(Duration::from_secs(3))).await;
            if asked_for(&app, &relay).await.is_some_and(|n| Some(n) != asked) {
                break;
            }
        }
    }
}

/// How often `directory confirm` has asked for a comparison of this list.
/// None when the database can't be asked now.
async fn asked_for(app: &App, relay: &str) -> Option<i64> {
    sqlx::query_scalar("select coalesce((select asked from member_lists where relay_url = $1), 0)")
        .bind(relay)
        .fetch_one(&app.pool)
        .await
        .ok()
}

async fn compare(app: &App, relay_url: &str) -> Result<usize> {
    let (Some(relay), Some(http)) = (app.cfg.relay(relay_url), app.relay_http.get(relay_url)) else { return Ok(0) };
    let read_at = crate::db::now(&app.pool).await?;
    let mut on_list = HashSet::new();
    let mut after: Option<String> = None;
    loop {
        let now = crate::db::now(&app.pool).await?;
        let (keys, next) = page(http, relay, after.as_deref(), 500, now).await?;
        on_list.extend(keys);
        match next {
            Some(n) => after = Some(n),
            None => break,
        }
    }
    if app.refusing() {
        bail!("the database is not the one recorded");
    }
    directory::compare(app, relay_url, &on_list, read_at).await
}

/// Before an app gets its assertion for a relay: sees to it that its person
/// is on that relay's member list, for as long as an app may wait. An answer
/// of any kind ends the wait. What is left undone, the worker goes on with.
pub async fn before_assertion(app: &AppState, relay: &str, pubkey: &str) {
    if !app.cfg.member_lists().any(|r| r.url == relay) {
        return;
    }
    // A task of its own: a request cut short would leave its outcome unknown.
    let task = tokio::spawn({
        let (app, relay, pubkey) = (app.clone(), relay.to_string(), pubkey.to_string());
        async move { join_now(&app, &relay, &pubkey).await }
    });
    match tokio::time::timeout(APP_WAITS, task).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(e))) => tracing::warn!(relay, error = %e, "a join could not be sent before the assertion; it follows"),
        Ok(Err(e)) => tracing::warn!(relay, error = %e, "a join stopped before the assertion; it follows"),
        Err(_) => tracing::warn!(relay, "the Buzz server took too long for a join; the assertion goes out and the join follows"),
    }
}

async fn join_now(app: &App, relay: &str, pubkey: &str) -> Result<()> {
    let give_up = Instant::now() + APP_WAITS;
    while Instant::now() < give_up {
        let row: Option<i64> = sqlx::query_scalar(
            "select id from member_changes
             where relay_url = $1 and pubkey = $2 and event = 'joined' and done_at is null and overtaken_at is null",
        )
        .bind(relay)
        .bind(pubkey)
        .fetch_optional(&app.pool)
        .await?;
        let Some(id) = row else { return Ok(()) };
        let mine: Option<Claimed> = sqlx::query_as(
            "update member_changes m set claimed_until = t.now + $2, lost_at = coalesce(sent_at, lost_at), sent_at = t.now
             from (select floor(extract(epoch from clock_timestamp()))::bigint as now) t
             where id = $1 and done_at is null and overtaken_at is null and (claimed_until is null or claimed_until <= t.now)
             returning id, event, pubkey, sent_at",
        )
        .bind(id)
        .bind(CLAIM)
        .fetch_optional(&app.pool)
        .await?;
        if let Some(c) = mine {
            send(app, relay, &c).await?;
            return Ok(());
        }
        // The worker is sending it.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_says_what_to_do_about_it() {
        assert!(refusal(409, "is_owner").contains("name another owner"));
        assert!(refusal(401, "").contains("operator_origin"));
        assert!(refusal(403, "not_operator").contains("operator_key_file"));
        assert!(refusal(404, "community_not_found").contains("community_id"));
        assert!(refusal(404, "").contains("too old"));
        assert!(refusal(500, "").contains("500"));
    }

    #[test]
    fn a_change_that_waits_alone_goes_out_again_within_a_minute() {
        // The pause after an answer that failed, the longest request, the
        // worker's own pauses.
        const { assert!(AGAIN + 10 + 2 + 2 < 60) };
        // A claim outlasts its request.
        const { assert!(CLAIM > 10) };
    }
}
