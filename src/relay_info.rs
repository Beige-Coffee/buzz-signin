//! Each relay's information document, read every minute (DESIGN.md sections
//! 7 and 10): its clock against the database's, and whether it offers
//! scheduled messages, which sets how long `watch_signed_out` keeps a token
//! after the last assertion has expired.

use crate::app::App;
use crate::config::{relay_audience, relay_authority, Config};
use anyhow::Result;
use serde_json::Value;
use sqlx::PgPool;

/// What the server assumes for a relay whose document it has never read:
/// NIP-SL's recommended 120 days, plus a day for the release window. The
/// same stands in for a length a `send_later` object leaves out.
pub const ASSUMED_DELTA: i64 = 120 * 86400;
pub const ASSUMED_WINDOW: i64 = 86400;

/// The lengths a document's `send_later` object gives, or None where it
/// has none. Present means offered, whether `accepting` is true or false:
/// a relay that has stopped accepting still sends what is waiting. The
/// top-level `limitation.max_not_before_delta` is for reminders, not this.
pub fn send_later(doc: &Value) -> Option<(i64, i64)> {
    let o = doc.get("send_later")?.as_object()?;
    let lim = o.get("limitation");
    let get = |k: &str| lim.and_then(|l| l.get(k)).and_then(Value::as_i64).filter(|v| *v >= 0);
    Some((get("max_not_before_delta").unwrap_or(ASSUMED_DELTA), get("release_window").unwrap_or(ASSUMED_WINDOW)))
}

#[derive(Debug, Clone, Default)]
pub struct Doc {
    pub read_at: Option<i64>,
    pub clock_offset: Option<i64>,
    pub seen_at: Option<i64>,
    pub delta: Option<i64>,
    pub window: Option<i64>,
}

impl Doc {
    /// How long a message could still wait at this relay, counted from an
    /// assertion's expiry: its lengths while it is counted as offering
    /// scheduled messages, else nothing.
    pub fn watch(&self, now: i64) -> i64 {
        if self.read_at.is_none() {
            return ASSUMED_DELTA + ASSUMED_WINDOW;
        }
        match self.seen_at {
            Some(seen) => {
                let len = self.delta.unwrap_or(ASSUMED_DELTA) + self.window.unwrap_or(ASSUMED_WINDOW);
                if now < seen + len {
                    len
                } else {
                    0
                }
            }
            None => 0,
        }
    }
}

/// The documents of the configured relays, in order; a relay never read
/// has an empty one.
pub async fn docs(pool: &PgPool, cfg: &Config) -> Result<Vec<(String, Doc)>> {
    let mut out = vec![];
    for r in &cfg.relays {
        let row: Option<(Option<i64>, Option<i64>, Option<i64>, Option<i64>, Option<i64>)> = sqlx::query_as(
            "select read_at, clock_offset, send_later_seen_at, max_not_before_delta, release_window
             from relay_documents where relay = $1",
        )
        .bind(&r.url)
        .fetch_optional(pool)
        .await?;
        let d = row
            .map(|(read_at, clock_offset, seen_at, delta, window)| Doc { read_at, clock_offset, seen_at, delta, window })
            .unwrap_or_default();
        out.push((r.url.clone(), d));
    }
    Ok(out)
}

/// The longest time any relay gives (DESIGN.md section 10): how long after the
/// last assertion's expiry `watch_signed_out` keeps a token and checks it.
/// Nothing where no relay offers scheduled messages or has in that time.
pub async fn watch_seconds(pool: &PgPool, cfg: &Config, now: i64) -> Result<i64> {
    Ok(docs(pool, cfg).await?.iter().map(|(_, d)| d.watch(now)).max().unwrap_or(0))
}

/// The time a `Date` header gives, in seconds.
fn http_date(s: &str) -> Option<i64> {
    let at = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc2822).ok()?;
    Some(at.unix_timestamp())
}

/// Fetches one relay's document from its command address, or its public
/// one, with the relay's own host name, as commands go.
/// Returns the document and the relay's `Date`, in seconds.
pub async fn fetch(http: &reqwest::Client, relay: &crate::config::Relay) -> Result<(Value, Option<i64>)> {
    let base = relay.command_url.clone().unwrap_or_else(|| relay_audience(&relay.url));
    let url = format!("{}/info", base.trim_end_matches('/'));
    crate::net::check_url(&url, crate::net::Policy::Relay)?;
    let resp =
        http.get(&url).header("host", relay_authority(&relay.url)).header("accept", "application/nostr+json").send().await?;
    let date = resp.headers().get("date").and_then(|v| v.to_str().ok()).and_then(http_date);
    let status = resp.status();
    if !status.is_success() {
        anyhow::bail!("{url} answered {status}");
    }
    let body = crate::net::read_limited(resp, 256 * 1024).await?;
    Ok((serde_json::from_slice(&body)?, date))
}

/// Reads every relay's document and records what it says.
pub async fn read_all(app: &App) -> Result<()> {
    for r in &app.cfg.relays {
        let Some(http) = app.relay_http.get(&r.url) else { continue };
        let (doc, date) = match fetch(http, r).await {
            Ok(x) => x,
            Err(e) => {
                tracing::debug!(relay = r.url, error = %e, "reading the relay's information document failed");
                continue;
            }
        };
        let now = crate::db::now(&app.pool).await?;
        let sl = send_later(&doc);
        sqlx::query(
            "insert into relay_documents (relay, read_at, clock_offset, send_later_seen_at, max_not_before_delta, release_window)
             values ($1, $2, $3, $4, $5, $6)
             on conflict (relay) do update set read_at = $2, clock_offset = $3,
               send_later_seen_at = coalesce($4, relay_documents.send_later_seen_at),
               max_not_before_delta = greatest(relay_documents.max_not_before_delta, $5),
               release_window = greatest(relay_documents.release_window, $6)",
        )
        .bind(&r.url)
        .bind(now)
        .bind(date.map(|d| d - now))
        .bind(sl.map(|_| now))
        .bind(sl.map(|s| s.0))
        .bind(sl.map(|s| s.1))
        .execute(&app.pool)
        .await?;
    }
    Ok(())
}

/// The warning `status` and `check-config` give (DESIGN.md sections 10 and 11).
pub const UNWATCHED: &str = "warning: a relay offers scheduled messages and watch_signed_out is off: someone who has signed out everywhere and is then removed at the provider keeps the messages they scheduled, which does not meet NIP-FI's rule; turn watch_signed_out on, or take removed people off the relay's member list";

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_date_header() {
        assert_eq!(http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777));
        assert_eq!(http_date("Wed, 23 Dec 2026 19:22:26 GMT"), Some(1_798_053_746));
        for bad in ["", "1994-11-06T08:49:37Z", "Sun, 06 Nov 1994", "Sun, 32 Nov 1994 08:49:37 GMT"] {
            assert_eq!(http_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_send_later_object_and_its_lengths() {
        let main = json!({"limitation": {"max_not_before_delta": 31536000},
            "send_later": {"accepting": false, "limitation": {"max_not_before_delta": 10368000, "release_window": 900}}});
        assert_eq!(send_later(&main), Some((10368000, 900)));
        assert_eq!(send_later(&json!({"limitation": {"max_not_before_delta": 31536000}})), None);
        assert_eq!(send_later(&json!({"send_later": {"accepting": true}})), Some((ASSUMED_DELTA, ASSUMED_WINDOW)));
    }

    #[test]
    fn the_watch_lasts_while_a_relay_is_counted_as_offering() {
        let never = Doc::default();
        assert_eq!(never.watch(1000), ASSUMED_DELTA + ASSUMED_WINDOW);
        let none = Doc { read_at: Some(990), ..Default::default() };
        assert_eq!(none.watch(1000), 0);
        let seen = Doc { read_at: Some(990), seen_at: Some(500), delta: Some(600), window: Some(60), ..Default::default() };
        assert_eq!(seen.watch(1000), 660);
        assert_eq!(seen.watch(1159), 660);
        assert_eq!(seen.watch(1160), 0);
    }
}
