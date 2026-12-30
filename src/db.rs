//! Postgres: the pool, migrations, the database clock, and the values that
//! identify the database where the data lives (DESIGN.md section 14).

use anyhow::{Context, Result};
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use sqlx::{Executor, PgConnection, Postgres, Row};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// The pool. With `refusing`, for the server, each new connection checks
/// the three values and the timeline (DESIGN.md section 14), so a database
/// switched under a running server is noticed at the first connection to
/// it and not only at the next five-second check. A check that fails, as
/// before the migrations have run, changes nothing.
pub async fn connect(url: &str, refusing: Option<Arc<AtomicBool>>) -> Result<PgPool> {
    let opts = PgConnectOptions::from_str(url).context("database_url")?;
    let mut options = PgPoolOptions::new().max_connections(16).acquire_timeout(Duration::from_secs(5));
    if let Some(refusing) = refusing {
        options = options.after_connect(move |conn, _meta| {
            let refusing = refusing.clone();
            Box::pin(async move {
                if let Ok(differ) = check_identity_on(conn).await {
                    if !differ.is_empty() && !refusing.swap(true, Ordering::Relaxed) {
                        tracing::error!(?differ, "a new connection reached a database that is not the one recorded; serving nothing until `recover` or `adopt-database`");
                    }
                }
                if let Ok(Some((before, after))) = check_timeline(conn).await {
                    warn_timeline(before, after);
                }
                Ok(())
            })
        });
    }
    let pool = options.connect_with(opts).await.context("connecting to Postgres")?;
    Ok(pool)
}

pub async fn migrate(pool: &PgPool) -> Result<()> {
    sqlx::migrate!("./migrations").run(pool).await.context("migrations")?;
    Ok(())
}

/// The database clock, in whole seconds. `clock_timestamp()`, not `now()`,
/// so a transaction that waited on a lock reads the time after the wait.
pub async fn now<'e, E: Executor<'e, Database = Postgres>>(e: E) -> Result<i64> {
    let t: i64 = sqlx::query_scalar("select floor(extract(epoch from clock_timestamp()))::bigint").fetch_one(e).await?;
    Ok(t)
}

/// The same in milliseconds, where what came first within a second counts.
pub async fn now_ms<'e, E: Executor<'e, Database = Postgres>>(e: E) -> Result<i64> {
    let t: i64 = sqlx::query_scalar("select floor(extract(epoch from clock_timestamp()) * 1000)::bigint").fetch_one(e).await?;
    Ok(t)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbIdentity {
    pub system_identifier: Option<String>,
    pub database_oid: Option<i64>,
    pub table_oid: Option<i64>,
}

/// A read the database refuses, with permission denied or no such
/// function, is a value that cannot be read. Any other error, such as a
/// passing network error, fails the check instead, so that it is not taken
/// for a changed value (DESIGN.md section 14).
fn readable<T>(r: std::result::Result<T, sqlx::Error>) -> Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(sqlx::Error::Database(d)) if refused_code(d.code().as_deref()) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Postgres's codes for permission denied and for no such function.
fn refused_code(code: Option<&str>) -> bool {
    matches!(code, Some("42501") | Some("42883"))
}

pub async fn read_identity(c: &mut PgConnection) -> Result<DbIdentity> {
    // An ordinary database user may read all three.
    let system_identifier: Option<String> =
        readable(sqlx::query_scalar("select system_identifier::text from pg_control_system()").fetch_one(&mut *c).await)?;
    let database_oid: Option<i64> = readable(
        sqlx::query_scalar("select oid::bigint from pg_database where datname = current_database()").fetch_one(&mut *c).await,
    )?;
    let table_oid: Option<i64> =
        readable(sqlx::query_scalar("select 'server_state'::regclass::oid::bigint").fetch_one(&mut *c).await)?;
    Ok(DbIdentity { system_identifier, database_oid, table_oid })
}

pub async fn recorded_identity(c: &mut PgConnection) -> Result<DbIdentity> {
    let row = sqlx::query("select system_identifier, database_oid, table_oid from server_state where id = 1")
        .fetch_one(&mut *c)
        .await?;
    Ok(DbIdentity { system_identifier: row.get(0), database_oid: row.get(1), table_oid: row.get(2) })
}

pub async fn record_identity(c: &mut PgConnection, id: &DbIdentity) -> Result<()> {
    sqlx::query(
        "update server_state set system_identifier = $1, database_oid = $2, table_oid = $3,
         recorded_at = floor(extract(epoch from clock_timestamp()))::bigint where id = 1",
    )
    .bind(&id.system_identifier)
    .bind(id.database_oid)
    .bind(id.table_oid)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Compares the database's values with the recorded ones. Records them the
/// first time. Returns the names of the values that differ.
pub async fn check_identity(pool: &PgPool) -> Result<Vec<&'static str>> {
    let mut c = pool.acquire().await?;
    check_identity_on(&mut c).await
}

/// `check_identity` on one connection, as each new connection runs it.
pub async fn check_identity_on(c: &mut PgConnection) -> Result<Vec<&'static str>> {
    let current = read_identity(c).await?;
    let recorded = recorded_identity(c).await?;
    // A value never recorded is left out of the comparison and recorded the
    // first time it can be read (DESIGN.md section 14); at first that is all three.
    if (recorded.system_identifier.is_none() && current.system_identifier.is_some())
        || (recorded.database_oid.is_none() && current.database_oid.is_some())
        || (recorded.table_oid.is_none() && current.table_oid.is_some())
    {
        sqlx::query(
            "update server_state set system_identifier = coalesce(system_identifier, $1),
             database_oid = coalesce(database_oid, $2), table_oid = coalesce(table_oid, $3),
             recorded_at = floor(extract(epoch from clock_timestamp()))::bigint where id = 1",
        )
        .bind(&current.system_identifier)
        .bind(current.database_oid)
        .bind(current.table_oid)
        .execute(&mut *c)
        .await?;
    }
    let mut differ = vec![];
    if recorded.system_identifier.is_some() && recorded.system_identifier != current.system_identifier {
        differ.push("system_identifier");
    }
    if recorded.database_oid.is_some() && recorded.database_oid != current.database_oid {
        differ.push("database_oid");
    }
    if recorded.table_oid.is_some() && recorded.table_oid != current.table_oid {
        differ.push("table_oid");
    }
    Ok(differ)
}

/// For each of the three values this database will not let the server
/// read: the read, the right it needs, and what the check misses without
/// it (DESIGN.md section 14).
pub fn unreadable(id: &DbIdentity) -> Vec<String> {
    let mut out = vec![];
    if id.system_identifier.is_none() {
        out.push("system_identifier from pg_control_system() cannot be read: it needs EXECUTE on that function; without it a dump loaded into a fresh server passes the check".to_string());
    }
    if id.database_oid.is_none() {
        out.push("the database's OID cannot be read: it needs SELECT on pg_catalog.pg_database; without it a copy made with CREATE DATABASE ... TEMPLATE passes the check".to_string());
    }
    if id.table_oid.is_none() {
        out.push("the OID of server_state cannot be read: it needs server_state on the search path; without it pg_restore --clean of the table passes the check".to_string());
    }
    out
}

/// The timeline the database writes on, from the name of the WAL file being
/// written: its first eight hex digits (DESIGN.md section 14). It shows a
/// promotion at once. `None` where it cannot be read, as on a standby.
pub async fn read_timeline(c: &mut PgConnection) -> Option<i64> {
    let name: String = sqlx::query_scalar("select pg_walfile_name(pg_current_wal_lsn())").fetch_one(&mut *c).await.ok()?;
    timeline_of(&name)
}

pub fn timeline_of(walfile: &str) -> Option<i64> {
    if walfile.len() != 24 || !walfile.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    i64::from_str_radix(&walfile[..8], 16).ok()
}

/// Records the timeline, and a change of it, in `server_state`. Returns the
/// change, as (before, after), when this call recorded it; another copy of
/// the server may record it first. A change only warns (DESIGN.md section 14).
pub async fn check_timeline(c: &mut PgConnection) -> Result<Option<(i64, i64)>> {
    let Some(current) = read_timeline(c).await else { return Ok(None) };
    let recorded: Option<i64> = sqlx::query_scalar("select timeline from server_state where id = 1").fetch_one(&mut *c).await?;
    match recorded {
        None => {
            sqlx::query("update server_state set timeline = $1 where id = 1 and timeline is null")
                .bind(current)
                .execute(&mut *c)
                .await?;
            Ok(None)
        }
        Some(r) if r == current => Ok(None),
        Some(r) => {
            let done = sqlx::query(
                "update server_state set timeline = $1, timeline_before = $2,
                 timeline_changed_at = floor(extract(epoch from clock_timestamp()))::bigint
                 where id = 1 and timeline = $2",
            )
            .bind(current)
            .bind(r)
            .execute(&mut *c)
            .await?
            .rows_affected();
            Ok((done == 1).then_some((r, current)))
        }
    }
}

/// What a change of timeline may mean, which the server cannot tell apart
/// (DESIGN.md section 14).
pub const TIMELINE_CAUSES: &str = "a failover to a synchronous standby, or to a replica that had caught up, lost nothing and needs no command; a point-in-time restore, or a failover to a replica that had fallen behind, may have lost changes, a revocation among them, and needs `buzz-signin recover`";

pub fn warn_timeline(before: i64, after: i64) {
    tracing::warn!(before, after, "the database is on a new timeline; serving goes on: {TIMELINE_CAUSES}");
}

pub async fn key_counter<'e, E: Executor<'e, Database = Postgres>>(e: E) -> Result<i64> {
    Ok(sqlx::query_scalar("select key_counter from server_state where id = 1").fetch_one(e).await?)
}

pub async fn audit<'e, E: Executor<'e, Database = Postgres>>(
    e: E,
    account: Option<uuid::Uuid>,
    action: &str,
    detail: serde_json::Value,
) -> Result<()> {
    sqlx::query(
        "insert into audit_events (at, account_id, action, detail)
         values (floor(extract(epoch from clock_timestamp()))::bigint, $1, $2, $3)",
    )
    .bind(account)
    .bind(action)
    .bind(detail)
    .execute(e)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_timeline_is_the_first_eight_hex_digits_of_the_wal_file() {
        assert_eq!(timeline_of("000000010000000000000003"), Some(1));
        assert_eq!(timeline_of("0000000A00000002000000FF"), Some(10));
        assert_eq!(timeline_of("00000002000000000000000"), None);
        assert_eq!(timeline_of("0000000200000000000000GG"), None);
        assert_eq!(timeline_of(""), None);
    }

    #[test]
    fn only_a_refused_read_is_a_value_that_cannot_be_read() {
        assert!(refused_code(Some("42501")));
        assert!(refused_code(Some("42883")));
        assert!(!refused_code(Some("57P01"))); // the server was shut down
        assert!(!refused_code(Some("08006"))); // connection failure
        assert!(!refused_code(None));
        assert!(readable::<i64>(Err(sqlx::Error::PoolTimedOut)).is_err());
        assert_eq!(readable(Ok(5i64)).unwrap(), Some(5));
    }
}
