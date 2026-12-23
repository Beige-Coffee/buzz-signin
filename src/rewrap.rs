//! `keys rewrap` (DESIGN.md section 7): re-seals every stored secret under the
//! first master secret, while the server runs, and counts what each master
//! secret still seals.

use crate::seal::{Purpose, Sealer};
use anyhow::Result;
use sqlx::PgPool;
use std::collections::BTreeMap;

/// A column that holds sealed values, the key of its row, and the purpose
/// and place the values are sealed for (DESIGN.md section 7).
struct Column {
    table: &'static str,
    /// The rows whose value can still be used. A revoked signing key's is
    /// never opened again (`signing::load`), so `keys rewrap` leaves it.
    rows: &'static str,
    key: &'static str,
    /// The cast that turns the key, read as text, back into its type.
    cast: &'static str,
    column: &'static str,
    purpose: Purpose,
}

const COLUMNS: [Column; 2] = [
    Column {
        table: "signing_keys",
        rows: "state <> 'revoked'",
        key: "kid",
        cast: "",
        column: "private_sealed",
        purpose: Purpose::Signing,
    },
    Column { table: "accounts", rows: "true", key: "id", cast: "::uuid", column: "refresh_sealed", purpose: Purpose::Refresh },
];

#[derive(Debug, Default)]
pub struct Outcome {
    /// Rows sealed again under the first master secret.
    pub rewrapped: u64,
    /// Rows already under it.
    pub already: u64,
    /// Rows that changed between the read and the write, and were read again.
    pub read_again: u64,
    /// Rows that no listed master secret opens. They are left as they are.
    pub unopened: u64,
}

pub async fn rewrap(pool: &PgPool, sealer: &Sealer) -> Result<Outcome> {
    let first = sealer.first_id();
    let mut out = Outcome::default();
    for c in &COLUMNS {
        let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(&format!(
            "select {key}::text, {col} from {table} where {col} is not null and {rows} order by 1",
            key = c.key,
            col = c.column,
            table = c.table,
            rows = c.rows
        ))
        .fetch_all(pool)
        .await?;
        for (key, mut sealed) in rows {
            loop {
                if Sealer::sealed_by(&sealed) == Some(first) {
                    out.already += 1;
                    break;
                }
                let plain = match sealer.open(c.purpose, &[c.table, &key], &sealed) {
                    Ok(p) => p,
                    Err(e) => {
                        tracing::warn!(table = c.table, key, error = %e, "a sealed value no listed master secret opens; left as it is");
                        out.unopened += 1;
                        break;
                    }
                };
                let again = sealer.seal(c.purpose, &[c.table, &key], &plain);
                // Written back only if the row still holds what was read, so
                // a refresh token a provider check replaced in the meantime
                // is never put back (DESIGN.md section 7).
                let done = sqlx::query(&format!(
                    "update {table} set {col} = $1 where {key} = $2{cast} and {col} = $3",
                    table = c.table,
                    col = c.column,
                    key = c.key,
                    cast = c.cast
                ))
                .bind(&again)
                .bind(&key)
                .bind(&sealed)
                .execute(pool)
                .await?
                .rows_affected();
                if done == 1 {
                    out.rewrapped += 1;
                    break;
                }
                out.read_again += 1;
                let now: Option<Option<Vec<u8>>> = sqlx::query_scalar(&format!(
                    "select {col} from {table} where {key} = $1{cast}",
                    col = c.column,
                    table = c.table,
                    key = c.key,
                    cast = c.cast
                ))
                .bind(&key)
                .fetch_optional(pool)
                .await?;
                match now.flatten() {
                    Some(v) => sealed = v,
                    None => break, // the row or its value is gone
                }
            }
        }
    }
    Ok(out)
}

/// How many stored values each master secret seals, by its identifier,
/// with every listed secret shown, and those sealed under a secret that is
/// not listed. `keys rewrap` and `status` print it (DESIGN.md section 7).
pub async fn counts(pool: &PgPool, sealer: &Sealer) -> Result<Vec<String>> {
    let mut by: BTreeMap<String, i64> = sealer.ids().into_iter().map(|id| (id, 0)).collect();
    for c in &COLUMNS {
        let rows: Vec<(Option<Vec<u8>>, i64)> = sqlx::query_as(&format!(
            "select substring({col} from 2 for 4), count(*) from {table} where {col} is not null and {rows} group by 1",
            col = c.column,
            table = c.table,
            rows = c.rows
        ))
        .fetch_all(pool)
        .await?;
        for (id, n) in rows {
            *by.entry(id.map(hex::encode).unwrap_or_default()).or_default() += n;
        }
    }
    let ids = sealer.ids();
    Ok(by
        .into_iter()
        .map(|(id, n)| match ids.iter().position(|i| *i == id) {
            Some(0) => format!("stored secrets sealed under master secret {id} (the first, which seals): {n}"),
            Some(_) => format!("stored secrets sealed under master secret {id}: {n}"),
            None => format!("stored secrets sealed under master secret {id}, which is not listed and opens nothing: {n}"),
        })
        .collect())
}
