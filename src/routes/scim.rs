//! The directory's side (DESIGN.md section 19): SCIM 2.0 at `/scim/v2`, for
//! people only. The token comes first, on every path and method, so that a
//! caller without one can't tell what is there. No answer waits for a relay.

use crate::api::{self, Auth};
use crate::app::{hash, AppState};
use crate::directory::{self, Change, Person, WriteError, PERSON_COLS};
use crate::scim::{self, Anchor, ScimError, Shape};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::Response;
use serde_json::Value;
use std::collections::HashMap;
use subtle::{Choice, ConstantTimeEq};
use tokio::sync::Semaphore;
use uuid::Uuid;

/// The most a request's body may hold. A person with every attribute a
/// directory has is a few thousand bytes.
const BODY: usize = 1024 * 1024;

/// Requests worked on at a time. A directory that sends thousands of people
/// in one go leaves database connections for those who sign in meanwhile.
static AT_ONCE: Semaphore = Semaphore::const_new(8);

const NOT_FOUND: ScimError = ScimError::new(404, None, "there is nothing here");
const NO_SUCH_PERSON: ScimError = ScimError::new(404, None, "this person is not listed");
const NO_METHOD: ScimError = ScimError::new(405, None, "this can't be done here");
const NO_GROUPS: ScimError = ScimError::new(501, None, "this server takes people and no groups");
const TAKEN: ScimError = ScimError::new(409, Some("uniqueness"), "another person has this userName or externalId");
const UNAVAILABLE: ScimError = ScimError::new(503, None, "the server can't do this right now; try again");

fn answer(status: u16, body: &Value) -> Response {
    let mut r = api::json(StatusCode::from_u16(status).expect("status"), body);
    r.headers_mut().insert("content-type", HeaderValue::from_static("application/scim+json"));
    r
}

fn refuse(e: ScimError) -> Response {
    let mut r = answer(e.status, &e.body());
    match e.status {
        401 => r.headers_mut().insert("www-authenticate", HeaderValue::from_static("Bearer")),
        503 => r.headers_mut().insert("retry-after", HeaderValue::from_static("5")),
        _ => None,
    };
    r
}

/// Whether the request has one of the tokens. Every one is compared, each in
/// the same time wherever it differs. It takes no database work, so `guard`
/// asks it about an address that is out of failed checks, too.
pub fn known(app: &AppState, h: &HeaderMap) -> bool {
    let (Some(d), Auth::Bearer(token)) = (&app.cfg.directory, api::authorization(h)) else { return false };
    let given = hash(&token);
    d.token_hashes.iter().fold(Choice::from(0), |any, t| any | t.as_slice().ct_eq(given.as_slice())).into()
}

pub async fn handle(State(app): State<AppState>, req: Request) -> Response {
    // One answer to a missing, a wrong and a malformed token.
    if !known(&app, req.headers()) {
        return refuse(ScimError::new(401, None, "a valid bearer token is required"));
    }
    match route(&app, req).await {
        Ok(r) => r,
        Err(WriteError::NotFound) => refuse(NO_SUCH_PERSON),
        Err(WriteError::Taken) => refuse(TAKEN),
        Err(WriteError::Bad(e)) => refuse(e),
        Err(WriteError::Other(e)) => {
            tracing::warn!(error = %describe(&e), "a directory request failed");
            refuse(UNAVAILABLE)
        }
    }
}

/// An error for the log. A database's own message can quote what was sent.
fn describe(e: &anyhow::Error) -> String {
    match e.downcast_ref::<sqlx::Error>().and_then(|e| e.as_database_error()) {
        Some(d) => format!("database error {}", d.code().unwrap_or_default()),
        None => format!("{e:#}"),
    }
}

type Answer = Result<Response, WriteError>;

fn bad<T>(e: ScimError) -> Result<T, WriteError> {
    Err(WriteError::Bad(e))
}

async fn route(app: &AppState, req: Request) -> Answer {
    let (parts, body) = req.into_parts();
    let base = app.cfg.endpoint("/scim/v2");
    let path = parts.uri.path().strip_prefix("/scim/v2").unwrap_or("").trim_matches('/').to_string();
    let query: HashMap<String, String> = url::form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes())
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect();
    let read = parts.method == Method::GET || parts.method == Method::HEAD;
    let (kind, id) = path.split_once('/').unwrap_or((&path, ""));
    match kind.to_ascii_lowercase().as_str() {
        "users" => users(app, &base, &parts.method, id, &query, &parts.headers, body).await,
        "groups" if read && id.is_empty() => Ok(answer(200, &scim::list(vec![], 0, 1))),
        "groups" if read => bad(NOT_FOUND),
        "groups" => bad(NO_GROUPS),
        "serviceproviderconfig" if read && id.is_empty() => Ok(answer(200, &scim::service_provider_config(&base))),
        "resourcetypes" if read => described(id, "User", scim::resource_type(&base)),
        "schemas" if read => described(id, scim::USER, scim::schema(&base)),
        "serviceproviderconfig" | "resourcetypes" | "schemas" => bad(NO_METHOD),
        _ => bad(NOT_FOUND),
    }
}

/// A list of one thing, or the thing itself by its name.
fn described(id: &str, name: &str, thing: Value) -> Answer {
    match id {
        "" => Ok(answer(200, &scim::list(vec![thing], 1, 1))),
        i if i.eq_ignore_ascii_case(name) => Ok(answer(200, &thing)),
        _ => bad(NOT_FOUND),
    }
}

async fn users(
    app: &AppState,
    base: &str,
    method: &Method,
    id: &str,
    query: &HashMap<String, String>,
    headers: &HeaderMap,
    body: Body,
) -> Answer {
    let shape = Shape::new(query.get("attributes").map(String::as_str), query.get("excludedattributes").map(String::as_str));
    // Read before a place is taken, so a slow sender holds up nobody.
    let bytes = match api::body(headers, body, BODY).await {
        Ok(b) => b,
        Err(_) => return bad(ScimError::new(413, None, "the request is too large")),
    };
    let one = |p: &Person, status: u16| {
        let mut r = answer(status, &scim::shown(p, base, &shape));
        if let (201, Ok(at)) = (status, HeaderValue::from_str(&format!("{base}/Users/{}", p.id))) {
            r.headers_mut().insert("location", at);
        }
        r
    };
    let _place = AT_ONCE.acquire().await.map_err(anyhow::Error::from)?;
    if id.is_empty() {
        return match method.as_str() {
            "GET" | "HEAD" => list(app, base, query, &shape).await,
            "POST" => {
                let wanted = scim::person(&bytes).map_err(WriteError::Bad)?;
                let p = directory::change(app, &Change::Create(wanted)).await?.ok_or(WriteError::NotFound)?;
                Ok(one(&p, 201))
            }
            _ => bad(NO_METHOD),
        };
    }
    // Any other id was never given out by this server.
    let id = Uuid::parse_str(id).map_err(|_| WriteError::NotFound)?;
    let change = match method.as_str() {
        "GET" | "HEAD" => {
            let p: Option<Person> = sqlx::query_as(&format!("select {PERSON_COLS} from directory_people where id = $1"))
                .bind(id)
                .fetch_optional(&app.pool)
                .await?;
            return Ok(one(&p.ok_or(WriteError::NotFound)?, 200));
        }
        "PUT" => Change::Put(id, scim::person(&bytes).map_err(WriteError::Bad)?),
        "PATCH" => Change::Patch(id, scim::patch(&bytes).map_err(WriteError::Bad)?),
        "DELETE" => Change::Delete(id),
        _ => return bad(NO_METHOD),
    };
    match directory::change(app, &change).await? {
        Some(p) => Ok(one(&p, 200)),
        None => {
            let mut r = Response::new(Body::empty());
            *r.status_mut() = StatusCode::NO_CONTENT;
            Ok(r)
        }
    }
}

/// A list of people, by a filter and a page of it, in the order they came.
async fn list(app: &AppState, base: &str, query: &HashMap<String, String>, shape: &Shape) -> Answer {
    let number = |name: &str, or: i64| match query.get(name).map(|v| v.trim()) {
        None | Some("") => Ok(or),
        Some(v) => v.parse::<i64>().or(bad(ScimError::new(400, Some("invalidValue"), "startIndex and count must be numbers"))),
    };
    let start = number("startindex", 1)?.max(1);
    let count = number("count", 100)?.clamp(0, scim::MOST);
    let filter = match query.get("filter").filter(|f| !f.trim().is_empty()) {
        Some(f) => Some(scim::filter(f).map_err(WriteError::Bad)?),
        None => None,
    };
    let (page, total): (Vec<Person>, i64) = match &filter {
        None => {
            let total = sqlx::query_scalar("select count(*) from directory_people").fetch_one(&app.pool).await?;
            let page = sqlx::query_as(&format!("select {PERSON_COLS} from directory_people order by seq limit $1 offset $2"))
                .bind(count)
                .bind(start - 1)
                .fetch_all(&app.pool)
                .await?;
            (page, total)
        }
        Some(f) => {
            // By an index where the filter allows it: a directory asks for
            // each person by name before it adds them. No name has a NUL,
            // and Postgres takes none.
            let (cond, value) = match f.anchor() {
                Some(Anchor::UserName(v)) => ("user_name_key = $1", v),
                Some(Anchor::ExternalId(v)) => ("external_id = $1", v),
                None => ("$1 = ''", String::new()),
            };
            let found: Vec<Person> = if value.contains('\0') {
                vec![]
            } else {
                sqlx::query_as(&format!("select {PERSON_COLS} from directory_people where {cond} order by seq"))
                    .bind(value)
                    .fetch_all(&app.pool)
                    .await?
            };
            let found: Vec<Person> = found.into_iter().filter(|p| f.matches(p)).collect();
            let total = found.len() as i64;
            (found.into_iter().skip((start - 1) as usize).take(count as usize).collect(), total)
        }
    };
    Ok(answer(200, &scim::list(page.iter().map(|p| scim::shown(p, base, shape)).collect(), total, start)))
}
