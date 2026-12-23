//! Rules shared by the API routes (DESIGN.md section 6): JSON denials,
//! raw header checks, bodies read as bytes with a limit, strict parsing.

use axum::body::{Body, Bytes};
use axum::http::header::{HeaderName, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;
use serde_json::Value;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub retry_after: Option<i64>,
    /// A credential was wrong, though the status is not 401.
    pub failed_credential: bool,
}

/// Marks an answer to a wrong credential, for the count of failed credential
/// checks (DESIGN.md section 14). A 401 needs no mark.
#[derive(Clone, Copy)]
pub struct FailedCredential;

impl ApiError {
    pub fn new(status: u16, code: &'static str) -> ApiError {
        ApiError { status: StatusCode::from_u16(status).expect("status"), code, retry_after: None, failed_credential: false }
    }
    pub fn retry(code: &'static str, seconds: i64) -> ApiError {
        ApiError { retry_after: Some(seconds.clamp(1, 3600)), ..ApiError::new(503, code) }
    }
    pub fn bad() -> ApiError {
        ApiError::new(400, "invalid_request")
    }
    pub fn unavailable() -> ApiError {
        ApiError::retry("issuance_unavailable", 5)
    }
    /// A rate limit (DESIGN.md section 14): 429 `rate_limited` with `Retry-After`.
    pub fn limited(seconds: u64) -> ApiError {
        ApiError { retry_after: Some(seconds.clamp(1, 3600) as i64), ..ApiError::new(429, "rate_limited") }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut r = json(self.status, &serde_json::json!({ "error": self.code }));
        if let Some(s) = self.retry_after {
            r.headers_mut().insert("retry-after", HeaderValue::from(s));
        }
        if self.failed_credential {
            r.extensions_mut().insert(FailedCredential);
        }
        r
    }
}

/// Database trouble is always a 503 with `Retry-After` (section 6).
impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> ApiError {
        tracing::warn!(error = %e, "database error");
        ApiError::unavailable()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> ApiError {
        tracing::warn!(error = %e, "internal error");
        ApiError::unavailable()
    }
}

pub type ApiResult = Result<Response, ApiError>;

pub fn json(status: StatusCode, v: &Value) -> Response {
    let mut r = Response::new(Body::from(serde_json::to_vec(v).expect("json")));
    *r.status_mut() = status;
    r.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r
}

pub fn ok(v: Value) -> ApiResult {
    Ok(json(StatusCode::OK, &v))
}

/// All values of a header, as raw values, so a repeat is seen.
pub fn values<'a>(h: &'a HeaderMap, name: &str) -> Vec<&'a HeaderValue> {
    h.get_all(HeaderName::from_bytes(name.as_bytes()).expect("header name")).iter().collect()
}

pub fn has(h: &HeaderMap, name: &str) -> bool {
    !values(h, name).is_empty()
}

pub enum Auth {
    Missing,
    Repeated,
    Bearer(String),
    DPoP,
    Other,
}

/// Reads `Authorization`. The scheme is compared without regard to case.
pub fn authorization(h: &HeaderMap) -> Auth {
    let v = values(h, "authorization");
    match v.len() {
        0 => Auth::Missing,
        1 => {
            let Ok(s) = v[0].to_str() else { return Auth::Other };
            let (scheme, rest) = s.split_once(' ').unwrap_or((s, ""));
            if scheme.eq_ignore_ascii_case("dpop") {
                Auth::DPoP
            } else if scheme.eq_ignore_ascii_case("bearer") {
                let t = rest.trim();
                if t.is_empty() || t.contains(' ') {
                    Auth::Other
                } else {
                    Auth::Bearer(t.to_string())
                }
            } else {
                Auth::Other
            }
        }
        _ => Auth::Repeated,
    }
}

/// Exactly one `Content-Type`, whose media type matches, parameters ignored.
pub fn content_type_is(h: &HeaderMap, expected: &str) -> bool {
    let v = values(h, "content-type");
    if v.len() != 1 {
        return false;
    }
    let Ok(s) = v[0].to_str() else { return false };
    s.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case(expected)
}

pub fn single<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let v = values(h, name);
    if v.len() != 1 {
        return None;
    }
    v[0].to_str().ok()
}

/// Reads the body as bytes with the limit applied before parsing.
pub async fn body(h: &HeaderMap, body: Body, limit: usize) -> Result<Bytes, ApiError> {
    if let Some(len) = single(h, "content-length").and_then(|s| s.parse::<usize>().ok()) {
        if len > limit {
            return Err(ApiError::new(413, "request_too_large"));
        }
    }
    axum::body::to_bytes(body, limit).await.map_err(|_| ApiError::new(413, "request_too_large"))
}

/// Strict JSON: an object with only the struct's fields, each once. serde
/// would also read an array of the values in the fields' order.
pub fn strict_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ApiError> {
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(ApiError::bad());
    }
    serde_json::from_slice::<T>(bytes).map_err(|_| ApiError::bad())
}

/// Parses a form body. Every field must be one of `fields` and appear once;
/// with `exact`, every one of them must appear.
pub fn form(bytes: &[u8], fields: &[&str], exact: bool) -> Result<std::collections::HashMap<String, String>, ApiError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ApiError::bad())?;
    let mut out = std::collections::HashMap::new();
    if text.is_empty() {
        return if exact && !fields.is_empty() { Err(ApiError::bad()) } else { Ok(out) };
    }
    if text.split('&').any(|part| !part.contains('=')) {
        return Err(ApiError::bad());
    }
    for (k, v) in url::form_urlencoded::parse(bytes) {
        if !fields.contains(&k.as_ref()) || out.contains_key(k.as_ref()) {
            return Err(ApiError::bad());
        }
        out.insert(k.into_owned(), v.into_owned());
    }
    if exact && out.len() != fields.len() {
        return Err(ApiError::bad());
    }
    Ok(out)
}

pub fn is_hex64(s: &str) -> bool {
    crate::nostr::is_hex64(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Two {
        a: String,
        b: String,
    }

    #[test]
    fn json_bodies_are_one_strict_object() {
        let good = strict_json::<Two>(b" \n{\"a\": \"1\", \"b\": \"2\"}\n").expect("an object");
        assert_eq!((good.a.as_str(), good.b.as_str()), ("1", "2"));
        for bad in [
            &br#"["1", "2"]"#[..],
            br#" ["1", "2"]"#,
            br#"{"a": "1"}"#,
            br#"{"a": "1", "b": "2", "c": "3"}"#,
            br#"{"a": "1", "a": "1", "b": "2"}"#,
            br#"{"a": "1", "b": 2}"#,
            br#"{"a": "1", "b": "2"} {}"#,
            b"\xef\xbb\xbf{}",
            b"null",
            b"",
        ] {
            let e = strict_json::<Two>(bad).expect_err("refused");
            assert_eq!((e.status.as_u16(), e.code), (400, "invalid_request"));
        }
    }
}
