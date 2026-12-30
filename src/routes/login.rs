//! Browser login (DESIGN.md 6.1): `GET /v1/login/start`, the provider's
//! callback, and the answer to the "Continue as ...?" page. Nothing is
//! stored for an attempt: it lives in a sealed cookie. Every redirect back
//! to the app carries `iss` and the app's `state`.

use crate::app::{lock_account, random_token, AppState};
use crate::config::Confirm;
use crate::oidc::AuthRequest;
use crate::seal::Purpose;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use subtle::ConstantTimeEq;
use uuid::Uuid;

const COOKIE_PREFIX: &str = "__Host-bsi-login-";
/// Under `dev_insecure`, over plain http, where a browser would refuse the
/// `__Host-` prefix and the `Secure` attribute (DESIGN.md section 14).
const INSECURE_COOKIE_PREFIX: &str = "bsi-login-";

fn cookie_prefix(app: &AppState) -> &'static str {
    if app.cfg.dev_insecure {
        INSECURE_COOKIE_PREFIX
    } else {
        COOKIE_PREFIX
    }
}
const ATTEMPT_SECONDS: i64 = 600;

/// The end of the sign-in mark's hold: 11 minutes after the login attempt
/// began, by the start time in its cookie (DESIGN.md section 10).
fn hold_until(start: i64) -> i64 {
    start + crate::checker::HOLD_SECONDS
}
/// The audit action of a sign-in refused for bringing no refresh token for
/// an account that has none; `status` counts them.
pub const WITHOUT_REFRESH_TOKEN: &str = "sign-in-without-refresh-token";
/// The audit action of a sign-in the person cancelled on the "Continue as
/// ...?" page.
const CANCELLED: &str = "sign-in-cancelled";
/// How far the provider's clock may be behind the database's, in seconds,
/// when the page judges whether the provider just made the person log in:
/// the leeway the ID token's own times get (`oidc.rs`, `v.leeway`).
const CLOCK_ALLOWANCE: i64 = 60;
const ENDED: &str = "This sign-in has ended or was started in another browser. Start again from the app.";
const NOT_VALID: &str = "This sign-in link is not valid. Start again from the app.";

#[derive(Serialize, Deserialize)]
struct Attempt {
    return_to: String,
    challenge: String,
    verifier: String,
    nonce: String,
    start: i64,
    /// `start` in milliseconds, for a leave within the same second
    /// (`directory::has_left`). 0 in a cookie from before version 0.2.0.
    #[serde(default)]
    start_ms: i64,
    app_state: Option<String>,
    prompt_login: bool,
    /// This attempt has been to the provider for its consent screen already
    /// (`second_trip`), which happens at most once.
    #[serde(default)]
    consent_asked: bool,
    /// This attempt has been back to the provider for a new login already
    /// (`fresh_trip`), which happens at most once; any later trip in it asks
    /// for `auth_time` again.
    #[serde(default)]
    fresh_asked: bool,
    /// The sign-in waits on the "Continue as ...?" page (`confirm_page`).
    #[serde(default)]
    pending: Option<Pending>,
}

/// A sign-in the provider has finished that waits for the person's answer
/// on the "Continue as ...?" page. Its code is made with the page and kept
/// only here, sealed, until the person continues; then it is stored, and
/// its two minutes start (`confirm`).
#[derive(Serialize, Deserialize)]
struct Pending {
    /// The id of the cookie the provider's answer came back to. The code is
    /// stored under it, so one attempt still yields one code (DESIGN.md 6.1).
    attempt: String,
    account: Uuid,
    /// The account's counter when the provider answered. A block or a
    /// revocation since moves it, and the sign-in is refused.
    counter: i64,
    auth_time: Option<i64>,
    code: String,
    /// The value the page's form must send back.
    form: String,
}

/// What a sign-in that reached the account's transaction comes to.
enum Outcome {
    /// Signed in: the login code for the app.
    Code(String),
    /// Signed in, but the person is asked "Continue as ...?" before the code
    /// goes to the app (`confirm_page`). The code is not stored yet.
    AskFirst { account: Uuid, counter: i64, code: String },
    /// Refused, with the error code for the app.
    Refused(&'static str),
    /// Google sent no refresh token for an account that has none: one more
    /// trip, for its consent screen (`second_trip`).
    SecondTrip,
    /// The account was unlinked after this provider login: one more trip,
    /// for a new login (`fresh_trip`).
    FreshTrip,
    /// The provider login is not newer than the unlink, and a trip back
    /// would not change that: refused, with the page that names the way out
    /// (`old_login_page`). `auth_time_sent`: the ID token gave a time.
    OldLogin { auth_time_sent: bool },
    /// No refresh token for an account that has none, after the second trip
    /// where the preset has one: refused, and counted in `status`.
    WithoutRefreshToken,
}

/// What a sign-in does about the refresh token (DESIGN.md 6.1 and 10).
#[derive(Debug, PartialEq, Eq)]
enum RefreshStep {
    Go,
    SecondTrip,
    Refuse,
}

/// Where refresh tokens are required, a sign-in that brought none, for an
/// account that has none, goes back to the provider once where the preset
/// does that (Google), and is refused otherwise or after that trip.
fn refresh_step(required: bool, brought: bool, held: bool, second_trip: bool, consent_asked: bool) -> RefreshStep {
    if !required || brought || held {
        RefreshStep::Go
    } else if second_trip && !consent_asked {
        RefreshStep::SecondTrip
    } else {
        RefreshStep::Refuse
    }
}

fn page(text: &str) -> Response {
    let mut r = Response::new(Body::from(format!("{text}\n")));
    *r.status_mut() = StatusCode::BAD_REQUEST;
    r.headers_mut().insert("content-type", HeaderValue::from_static("text/plain; charset=utf-8"));
    r
}

fn redirect(to: &str, cookies: &[String]) -> Response {
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::SEE_OTHER;
    r.headers_mut().insert("location", HeaderValue::from_str(to).expect("location"));
    for c in cookies {
        r.headers_mut().append("set-cookie", HeaderValue::from_str(c).expect("cookie"));
    }
    r
}

fn description(code: &str) -> &'static str {
    match code {
        "access_denied" => "Sign-in was refused.",
        "temporarily_unavailable" => "Sign-in is unavailable for now. Try again in a few minutes.",
        "invalid_request" => "The sign-in request was not valid.",
        _ => "Sign-in failed.",
    }
}

fn back_to_app(app: &AppState, return_to: &str, app_state: Option<&str>, params: &[(&str, &str)]) -> String {
    let mut u = url::Url::parse(return_to).expect("checked return_to");
    {
        let mut q = u.query_pairs_mut();
        for (k, v) in params {
            q.append_pair(k, v);
        }
        q.append_pair("iss", &app.cfg.public_url);
        if let Some(s) = app_state {
            q.append_pair("state", s);
        }
    }
    u.to_string()
}

fn error_back(app: &AppState, a: &Attempt, code: &str, cookies: &[String]) -> Response {
    let to = back_to_app(app, &a.return_to, a.app_state.as_deref(), &[("error", code), ("error_description", description(code))]);
    redirect(&to, cookies)
}

/// `return_to` must be `http` with host exactly `127.0.0.1` or `[::1]`, or
/// one of the operator's app callbacks, the same whole string
/// (`config::check_app_callback`).
fn check_return_to(raw: &str, app_callbacks: &[String]) -> bool {
    if raw.len() > 512 {
        return false;
    }
    if app_callbacks.iter().any(|c| c == raw) {
        return true;
    }
    let rest = if let Some(r) = raw.strip_prefix("http://127.0.0.1") {
        r
    } else if let Some(r) = raw.strip_prefix("http://[::1]") {
        r
    } else {
        return false;
    };
    if !(rest.is_empty() || rest.starts_with(':') || rest.starts_with('/')) {
        return false;
    }
    let Ok(u) = url::Url::parse(raw) else { return false };
    u.scheme() == "http"
        && u.username().is_empty()
        && u.password().is_none()
        && u.query().is_none()
        && u.fragment().is_none()
        && u.port() != Some(0)
        && matches!(u.host_str(), Some("127.0.0.1") | Some("[::1]"))
}

/// 32 bytes as 43 base64url characters, or the same with one `=`.
fn decode_challenge(s: &str) -> Option<Vec<u8>> {
    let body = match s.len() {
        43 => s,
        44 if s.ends_with('=') => &s[..43],
        _ => return None,
    };
    let bytes = B64U.decode(body).ok()?;
    (bytes.len() == 32 && B64U.encode(&bytes) == body).then_some(bytes)
}

fn query_map(q: &str) -> Option<HashMap<String, String>> {
    let mut m = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
        if m.insert(k.into_owned(), v.into_owned()).is_some() {
            return None;
        }
    }
    Some(m)
}

fn rand_b64(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut b);
    B64U.encode(b)
}

/// The login cookies this request carries: (name, start, id, value).
fn login_cookies(req: &Request, prefix: &str) -> Vec<(String, i64, String, String)> {
    let mut out = vec![];
    for v in req.headers().get_all("cookie") {
        let Ok(s) = v.to_str() else { continue };
        for part in s.split(';') {
            let Some((name, value)) = part.trim().split_once('=') else { continue };
            let Some(rest) = name.strip_prefix(prefix) else { continue };
            let Some((start, id)) = rest.split_once('-') else { continue };
            let Ok(start) = start.parse::<i64>() else { continue };
            out.push((name.to_string(), start, id.to_string(), value.to_string()));
            if out.len() >= 16 {
                return out;
            }
        }
    }
    out
}

fn set_cookie(app: &AppState, name: &str, value: &str, max_age: i64) -> String {
    let secure = if app.cfg.dev_insecure { "" } else { " Secure;" };
    format!("{name}={value}; HttpOnly;{secure} Path=/; SameSite=Lax; Max-Age={max_age}")
}

pub async fn start(State(app): State<AppState>, req: Request) -> Response {
    let Some(q) = query_map(req.uri().query().unwrap_or("")) else {
        return page("A parameter was repeated.");
    };
    let Some(return_to) = q.get("return_to").filter(|r| check_return_to(r, &app.cfg.app_callbacks)).cloned() else {
        return page("The return address is not one this server accepts.");
    };
    let app_state = q.get("state").cloned();
    let mut a = Attempt {
        return_to,
        challenge: String::new(),
        verifier: rand_b64(32),
        nonce: rand_b64(16),
        start: 0,
        start_ms: 0,
        app_state: app_state.clone(),
        prompt_login: q.get("prompt").map(|p| p == "login").unwrap_or(false),
        consent_asked: false,
        fresh_asked: false,
        pending: None,
    };
    if app_state.as_ref().map(|s| s.len() > 512).unwrap_or(false) {
        a.app_state = None;
        return error_back(&app, &a, "invalid_request", &[]);
    }
    if q.contains_key("dpop_jkt") || q.get("handoff_challenge_method").map(|m| m.as_str()) != Some("S256") {
        return error_back(&app, &a, "invalid_request", &[]);
    }
    let Some(challenge) = q.get("handoff_challenge").and_then(|c| decode_challenge(c)) else {
        return error_back(&app, &a, "invalid_request", &[]);
    };
    a.challenge = B64U.encode(challenge);
    let Ok(start_ms) = crate::db::now_ms(&app.pool).await else {
        return error_back(&app, &a, "temporarily_unavailable", &[]);
    };
    (a.start, a.start_ms) = (start_ms / 1000, start_ms);
    let id = rand_b64(16);
    let pkce = B64U.encode(Sha256::digest(a.verifier.as_bytes()));
    let request = AuthRequest {
        state: &id,
        nonce: &a.nonce,
        pkce_challenge: &pkce,
        prompt_login: a.prompt_login,
        consent_for: None,
        fresh_login: false,
    };
    let url = match app.provider.authorization_url(&request).await {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(error = %e, "provider discovery failed");
            return error_back(&app, &a, "temporarily_unavailable", &[]);
        }
    };
    let mut cookies = vec![];
    let mut existing = login_cookies(&req, cookie_prefix(&app));
    if existing.len() >= 5 {
        existing.sort_by_key(|c| c.1);
        for c in existing.iter().take(existing.len() - 4) {
            cookies.push(set_cookie(&app, &c.0, "", 0));
        }
    }
    tracing::info!(attempt = %id, "login started");
    to_provider(&app, &a, &id, &url, cookies)
}

/// The attempt sealed in its cookie, named for its start and `id`.
fn sealed_cookie(app: &AppState, a: &Attempt, id: &str) -> String {
    let name = format!("{}{}-{id}", cookie_prefix(app), a.start);
    let sealed = app.sealer.seal(Purpose::LoginCookie, &[&app.cfg.public_url, &name], &serde_json::to_vec(a).expect("json"));
    set_cookie(app, &name, &B64U.encode(sealed), ATTEMPT_SECONDS)
}

/// Seals the attempt in its cookie, named for its start and `id`, and sends
/// the browser to the provider at `url`, after `cookies` (removals).
fn to_provider(app: &AppState, a: &Attempt, id: &str, url: &str, mut cookies: Vec<String>) -> Response {
    cookies.push(sealed_cookie(app, a, id));
    redirect(url, &cookies)
}

/// The second trip (DESIGN.md 6.1): Google sent no refresh token and the
/// account has none, so the browser goes to Google once more, for its
/// consent screen, which gives one, with the same account offered. The
/// attempt keeps its `return_to`, challenge and start, so it still ends 10
/// minutes after it began; its state, nonce and verifier are new. The app's
/// prompt=login is not asked again: the person signed in a moment ago. The
/// answer is checked like any other, and on its own.
async fn second_trip(app: &AppState, first: &Attempt, subject: &str, clear: Vec<String>) -> Response {
    let a = Attempt {
        return_to: first.return_to.clone(),
        challenge: first.challenge.clone(),
        verifier: rand_b64(32),
        nonce: rand_b64(16),
        start: first.start,
        start_ms: first.start_ms,
        app_state: first.app_state.clone(),
        prompt_login: false,
        consent_asked: true,
        fresh_asked: first.fresh_asked,
        pending: None,
    };
    let id = rand_b64(16);
    let pkce = B64U.encode(Sha256::digest(a.verifier.as_bytes()));
    let request = AuthRequest {
        state: &id,
        nonce: &a.nonce,
        pkce_challenge: &pkce,
        prompt_login: false,
        consent_for: Some(subject),
        fresh_login: a.fresh_asked,
    };
    let url = match app.provider.authorization_url(&request).await {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(error = %e, "provider discovery failed");
            return error_back(app, &a, "temporarily_unavailable", &clear);
        }
    };
    tracing::info!(attempt = %id, "login goes back to the provider for its consent screen");
    to_provider(app, &a, &id, &url, clear)
}

/// The trip for a new login (DESIGN.md 6.1): the account was unlinked
/// after the provider login this answer carries, or the answer gives no
/// `auth_time`, and the provider takes that request (`trip_for_new_login`).
/// The browser goes back to the provider once, with
/// `prompt=login` and `max_age=0`, under a new cookie that keeps the
/// attempt's `return_to`, challenge and start, as `second_trip` does. The
/// answer is checked like any other, and on its own.
async fn fresh_trip(app: &AppState, first: &Attempt, clear: Vec<String>) -> Response {
    let a = Attempt {
        return_to: first.return_to.clone(),
        challenge: first.challenge.clone(),
        verifier: rand_b64(32),
        nonce: rand_b64(16),
        start: first.start,
        start_ms: first.start_ms,
        app_state: first.app_state.clone(),
        prompt_login: true,
        consent_asked: first.consent_asked,
        fresh_asked: true,
        pending: None,
    };
    let id = rand_b64(16);
    let pkce = B64U.encode(Sha256::digest(a.verifier.as_bytes()));
    let request = AuthRequest {
        state: &id,
        nonce: &a.nonce,
        pkce_challenge: &pkce,
        prompt_login: true,
        consent_for: None,
        fresh_login: true,
    };
    let url = match app.provider.authorization_url(&request).await {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(error = %e, "provider discovery failed");
            return error_back(app, &a, "temporarily_unavailable", &clear);
        }
    };
    tracing::info!(attempt = %id, "login goes back to the provider for a new login");
    to_provider(app, &a, &id, &url, clear)
}

/// Whether a provider login is recent enough: after `users unlink` it must
/// be later than the unlink, by the ID token's `auth_time`; a token without
/// `auth_time` is not.
fn fresh_enough(after: Option<i64>, auth_time: Option<&serde_json::Value>) -> bool {
    let Some(cut) = after else { return true };
    match auth_time.and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64))) {
        Some(t) => t > cut,
        None => false,
    }
}

/// Whether a sign-in whose provider login is not newer than the unlink goes
/// back to the provider for a new login (DESIGN.md 6.1): once, and only to a
/// provider that takes that request. Otherwise, as after that trip, the
/// browser gets the page that names the way out (`old_login_page`).
fn trip_for_new_login(takes_new_login: bool, fresh_asked: bool) -> bool {
    takes_new_login && !fresh_asked
}

/// How a `return_to` reaches the app (RFC 8252 section 7). `check_return_to`
/// has passed it, so plain `http` is loopback, and anything else that is
/// not `https` is a listed private-use scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Callback {
    /// `http` on a loopback address: whatever program on the computer
    /// listens there.
    Loopback,
    /// A claimed `https` URL: the phone opens it only in the app that holds
    /// the domain (section 7.2).
    Claimed,
    /// A private-use scheme (section 7.1), which any app may register.
    PrivateUse,
}

fn callback_kind(return_to: &str) -> Callback {
    if return_to.starts_with("http://") {
        Callback::Loopback
    } else if return_to.starts_with("https://") {
        Callback::Claimed
    } else {
        Callback::PrivateUse
    }
}

/// Whether the provider made the person log in during this sign-in: the ID
/// token's `auth_time` is no earlier than the attempt's start, less
/// `CLOCK_ALLOWANCE`. A token without `auth_time` does not show it.
fn logged_in_during(start: i64, auth_time: Option<i64>) -> bool {
    auth_time.is_some_and(|t| t >= start - CLOCK_ALLOWANCE)
}

/// Whether the person is asked "Continue as ...?" before the code goes to
/// the app (DESIGN.md 6.1): for a private-use callback, and for loopback
/// where `loopback` is set, as `mode` says. A claimed `https` callback
/// never needs it.
fn confirm_due(mode: Confirm, loopback: bool, kind: Callback, during: bool) -> bool {
    let covered = match kind {
        Callback::PrivateUse => true,
        Callback::Loopback => loopback,
        Callback::Claimed => false,
    };
    covered
        && match mode {
            Confirm::WhenSilent => !during,
            Confirm::Always => true,
            Confirm::Never => false,
        }
}

/// How the page names the person: the email the rules read, else the
/// provider's username for them, else their name.
fn shown_as(email: Option<&str>, claims: &serde_json::Value) -> Option<String> {
    let claim = |k: &str| claims.get(k).and_then(|v| v.as_str());
    [email, claim("preferred_username"), claim("name")]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|s| !s.is_empty())
        .map(|s| s.chars().take(200).collect())
}

/// The host of a URL, for the page: empty when it has none.
fn host_of(raw: &str) -> String {
    url::Url::parse(raw).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default()
}

/// How the page for a login older than the unlink names the provider:
/// Google by name, any other by its issuer's host.
fn provider_name(oidc: &crate::config::Oidc) -> String {
    if oidc.preset == "google" {
        "Google".into()
    } else {
        host_of(&oidc.issuer)
    }
}

/// Text made safe for HTML, in an element or a quoted attribute.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// The page's style, which its policy allows by hash (`page_policy`).
const PAGE_STYLE: &str = "body{font:16px/1.5 system-ui,sans-serif;margin:0;padding:2rem 1rem}\
main{max-width:30rem;margin:0 auto}h1{font-size:1.4rem;overflow-wrap:anywhere}\
form{display:flex;gap:.75rem;margin-top:1.5rem}button{flex:1;font:inherit;padding:.75rem;border-radius:.5rem}";

/// The page's content security policy: its own style and nothing else, and
/// no frames. It sets no `form-action`: some browsers apply that to the
/// redirect that follows the form, and the code goes to the app by one.
fn page_policy() -> String {
    use base64::engine::general_purpose::STANDARD;
    let style = STANDARD.encode(Sha256::digest(PAGE_STYLE.as_bytes()));
    format!("default-src 'none'; style-src 'sha256-{style}'; base-uri 'none'; frame-ancestors 'none'")
}

/// The page itself, with every value escaped. It never holds the code: the
/// form names the cookie that does, and carries the value it checks.
fn confirm_html(who: Option<&str>, relays: &str, provider: &str, id: &str, form: &str) -> String {
    let heading = match who {
        Some(w) => format!("Continue as {}?", escape(w)),
        None => "Continue signing in?".to_string(),
    };
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<title>Continue signing in?</title>\n<style>{PAGE_STYLE}</style>\n</head>\n<body>\n<main>\n\
<h1>{heading}</h1>\n\
<p>An app on this device asked to sign you in to {relays} with your account at {provider}.</p>\n\
<p>If you just started signing in, choose Continue. If you did not, choose Cancel, and the app gets nothing.</p>\n\
<form method=\"post\" action=\"/v1/login/continue\">\n\
<input type=\"hidden\" name=\"attempt\" value=\"{id}\">\n\
<input type=\"hidden\" name=\"form\" value=\"{form}\">\n\
<button type=\"submit\" name=\"choice\" value=\"continue\">Continue</button>\n\
<button type=\"submit\" name=\"choice\" value=\"cancel\">Cancel</button>\n\
</form>\n</main>\n</body>\n</html>\n",
        relays = escape(relays),
        provider = escape(provider),
        id = escape(id),
        form = escape(form),
    )
}

/// The "Continue as ...?" page (DESIGN.md 6.1). The sign-in waits, sealed in
/// a new cookie under a new id, for the person to continue or cancel
/// (`confirm`). The cookie the provider's answer came back to is removed
/// (`cookies`). The new one keeps the attempt's `return_to`, challenge and
/// start, so the sign-in still ends 10 minutes after it began.
fn confirm_page(app: &AppState, first: &Attempt, pending: Pending, who: Option<&str>, mut cookies: Vec<String>) -> Response {
    let form = pending.form.clone();
    let a = Attempt {
        return_to: first.return_to.clone(),
        challenge: first.challenge.clone(),
        verifier: String::new(),
        nonce: String::new(),
        start: first.start,
        start_ms: first.start_ms,
        app_state: first.app_state.clone(),
        prompt_login: first.prompt_login,
        consent_asked: first.consent_asked,
        fresh_asked: first.fresh_asked,
        pending: Some(pending),
    };
    let id = rand_b64(16);
    cookies.push(sealed_cookie(app, &a, &id));
    tracing::info!(attempt = %id, "login waits for the person to continue");
    let relays = app.cfg.relays.iter().map(|r| host_of(&r.url)).collect::<Vec<_>>().join(", ");
    let body = confirm_html(who, &relays, &host_of(&app.cfg.oidc.issuer), &id, &form);
    html_page(body, &cookies)
}

/// A page of this server's own: its style and nothing else, and no frames
/// (`page_policy`), with these `set-cookie` headers.
fn html_page(body: String, cookies: &[String]) -> Response {
    let mut r = Response::new(Body::from(body));
    let h = r.headers_mut();
    h.insert("content-type", HeaderValue::from_static("text/html; charset=utf-8"));
    h.insert("content-security-policy", HeaderValue::from_str(&page_policy()).expect("policy"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    for c in cookies {
        h.append("set-cookie", HeaderValue::from_str(c).expect("cookie"));
    }
    r
}

/// What the app is told with `access_denied` when the provider's login is
/// older than the unlink: this server's own fixed text, as for every error.
const SIGN_IN_AGAIN: &str = "Sign out at your sign-in provider in this browser, then sign in again with your password.";
const ASK_AN_ADMIN: &str =
    "Your sign-in provider did not say when you last signed in. Ask your administrator to let you sign in again.";

/// The page for a sign-in whose provider login is older than the unlink
/// (DESIGN.md 6.1), with every value escaped. It names the way out: sign out
/// at the provider in this browser and sign in again with the password, or,
/// when the provider sent no `auth_time`, ask an administrator. Its link
/// takes the browser to the app with `access_denied`, so the app's sign-in
/// ends. No form and no script.
fn old_login_html(provider: &str, google: bool, auth_time_sent: bool, back: &str) -> String {
    let p = escape(provider);
    let (heading, text) = if auth_time_sent {
        let every = if google { " That signs out every Google account in this browser." } else { "" };
        (
            format!("Sign in again at {p}"),
            format!(
                "<p>This browser is still signed in at {p} with a login from before a change to your account, \
so this server cannot use it to sign you in.</p>\n\
<p>Sign out of {p} in this browser.{every} Then start again from the app, and sign in at {p} with your password.</p>\n"
            ),
        )
    } else {
        (
            "Ask your administrator".to_string(),
            format!(
                "<p>{p} did not say when you last signed in, so this server cannot tell a new login \
from one made before a change to your account.</p>\n\
<p>Ask your administrator to let you sign in again.</p>\n"
            ),
        )
    };
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<title>Sign in again</title>\n<style>{PAGE_STYLE}</style>\n</head>\n<body>\n<main>\n\
<h1>{heading}</h1>\n{text}<p><a href=\"{back}\">Back to the app</a></p>\n</main>\n</body>\n</html>\n",
        back = escape(back),
    )
}

/// Refuses a sign-in whose provider login is older than the unlink with the
/// page that names the way out (DESIGN.md 6.1), as 403. Nothing of the
/// sign-in is kept, and the attempt's cookie is removed (`cookies`).
fn old_login_page(app: &AppState, a: &Attempt, auth_time_sent: bool, cookies: &[String]) -> Response {
    let text = if auth_time_sent { SIGN_IN_AGAIN } else { ASK_AN_ADMIN };
    let back = back_to_app(app, &a.return_to, a.app_state.as_deref(), &[("error", "access_denied"), ("error_description", text)]);
    let google = app.cfg.oidc.preset == "google";
    let mut r = html_page(old_login_html(&provider_name(&app.cfg.oidc), google, auth_time_sent, &back), cookies);
    *r.status_mut() = StatusCode::FORBIDDEN;
    r
}

/// `r` with these `set-cookie` headers added.
fn with_cookies(mut r: Response, cookies: &[String]) -> Response {
    for c in cookies {
        r.headers_mut().append("set-cookie", HeaderValue::from_str(c).expect("cookie"));
    }
    r
}

/// Stores the login code for `account` under the attempt's id, with the
/// account's counter and the handoff challenge, for two minutes from `now`.
/// False when the attempt has a code already: one cookie yields one code.
async fn store_code(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    attempt: &str,
    account: Uuid,
    counter: i64,
    challenge: &str,
    code: &str,
    now: i64,
) -> anyhow::Result<bool> {
    let challenge = B64U.decode(challenge)?;
    let inserted = sqlx::query(
        "insert into login_codes (code_hash, attempt_id, account_id, auth_counter, challenge, expires_at, created_at)
         values ($1, $2, $3, $4, $5, $6, $7) on conflict do nothing",
    )
    .bind(crate::app::hash(code))
    .bind(attempt)
    .bind(account)
    .bind(counter)
    .bind(challenge)
    .bind(now + 120)
    .bind(now)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(inserted == 1)
}

/// The answer to the "Continue as ...?" page: `POST /v1/login/continue`, a
/// form with the id of the cookie that holds the sign-in (`attempt`), the
/// page's value (`form`) and `choice`, `continue` or `cancel`. Only the
/// browser that holds the cookie can answer: the cookie is `SameSite=Lax`,
/// which a post from another site does not carry, and the value must match
/// the one sealed in it. A browser that says the post came from elsewhere
/// (`Sec-Fetch-Site`) is refused before anything is read.
///
/// Continue stores the code made with the page, its two minutes starting
/// now, and sends the browser to the app with it. A second post from the
/// same page, such as a double click, finds the code stored and sends the
/// same one again. Cancel sends the app `access_denied`. The account is
/// checked again under its lock, so a block or a revocation since the
/// provider's answer refuses the sign-in.
pub async fn confirm(State(app): State<AppState>, req: Request) -> Response {
    if req.headers().get("sec-fetch-site").is_some_and(|v| v.as_bytes() != b"same-origin") {
        return page(ENDED);
    }
    if !crate::api::content_type_is(req.headers(), "application/x-www-form-urlencoded") {
        return page(NOT_VALID);
    }
    let found = login_cookies(&req, cookie_prefix(&app));
    let (parts, body) = req.into_parts();
    let Ok(bytes) = crate::api::body(&parts.headers, body, 1024).await else {
        return page(NOT_VALID);
    };
    let Some(q) = std::str::from_utf8(&bytes).ok().and_then(query_map) else {
        return page("A parameter was repeated.");
    };
    let (Some(id), Some(form), Some(choice)) = (q.get("attempt"), q.get("form"), q.get("choice")) else {
        return page(NOT_VALID);
    };
    let Some((name, _, _, value)) = found.into_iter().find(|c| c.2 == *id) else {
        return page(ENDED);
    };
    let Some(a) = open_attempt(&app, &name, &value) else {
        return page(ENDED);
    };
    let Some(p) = a.pending.as_ref() else {
        return page(ENDED);
    };
    let same: bool = p.form.as_bytes().ct_eq(form.as_bytes()).into();
    if !same {
        return page(ENDED);
    }
    let clear = vec![set_cookie(&app, &name, "", 0)];
    // Checked at the start; checked again in case the app callbacks changed.
    if !check_return_to(&a.return_to, &app.cfg.app_callbacks) {
        return with_cookies(page(ENDED), &clear);
    }
    let Ok(now) = crate::db::now(&app.pool).await else {
        return error_back(&app, &a, "temporarily_unavailable", &clear);
    };
    if now - a.start > ATTEMPT_SECONDS {
        return with_cookies(page("This sign-in took too long. Start again from the app."), &clear);
    }
    match choice.as_str() {
        "continue" => {}
        "cancel" => {
            tracing::info!(attempt = %p.attempt, "the person cancelled a sign-in on the Continue page");
            let detail = json!({ "attempt": p.attempt });
            if let Err(e) = crate::db::audit(&app.pool, Some(p.account), CANCELLED, detail).await {
                tracing::warn!(error = %e, "the cancellation could not be recorded");
            }
            return error_back(&app, &a, "access_denied", &clear);
        }
        _ => return page(NOT_VALID),
    }
    let result: anyhow::Result<bool> = async {
        let mut tx = app.pool.begin().await?;
        let now = crate::db::now(&mut *tx).await?;
        let Some(acct) = lock_account(&mut tx, p.account).await? else {
            return Ok(false);
        };
        if acct.status != "active" || acct.auth_counter != p.counter {
            return Ok(false);
        }
        if store_code(&mut tx, &p.attempt, p.account, p.counter, &a.challenge, &p.code, now).await? {
            let detail = json!({ "attempt": p.attempt, "auth_time": p.auth_time, "confirmed": true });
            crate::db::audit(&mut *tx, Some(p.account), "login", detail).await?;
        }
        tx.commit().await?;
        Ok(true)
    }
    .await;
    match result {
        Ok(true) => {
            let to = back_to_app(&app, &a.return_to, a.app_state.as_deref(), &[("code", &p.code)]);
            redirect(&to, &clear)
        }
        Ok(false) => error_back(&app, &a, "access_denied", &clear),
        Err(e) => {
            tracing::warn!(error = %e, "sign-in could not be recorded");
            error_back(&app, &a, "temporarily_unavailable", &clear)
        }
    }
}

/// The attempt in the login cookie `name`, if this server sealed it.
fn open_attempt(app: &AppState, name: &str, value: &str) -> Option<Attempt> {
    B64U.decode(value.as_bytes())
        .ok()
        .and_then(|raw| app.sealer.open(Purpose::LoginCookie, &[&app.cfg.public_url, name], &raw).ok())
        .and_then(|pt| serde_json::from_slice::<Attempt>(&pt).ok())
}

/// A login start or provider callback over its rate limit (DESIGN.md section 14).
/// The browser goes back to the app with `temporarily_unavailable`, the
/// app's `state` and `iss`, as for a database or provider outage, when the
/// return address can be checked without database work and is one this
/// server accepts: the login start names it, and the callback's attempt
/// cookie holds it. Anything else gets the 429 with `Retry-After`: a
/// browser is never sent to an address that is not checked and accepted
/// (RFC 6749, section 4.1.2.1). So does an answer to the "Continue as
/// ...?" page, whose cookie is named in its form, which is not read here.
pub fn limited(app: &AppState, req: &Request, wait: u64) -> Response {
    let back = match req.uri().path() {
        "/v1/login/start" => limited_start(app, req),
        "/oidc/callback" => limited_callback(app, req),
        _ => None,
    };
    back.unwrap_or_else(|| crate::api::ApiError::limited(wait).into_response())
}

fn limited_start(app: &AppState, req: &Request) -> Option<Response> {
    let q = query_map(req.uri().query().unwrap_or(""))?;
    let return_to = q.get("return_to").filter(|r| check_return_to(r, &app.cfg.app_callbacks))?;
    // A state too long for the login start is not sent back, as there.
    let state = q.get("state").map(String::as_str).filter(|s| s.len() <= 512);
    let code = "temporarily_unavailable";
    Some(redirect(&back_to_app(app, return_to, state, &[("error", code), ("error_description", description(code))]), &[]))
}

fn limited_callback(app: &AppState, req: &Request) -> Option<Response> {
    let q = query_map(req.uri().query().unwrap_or(""))?;
    let state = q.get("state")?;
    let (name, _, _, value) = login_cookies(req, cookie_prefix(app)).into_iter().find(|c| &c.2 == state)?;
    let a = open_attempt(app, &name, &value)?;
    // Checked at the start; checked again in case the app callbacks changed.
    // A sign-in waiting on the "Continue as ...?" page is the page's.
    if !check_return_to(&a.return_to, &app.cfg.app_callbacks) || a.pending.is_some() {
        return None;
    }
    Some(error_back(app, &a, "temporarily_unavailable", &[set_cookie(app, &name, "", 0)]))
}

pub async fn callback(State(app): State<AppState>, req: Request) -> Response {
    let Some(q) = query_map(req.uri().query().unwrap_or("")) else {
        return page("A parameter was repeated.");
    };
    let Some(state) = q.get("state").cloned() else {
        return page("This sign-in link is not valid. Start again from the app.");
    };
    let found = login_cookies(&req, cookie_prefix(&app)).into_iter().find(|c| c.2 == state);
    let Some((name, _, _, value)) = found else {
        return page("This sign-in has ended or was started in another browser. Start again from the app.");
    };
    let Some(a) = open_attempt(&app, &name, &value) else {
        return page("This sign-in has ended or was started in another browser. Start again from the app.");
    };
    // A sign-in waiting on the "Continue as ...?" page is answered only there
    // (`confirm`); its cookie is left for the page.
    if a.pending.is_some() {
        return page(ENDED);
    }
    let clear = vec![set_cookie(&app, &name, "", 0)];
    // Checked at the start; checked again in case the app callbacks changed.
    if !check_return_to(&a.return_to, &app.cfg.app_callbacks) {
        return with_cookies(page(ENDED), &clear);
    }
    let Ok(now) = crate::db::now(&app.pool).await else {
        return error_back(&app, &a, "temporarily_unavailable", &clear);
    };
    if now - a.start > ATTEMPT_SECONDS {
        let mut r = page("This sign-in took too long. Start again from the app.");
        r.headers_mut().append("set-cookie", HeaderValue::from_str(&clear[0]).expect("cookie"));
        return r;
    }
    if let Some(err) = q.get("error") {
        // Whoever opens this address writes this text: it is cut, and logged
        // with its line breaks escaped.
        let err: String = err.chars().take(100).collect();
        tracing::info!(provider_error = ?err, "provider sent an error");
        return error_back(&app, &a, "access_denied", &clear);
    }
    let disc = match app.provider.discovery().await {
        Ok(d) => d,
        Err(_) => return error_back(&app, &a, "temporarily_unavailable", &clear),
    };
    // RFC 9207 on the provider's own answer, where it says it sends `iss`.
    let iss = q.get("iss");
    if (disc.authorization_response_iss_parameter_supported && iss.is_none())
        || iss.map(|i| i != &app.cfg.oidc.issuer).unwrap_or(false)
    {
        tracing::warn!("provider callback without the right iss");
        return error_back(&app, &a, "access_denied", &clear);
    }
    let Some(code) = q.get("code") else {
        return error_back(&app, &a, "server_error", &clear);
    };
    let tokens = match app.provider.exchange_code(code, &a.verifier).await {
        Ok(t) => t,
        Err(e) => {
            let msg = e.to_string();
            tracing::warn!(error = ?msg, "code exchange with the provider failed");
            let code = if msg.contains("answered") { "server_error" } else { "temporarily_unavailable" };
            return error_back(&app, &a, code, &clear);
        }
    };
    let Some(id_token) = tokens.id_token.as_deref() else {
        return error_back(&app, &a, "server_error", &clear);
    };
    let claims = match app.provider.validate_id_token(id_token, Some(&a.nonce), None).await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "ID token failed validation");
            return error_back(&app, &a, "server_error", &clear);
        }
    };
    // From the signed ID token itself, before any claims from userinfo.
    let auth_time = claims.get("auth_time").cloned();
    // Kept in the audit, so an operator can see whether a provider sends
    // auth_time and what it says.
    let auth_secs = auth_time.as_ref().and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)));
    let subject = claims.get("sub").and_then(|s| s.as_str()).unwrap_or("").to_string();
    if subject.is_empty() {
        return error_back(&app, &a, "server_error", &clear);
    }
    // Whom the directory says has left is refused before anything else is
    // done for them, and so is a sign-in begun before they left and came back
    // (DESIGN.md section 19). Checked again under the locks.
    let matched = crate::directory::match_value(&app.cfg, &claims);
    match crate::directory::refuse_left(&app.pool, &app.cfg, &subject, matched.as_deref(), a.start_ms).await {
        Ok(false) => {}
        Ok(true) => {
            tracing::info!("a sign-in was refused: the directory says this person has left, or had since it began");
            app.wake();
            return error_back(&app, &a, "access_denied", &clear);
        }
        Err(e) => {
            tracing::warn!(error = %e, "the directory's record could not be read at a sign-in");
            return error_back(&app, &a, "temporarily_unavailable", &clear);
        }
    }
    let issuer = app.cfg.oidc.issuer.clone();
    let found: Result<Option<(Uuid, String, Option<i64>)>, sqlx::Error> =
        sqlx::query_as("select id, status, fresh_login_after from accounts where provider_issuer = $1 and provider_subject = $2")
            .bind(&issuer)
            .bind(&subject)
            .fetch_optional(&app.pool)
            .await;
    let found = match found {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(error = %e, "the account could not be read at a sign-in");
            return error_back(&app, &a, "temporarily_unavailable", &clear);
        }
    };
    let existing = found.as_ref().map(|f| f.0);
    // A login older than `users unlink` is refused under the lock below, and
    // leaves no trace on the account until then: whoever holds the lost
    // device could otherwise set the mark, have the stored token presented
    // or have the account revoked, as often as they like.
    let old_login = found.as_ref().is_some_and(|f| !fresh_enough(f.2, auth_time.as_ref()));
    let active = found.as_ref().filter(|f| f.1 == "active" && !old_login).map(|f| f.0);
    // Step 3 ends with the sign-in mark (DESIGN.md 6.1 and section 10): a
    // refusal of the stored token from now until the hold ends, 11 minutes
    // after this attempt began, is held instead of revoking at once.
    let required = app.cfg.oidc.refresh_tokens == "required";
    if let (true, Some(id)) = (required, active) {
        if let Err(e) = crate::checker::set_mark(&app.pool, id, hold_until(a.start)).await {
            tracing::warn!(error = %e, "the sign-in mark could not be set");
            return error_back(&app, &a, "temporarily_unavailable", &clear);
        }
    }
    let claims = match app.provider.complete_claims(&app.cfg.access.rules, claims, tokens.access_token.as_deref()).await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "a sign-in could not be judged");
            return error_back(&app, &a, "temporarily_unavailable", &clear);
        }
    };
    if let Err(why) = crate::rules::judge(&app.cfg.oidc, &app.cfg.access.rules, &claims) {
        tracing::info!(why, "the access rules refused a sign-in");
        // An old login's claims end nothing: its browser can ask the
        // provider for less than the rules need.
        if let Some(id) = existing.filter(|_| !old_login) {
            let _ = crate::revoke::revoke(&app.pool, &app.cfg, id, crate::revoke::Kind::Rules, "sign-in").await;
        }
        return error_back(&app, &a, "access_denied", &clear);
    }
    let email = crate::rules::verified_email(&claims)
        .or_else(|| claims.get("email").and_then(|e| e.as_str()).map(|e| e.to_ascii_lowercase()));
    let kept = crate::rules::kept(&app.cfg.access.rules, &claims);
    // Before the code goes to a phone app, the person may be asked to
    // continue (DESIGN.md 6.1, RFC 8252 section 8.6).
    let during = logged_in_during(a.start, auth_secs);
    let ask = confirm_due(app.cfg.confirm_sign_in, app.cfg.confirm_loopback, callback_kind(&a.return_to), during);
    // Step 5: the provider sent no refresh token, so the stored one is
    // presented now, however recently it was last checked. What came of it
    // is read again under the lock below: a refusal deleted the token.
    if let (true, None, Some(id)) = (required, &tokens.refresh_token, active) {
        let outcome = crate::checker::present_at_sign_in(&app, id).await;
        tracing::info!(account = %id, ?outcome, "the sign-in presented the stored refresh token");
    }
    let result: anyhow::Result<Outcome> = async {
        let mut tx = app.pool.begin().await?;
        crate::directory::lock_for_sign_in(&mut tx, &app.cfg, matched.as_deref()).await?;
        let now = crate::db::now(&mut *tx).await?;
        sqlx::query(
            "insert into accounts (id, provider_issuer, provider_subject, email, created_at)
             values ($1, $2, $3, $4, $5) on conflict (provider_issuer, provider_subject) do nothing",
        )
        .bind(Uuid::new_v4())
        .bind(&issuer)
        .bind(&subject)
        .bind(&email)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        let id: Uuid = sqlx::query_scalar("select id from accounts where provider_issuer = $1 and provider_subject = $2")
            .bind(&issuer)
            .bind(&subject)
            .fetch_one(&mut *tx)
            .await?;
        let acct = lock_account(&mut tx, id).await?.expect("row");
        if acct.status != "active" {
            return Ok(Outcome::Refused("access_denied"));
        }
        // After `users unlink`, a sign-in needs a provider login newer than
        // the unlink, so whoever holds the lost device cannot link a key of
        // their own on its browser's saved login at the provider. The server
        // sends the browser back for a new login itself, once, where the
        // provider takes that request; otherwise, or after that trip, the
        // browser gets a page that names the way out. The apps need nothing
        // for it. `old_login` counts here too: such a sign-in skipped the
        // mark and the stored token, so it may not go on.
        if old_login || !fresh_enough(acct.fresh_login_after, auth_time.as_ref()) {
            if trip_for_new_login(app.provider.takes_new_login(), a.fresh_asked) {
                return Ok(Outcome::FreshTrip);
            }
            tracing::info!(account = %id, "a sign-in without a provider login newer than the unlink was refused");
            crate::db::audit(
                &mut *tx,
                Some(id),
                "fresh-login-required",
                json!({ "attempt": state, "auth_time": auth_secs, "unlinked_at": acct.fresh_login_after,
                        "trip_back": a.fresh_asked }),
            )
            .await?;
            tx.commit().await?;
            return Ok(Outcome::OldLogin { auth_time_sent: auth_secs.is_some() });
        }
        // Nothing of this sign-in is kept when it goes back to the provider
        // or is refused here: the transaction is not committed.
        match refresh_step(
            required,
            tokens.refresh_token.is_some(),
            acct.has_refresh,
            app.provider.second_trip(),
            a.consent_asked,
        ) {
            RefreshStep::Go => {}
            RefreshStep::SecondTrip => return Ok(Outcome::SecondTrip),
            RefreshStep::Refuse => return Ok(Outcome::WithoutRefreshToken),
        }
        if !crate::directory::at_sign_in(&mut tx, &app.cfg, &acct, matched.as_deref(), a.start_ms).await? {
            return Ok(Outcome::Refused("access_denied"));
        }
        if let Some(rt) = &tokens.refresh_token {
            let sealed = app.sealer.seal(Purpose::Refresh, &["accounts", &id.to_string()], rt.as_bytes());
            sqlx::query(
                "update accounts set refresh_sealed = $2, refresh_client_id = $3, token_count = token_count + 1,
                 refusal_held_until = null where id = $1",
            )
            .bind(id)
            .bind(sealed)
            .bind(&app.cfg.oidc.client_id)
            .execute(&mut *tx)
            .await?;
            // Stored with the sign-in mark set, whatever a check did in the
            // meantime: its first check, ten seconds on, clears it. Storing
            // it settles a held refusal (DESIGN.md section 10).
            if required {
                crate::checker::set_mark(&mut *tx, id, hold_until(a.start)).await?;
            }
            if let Some(deadline) = acct.refusal_held_until {
                crate::db::audit(&mut *tx, Some(id), "provider-refusal-settled", json!({ "deadline": deadline })).await?;
            }
        }
        sqlx::query(
            "update accounts set email = $2, last_check_at = $3, last_check_claims = $4, unavailable_at = null,
             last_check_rules = $5 where id = $1",
        )
        .bind(id)
        .bind(&email)
        .bind(now)
        .bind(&kept)
        .bind(&app.rules_fingerprint)
        .execute(&mut *tx)
        .await?;
        let code = random_token("");
        if ask {
            // What is above is kept; the code is stored when the person
            // continues (`confirm`).
            tx.commit().await?;
            return Ok(Outcome::AskFirst { account: id, counter: acct.auth_counter, code });
        }
        if !store_code(&mut tx, &state, id, acct.auth_counter, &a.challenge, &code, now).await? {
            return Ok(Outcome::Refused("server_error"));
        }
        crate::db::audit(&mut *tx, Some(id), "login", json!({ "attempt": state, "auth_time": auth_secs })).await?;
        tx.commit().await?;
        Ok(Outcome::Code(code))
    }
    .await;
    app.wake();
    match result {
        Ok(Outcome::Code(code)) => {
            let to = back_to_app(&app, &a.return_to, a.app_state.as_deref(), &[("code", &code)]);
            redirect(&to, &clear)
        }
        Ok(Outcome::AskFirst { account, counter, code }) => {
            let pending = Pending { attempt: state.clone(), account, counter, auth_time: auth_secs, code, form: rand_b64(16) };
            confirm_page(&app, &a, pending, shown_as(email.as_deref(), &claims).as_deref(), clear)
        }
        Ok(Outcome::Refused(code)) => error_back(&app, &a, code, &clear),
        Ok(Outcome::SecondTrip) => second_trip(&app, &a, &subject, clear).await,
        Ok(Outcome::FreshTrip) => fresh_trip(&app, &a, clear).await,
        Ok(Outcome::OldLogin { auth_time_sent }) => old_login_page(&app, &a, auth_time_sent, &clear),
        Ok(Outcome::WithoutRefreshToken) => {
            tracing::warn!(account = ?existing, consent_asked = a.consent_asked,
                "sign-in refused: it brought no refresh token and the account has none; the provider may not be set up to give this client refresh tokens");
            let detail = json!({ "attempt": state, "consent_asked": a.consent_asked });
            if let Err(e) = crate::db::audit(&app.pool, existing, WITHOUT_REFRESH_TOKEN, detail).await {
                tracing::warn!(error = %e, "the refusal could not be recorded");
            }
            error_back(&app, &a, "server_error", &clear)
        }
        Err(e) => {
            tracing::warn!(error = %e, "sign-in could not be recorded");
            error_back(&app, &a, "temporarily_unavailable", &clear)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sign_in_without_a_refresh_token() {
        use RefreshStep::*;
        // (required, brought, held, second_trip, consent_asked)
        assert_eq!(refresh_step(false, false, false, false, false), Go);
        assert_eq!(refresh_step(true, true, false, true, false), Go);
        assert_eq!(refresh_step(true, false, true, true, false), Go);
        assert_eq!(refresh_step(true, false, true, true, true), Go);
        // Google, neither brought nor held: once more for the consent screen,
        // then refused.
        assert_eq!(refresh_step(true, false, false, true, false), SecondTrip);
        assert_eq!(refresh_step(true, false, false, true, true), Refuse);
        // Any other preset is refused at once.
        assert_eq!(refresh_step(true, false, false, false, false), Refuse);
    }

    #[test]
    fn a_hold_ends_a_minute_after_the_attempt_can() {
        assert_eq!(hold_until(1000) - 1000, ATTEMPT_SECONDS + 60);
    }

    #[test]
    fn a_login_after_an_unlink_must_be_newer_than_it() {
        use serde_json::json;
        assert!(fresh_enough(None, None));
        assert!(fresh_enough(None, Some(&json!(5))));
        assert!(!fresh_enough(Some(100), None));
        assert!(!fresh_enough(Some(100), Some(&json!(99))));
        assert!(!fresh_enough(Some(100), Some(&json!(100))));
        assert!(fresh_enough(Some(100), Some(&json!(101))));
        assert!(fresh_enough(Some(100), Some(&json!(101.5))));
        assert!(!fresh_enough(Some(100), Some(&json!("101"))));
    }

    #[test]
    fn an_attempt_from_before_the_second_trip_reads_as_one_without_it() {
        let old = r#"{"return_to":"http://127.0.0.1:1/","challenge":"c","verifier":"v","nonce":"n","start":5,"app_state":null,"prompt_login":true}"#;
        let a: Attempt = serde_json::from_str(old).expect("attempt");
        assert!(!a.consent_asked && !a.fresh_asked && a.prompt_login && a.pending.is_none());
    }

    #[test]
    fn a_sign_in_waiting_on_the_page_keeps_its_code_in_the_cookie() {
        let pending = Pending {
            attempt: "s".into(),
            account: Uuid::nil(),
            counter: 3,
            auth_time: None,
            code: "c".into(),
            form: "f".into(),
        };
        let a = Attempt {
            return_to: "xyz.block.buzz.mobile:/auth/callback".into(),
            challenge: "ch".into(),
            verifier: String::new(),
            nonce: String::new(),
            start: 5,
            start_ms: 5000,
            app_state: None,
            prompt_login: false,
            consent_asked: false,
            fresh_asked: false,
            pending: Some(pending),
        };
        let back: Attempt = serde_json::from_slice(&serde_json::to_vec(&a).expect("json")).expect("attempt");
        let p = back.pending.expect("pending");
        assert_eq!((p.attempt.as_str(), p.counter, p.code.as_str(), p.form.as_str()), ("s", 3, "c", "f"));
    }

    #[tokio::test]
    async fn the_callback_checks_again_that_the_app_callback_is_allowed() {
        let t = crate::test_app::TestApp::new().await;
        let ask = async |return_to: &str| {
            let a = Attempt {
                return_to: return_to.into(),
                challenge: "ch".into(),
                verifier: "v".into(),
                nonce: "n".into(),
                start: 5,
                start_ms: 5000,
                app_state: None,
                prompt_login: false,
                consent_asked: false,
                fresh_asked: false,
                pending: None,
            };
            let set = sealed_cookie(&t.app, &a, "attempt");
            let cookie = set.split(';').next().expect("cookie");
            let uri = "/oidc/callback?state=attempt&code=c";
            let r = t.ask("192.0.2.1", axum::http::Method::GET, uri, &[("cookie", cookie)], "").await;
            let cleared = r.headers().get("set-cookie").is_some_and(|v| v.to_str().expect("text").contains("Max-Age=0"));
            assert!(cleared, "{return_to}: the attempt is over");
            r.headers().get("location").map(|l| l.to_str().expect("text").to_string())
        };
        // Taken out of `app_callbacks` since the sign-in began.
        assert_eq!(ask("com.example.removed:/auth/callback").await, None);
        assert_eq!(t.reached(), 0);
        let back = ask("com.example.app:/auth/callback").await.expect("back to the app");
        assert!(back.starts_with("com.example.app:/auth/callback?error=temporarily_unavailable"), "{back}");
    }

    #[test]
    fn callbacks_by_kind() {
        assert_eq!(callback_kind("http://127.0.0.1:53682/callback"), Callback::Loopback);
        assert_eq!(callback_kind("http://[::1]:8080/"), Callback::Loopback);
        assert_eq!(callback_kind("https://app.example.com/buzz/callback"), Callback::Claimed);
        assert_eq!(callback_kind("xyz.block.buzz.mobile:/auth/callback"), Callback::PrivateUse);
        assert_eq!(callback_kind("com.example.app://callback"), Callback::PrivateUse);
    }

    #[test]
    fn a_login_during_the_sign_in_is_judged_by_auth_time() {
        let start = 1_000;
        assert!(!logged_in_during(start, None), "no auth_time");
        assert!(logged_in_during(start, Some(start)));
        assert!(logged_in_during(start, Some(start + 30)));
        assert!(logged_in_during(start, Some(start - CLOCK_ALLOWANCE)), "the provider's clock a minute behind");
        assert!(!logged_in_during(start, Some(start - CLOCK_ALLOWANCE - 1)));
        assert!(!logged_in_during(start, Some(start - 86_400)), "a login from the day before");
    }

    #[test]
    fn who_is_asked_to_continue() {
        use Callback::*;
        // (mode, loopback too, callback, logged in during this sign-in)
        assert!(confirm_due(Confirm::WhenSilent, false, PrivateUse, false));
        assert!(!confirm_due(Confirm::WhenSilent, false, PrivateUse, true));
        assert!(confirm_due(Confirm::Always, false, PrivateUse, true));
        assert!(!confirm_due(Confirm::Never, false, PrivateUse, false));
        // A claimed https callback: never.
        for mode in [Confirm::WhenSilent, Confirm::Always, Confirm::Never] {
            for during in [false, true] {
                assert!(!confirm_due(mode, true, Claimed, during), "{mode:?} {during}");
            }
        }
        // Loopback only where the setting asks for it.
        assert!(!confirm_due(Confirm::WhenSilent, false, Loopback, false));
        assert!(!confirm_due(Confirm::Always, false, Loopback, true));
        assert!(confirm_due(Confirm::WhenSilent, true, Loopback, false));
        assert!(!confirm_due(Confirm::WhenSilent, true, Loopback, true));
        assert!(confirm_due(Confirm::Always, true, Loopback, true));
        assert!(!confirm_due(Confirm::Never, true, Loopback, false));
    }

    #[test]
    fn the_page_names_the_person_by_email_then_username_then_name() {
        use serde_json::json;
        let c = json!({ "preferred_username": "ada.l", "name": "Ada L" });
        assert_eq!(shown_as(Some("ada@team.test"), &c).as_deref(), Some("ada@team.test"));
        assert_eq!(shown_as(None, &c).as_deref(), Some("ada.l"));
        assert_eq!(shown_as(Some(" "), &json!({ "name": " Ada L " })).as_deref(), Some("Ada L"));
        assert_eq!(shown_as(None, &json!({ "name": 5 })), None);
        assert_eq!(shown_as(None, &json!({ "name": "a".repeat(300) })).map(|s| s.len()), Some(200));
    }

    #[test]
    fn the_page_escapes_what_it_shows_and_never_holds_the_code() {
        let page = confirm_html(Some("<b>ada</b>@x.test\"'&"), "relay.test", "keycloak.test", "id-1", "form-1");
        assert!(page.contains("<h1>Continue as &lt;b&gt;ada&lt;/b&gt;@x.test&quot;&#39;&amp;?</h1>"), "{page}");
        assert!(!page.contains("<b>"));
        assert!(page.contains("sign you in to relay.test with your account at keycloak.test."));
        assert!(page.contains("<form method=\"post\" action=\"/v1/login/continue\">"));
        assert!(page.contains("<input type=\"hidden\" name=\"attempt\" value=\"id-1\">"));
        assert!(page.contains("<input type=\"hidden\" name=\"form\" value=\"form-1\">"));
        assert!(!page.contains("code"), "the page never holds the code");
        assert!(!page.contains("<script"));
        let nameless = confirm_html(None, "relay.test", "keycloak.test", "i", "f");
        assert!(nameless.contains("<h1>Continue signing in?</h1>"));
    }

    #[test]
    fn the_page_policy_allows_its_own_style_and_nothing_else() {
        use base64::engine::general_purpose::STANDARD;
        let p = page_policy();
        assert!(p.starts_with("default-src 'none'; "), "{p}");
        assert!(p.contains("frame-ancestors 'none'"));
        assert!(!p.contains("form-action"), "browsers may apply it to the redirect to the app");
        assert!(!p.contains("unsafe"));
        assert!(p.contains(&format!("style-src 'sha256-{}'", STANDARD.encode(Sha256::digest(PAGE_STYLE.as_bytes())))));
        let page = confirm_html(None, "r", "p", "i", "f");
        assert!(page.contains(&format!("<style>{PAGE_STYLE}</style>")), "the hash covers the style as sent");
    }

    #[test]
    fn a_login_older_than_the_unlink_goes_back_once_where_the_provider_takes_it() {
        // (the provider takes a request for a new login, already sent back for one)
        assert!(trip_for_new_login(true, false));
        assert!(!trip_for_new_login(true, true), "the provider answered the trip with a login still too old");
        assert!(!trip_for_new_login(false, false), "Google: straight to the page");
        assert!(!trip_for_new_login(false, true));
    }

    #[test]
    fn the_old_login_page_names_the_way_out_and_escapes_what_it_shows() {
        let back = "http://127.0.0.1:53682/callback?error=access_denied&state=\"<x>\"";
        let page = old_login_html("Google", true, true, back);
        assert!(page.contains("<h1>Sign in again at Google</h1>"), "{page}");
        assert!(page.contains("Sign out of Google in this browser. That signs out every Google account in this browser."));
        assert!(page.contains("sign in at Google with your password."));
        assert!(
            page.contains("<a href=\"http://127.0.0.1:53682/callback?error=access_denied&amp;state=&quot;&lt;x&gt;&quot;\">Back to the app</a>"),
            "{page}"
        );
        assert!(!page.contains("<x>"));
        assert!(!page.contains("<script") && !page.contains("<form"));
        assert!(page.contains(&format!("<style>{PAGE_STYLE}</style>")), "the policy's hash covers the style as sent");
        let other = old_login_html("<b>idp</b>.test", false, true, "http://127.0.0.1:1/");
        assert!(other.contains("<h1>Sign in again at &lt;b&gt;idp&lt;/b&gt;.test</h1>"), "{other}");
        assert!(!other.contains("<b>") && !other.contains("every Google account"));
        let silent = old_login_html("keycloak.test", false, false, "http://127.0.0.1:1/");
        assert!(silent.contains("<h1>Ask your administrator</h1>"), "{silent}");
        assert!(silent.contains("keycloak.test did not say when you last signed in"));
        assert!(!silent.contains("Sign out of"));
    }

    #[test]
    fn the_old_login_page_names_google_by_name_and_others_by_host() {
        let mut cfg = crate::config::Oidc {
            preset: "google".into(),
            issuer: "https://accounts.google.com".into(),
            client_id: "client".into(),
            client_secret: None,
            client_secret_file: None,
            refresh_tokens: "required".into(),
            hosted_domains: vec![],
            ca_file: None,
            allow_private_provider: false,
        };
        assert_eq!(provider_name(&cfg), "Google");
        cfg.preset = "generic".into();
        cfg.issuer = "https://keycloak.test:9444/realms/team".into();
        assert_eq!(provider_name(&cfg), "keycloak.test");
    }

    #[test]
    fn return_to_rules() {
        assert!(check_return_to("http://127.0.0.1:53682/callback", &[]));
        assert!(check_return_to("http://[::1]:8080/", &[]));
        assert!(!check_return_to("http://localhost:8080/", &[]));
        assert!(!check_return_to("http://127.0.0.2:8080/", &[]));
        assert!(!check_return_to("http://127.1:8080/", &[]));
        assert!(!check_return_to("http://127.0.0.1:0/", &[]));
        assert!(!check_return_to("http://127.0.0.1:8080/?x=1", &[]));
        assert!(!check_return_to("http://127.0.0.1:8080/#f", &[]));
        assert!(!check_return_to("http://u@127.0.0.1:8080/", &[]));
        assert!(!check_return_to("https://127.0.0.1:8080/", &[]));
        assert!(!check_return_to("http://127.0.0.1.evil.test/", &[]));
    }

    #[test]
    fn app_callbacks_match_whole_strings() {
        let list = vec!["xyz.block.buzz.mobile:/auth/callback".to_string(), "https://app.example.com/buzz/callback".to_string()];
        assert!(check_return_to("xyz.block.buzz.mobile:/auth/callback", &list));
        assert!(check_return_to("https://app.example.com/buzz/callback", &list));
        assert!(check_return_to("http://127.0.0.1:53682/callback", &list));
        assert!(!check_return_to("xyz.block.buzz.mobile:/auth/callback", &[]));
        assert!(!check_return_to("xyz.block.buzz.mobile:/auth/callback/", &list));
        assert!(!check_return_to("xyz.block.buzz.mobile:/auth/callback?x=1", &list));
        assert!(!check_return_to("xyz.block.buzz.mobile://auth/callback", &list));
        assert!(!check_return_to("XYZ.block.buzz.mobile:/auth/callback", &list));
        assert!(!check_return_to("other.app:/auth/callback", &list));
        assert!(!check_return_to("https://app.example.com/buzz/callbacks", &list));
        assert!(!check_return_to("https://app.example.com/buzz/callback#f", &list));
        assert!(!check_return_to("https://app.example.com:444/buzz/callback", &list));
    }

    #[test]
    fn challenge_spellings() {
        let raw = [7u8; 32];
        let s = B64U.encode(raw);
        assert_eq!(decode_challenge(&s).unwrap(), raw);
        assert_eq!(decode_challenge(&format!("{s}=")).unwrap(), raw);
        assert!(decode_challenge(&format!("{s}==")).is_none());
        assert!(decode_challenge(&s[..42]).is_none());
    }
}
