//! The router, the headers every answer carries, the key set and health.

pub mod agents;
pub mod assertion;
pub mod login;
pub mod scim;
pub mod session;

use crate::api::{self, Auth};
use crate::app::AppState;
use crate::limits::{self, Class};
use crate::proxies::Origin;
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::Router;
use http_body::{Frame, SizeHint};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

pub fn router(app: AppState) -> Router {
    let mut routes = Router::new()
        .route("/v1/login/start", get(login::start))
        .route("/oidc/callback", get(login::callback))
        .route("/v1/login/continue", post(login::confirm))
        .route("/v1/login/exchange", post(session::exchange))
        .route("/v1/session", get(session::check))
        .route("/v1/identity/assertions", post(assertion::issue))
        .route("/v1/nip-fi/agent-grant", post(agents::grant))
        .route("/v1/nip-fi/agent-assertion", post(agents::assertion))
        .route("/v1/nip-fi/agent-revoke", post(agents::revoke))
        .route("/v1/auth/logout", post(session::logout))
        .route("/.well-known/jwks.json", get(jwks))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz));
    // The directory's routes exist only where there is one (DESIGN.md
    // section 19). One handler takes them all, so that the token comes first.
    if app.cfg.directory.is_some() {
        routes = routes
            .route("/scim/v2", any(scim::handle))
            .route("/scim/v2/", any(scim::handle))
            .route("/scim/v2/{*rest}", any(scim::handle));
    }
    routes.layer(middleware::from_fn_with_state(app.clone(), guard)).with_state(app)
}

fn text(status: StatusCode, body: &'static str) -> Response {
    let mut r = Response::new(Body::from(body));
    *r.status_mut() = status;
    r.headers_mut().insert("content-type", HeaderValue::from_static("text/plain; charset=utf-8"));
    r
}

/// The address a request is counted under: its peer, or the client a
/// trusted proxy names (DESIGN.md section 14), and where it came from.
fn client_address(app: &AppState, req: &Request) -> (std::net::IpAddr, Origin) {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip()).unwrap_or(limits::UNKNOWN);
    app.proxies.resolve(peer, req.headers())
}

/// The routes counted per client address (DESIGN.md section 14).
fn address_route(path: &str) -> bool {
    matches!(
        path,
        "/v1/login/start"
            | "/oidc/callback"
            | "/v1/login/continue"
            | "/v1/login/exchange"
            | "/v1/auth/logout"
            | "/.well-known/jwks.json"
            | "/healthz"
            | "/readyz"
    )
}

/// The routes a browser opens: the login start, the provider's callback and
/// the answer to the "Continue as ...?" page (DESIGN.md 6.1).
fn browser_route(path: &str) -> bool {
    matches!(path, "/v1/login/start" | "/oidc/callback" | "/v1/login/continue")
}

/// The routes that check a session or an agent grant against the database,
/// and the directory's, which check its token. The agent grant carries its
/// session in the body.
fn credential_route(path: &str) -> bool {
    matches!(
        path,
        "/v1/session"
            | "/v1/identity/assertions"
            | "/v1/nip-fi/agent-grant"
            | "/v1/nip-fi/agent-revoke"
            | "/v1/nip-fi/agent-assertion"
            | "/v1/auth/logout"
    ) || path.starts_with("/scim/v2")
}

/// What a request is counted against (DESIGN.md section 14). Sign-out is
/// counted per address and not per session: it answers 204 to any token, so
/// a new made-up one each time would never meet a limit. The agent grant
/// carries its session in the body, so its handler counts it. A request on
/// any other route with a credential that carries none is refused before
/// any database work.
fn limit_key(path: &str, req: &Request, client: Option<std::net::IpAddr>) -> Option<(Class, limits::Key)> {
    let address = || limits::address_key(client.unwrap_or(limits::UNKNOWN));
    let bearer = || match api::authorization(req.headers()) {
        Auth::Bearer(t) => Some(limits::secret_key(&t)),
        _ => None,
    };
    match path {
        "/v1/login/start" => Some((Class::Start, address())),
        // The page's answer is counted with the callback that showed it.
        "/oidc/callback" | "/v1/login/continue" => Some((Class::Callback, address())),
        "/v1/login/exchange" => Some((Class::Exchange, address())),
        "/v1/auth/logout" => Some((Class::Logout, address())),
        "/.well-known/jwks.json" => Some((Class::Keys, address())),
        "/healthz" => Some((Class::Healthz, address())),
        "/readyz" => Some((Class::Readyz, address())),
        "/v1/session" | "/v1/identity/assertions" | "/v1/nip-fi/agent-revoke" => bearer().map(|k| (Class::Session, k)),
        "/v1/nip-fi/agent-assertion" => bearer().map(|k| (Class::Grant, k)),
        _ => None,
    }
}

/// Marks an agent grant from an address that has used up its allowance of
/// failed credential checks, with the seconds until it has one again. The
/// session is in the body, so the handler asks whether to go on.
#[derive(Clone, Copy)]
pub struct OutOfFailures(pub u64);

/// The limit a request has met, if any, and the seconds to wait.
fn over_limit(
    app: &AppState,
    path: &str,
    req: &Request,
    client: Option<std::net::IpAddr>,
    failures: Option<limits::Key>,
) -> Option<(Class, u64)> {
    if let Some((class, key)) = limit_key(path, req, client) {
        if let Some(wait) = app.limits.take(class, key) {
            return Some((class, wait));
        }
    }
    failures.and_then(|k| app.limits.out_of_failures(k)).map(|wait| (Class::Failed, wait))
}

/// The credentials that a request on a credential route names in its headers.
fn named(app: &AppState, path: &str, req: &Request) -> Vec<String> {
    match api::authorization(req.headers()) {
        _ if path == "/v1/auth/logout" => session::to_end(app, req.headers()),
        Auth::Bearer(t) => vec![t],
        _ => vec![],
    }
}

/// Whether the server gave out one of these credentials. Every other route
/// has counted the session by then. A sign-out counts it here, so that one
/// session can't be ended a thousand times at once.
async fn recognised(app: &AppState, path: &str, credentials: Vec<String>) -> bool {
    for c in credentials {
        if app.recogniser.gave_out(&c).await
            && (path != "/v1/auth/logout" || app.limits.take(Class::Session, limits::secret_key(&c)).is_none())
        {
            return true;
        }
    }
    false
}

/// Headers on every answer (section 6), the 16 KiB header limit, the rate
/// limits (DESIGN.md section 14), and the refusal to serve while the database
/// differs from the recorded one. Any answer given before the request's
/// body was read to its end, here or by a route, says `Connection: close`
/// (`with_headers`).
async fn guard(State(app): State<AppState>, req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    let (body, read) = track(body);
    let mut req = Request::from_parts(parts, body);
    let path = req.uri().path().to_string();
    let header_bytes: usize =
        req.headers().iter().map(|(k, v)| k.as_str().len() + v.len() + 4).sum::<usize>() + req.uri().to_string().len();
    let browser = browser_route(&path);
    let credential = credential_route(&path);
    let client = (address_route(&path) || (credential && app.limits.failures())).then(|| client_address(&app, &req));
    // Failed credential checks are counted under one client's address only:
    // never a trusted proxy's own, nor that of a peer that sent a forwarding
    // header, which would put everyone behind a proxy under one address.
    let failures = client.filter(|(_, origin)| credential && origin.one_client()).map(|(ip, _)| limits::address_key(ip));
    let refused = || app.refusing() && path != "/healthz";
    let other_database = || api::ApiError::retry("issuance_unavailable", 60).into_response();
    let early = if header_bytes > 16 * 1024 {
        Some(text(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE, "request headers too large\n"))
    } else if let Some((class, wait)) = over_limit(&app, &path, &req, client.map(|c| c.0), failures) {
        // These two are an address's, and an office shares one, or every
        // company with the same directory service: they refuse made-up
        // credentials, and never one that this server gave out, nor the
        // directory's token.
        let shared = matches!(class, Class::Logout | Class::Failed) && !refused();
        if shared && (scim::known(&app, req.headers()) || recognised(&app, &path, named(&app, &path, &req)).await) {
            None
        } else if shared && path == "/v1/nip-fi/agent-grant" {
            req.extensions_mut().insert(OutOfFailures(wait));
            None
        } else {
            app.limits.note_refused(class);
            Some(if browser { login::limited(&app, &req, wait) } else { api::ApiError::limited(wait).into_response() })
        }
    } else if refused() {
        Some(other_database())
    } else {
        None
    };
    let resp = match early {
        Some(r) => r,
        None => {
            let method = req.method().clone();
            let mut r = next.run(req).await;
            // This request's own connection may be the one that found a
            // database other than the recorded one. Its answer would hand
            // out what was read there.
            if refused() {
                r = other_database();
            }
            if r.status() == StatusCode::UNAUTHORIZED || r.extensions().get::<api::FailedCredential>().is_some() {
                if let Some(k) = failures {
                    app.limits.count_failed(k);
                }
            }
            tracing::info!(%method, path, status = r.status().as_u16(), "request");
            r
        }
    };
    with_headers(resp, browser, !read.load(Ordering::Relaxed))
}

/// The headers every answer carries (section 6). An answer given before the
/// request's body was read to its end leaves the rest of it on the
/// connection: so do `guard`'s own answers, and a route's that come before
/// it reads the body (a missing credential, a header rule, a body over its
/// size limit). When the body has not all arrived, hyper ends the
/// connection after the answer, and a proxy that sends its next request on
/// that connection answers that request 502 (OPERATORS.md has what is left
/// of this). So such an answer says `Connection: close`, and the proxy does
/// not reuse the connection.
fn with_headers(mut resp: Response, browser: bool, body_unread: bool) -> Response {
    let h = resp.headers_mut();
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    // The "Continue as ...?" page sets its own, which allows its style.
    if browser && !h.contains_key("content-security-policy") {
        h.insert("content-security-policy", HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"));
    }
    if body_unread {
        h.insert("connection", HeaderValue::from_static("close"));
    }
    resp
}

/// The request body, wrapped so that `guard` can tell whether it was read
/// to its end. The flag is set at once for an empty body.
fn track(body: Body) -> (Body, Arc<AtomicBool>) {
    let done = Arc::new(AtomicBool::new(body.is_end_stream()));
    (Body::new(ReadToEnd { inner: body, done: done.clone() }), done)
}

/// A body that sets `done` when it ends: when it says it has no more
/// frames, or when the frame it gives was its last.
struct ReadToEnd {
    inner: Body,
    done: Arc<AtomicBool>,
}

impl HttpBody for ReadToEnd {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(None) => self.done.store(true, Ordering::Relaxed),
            Poll::Ready(Some(Ok(_))) if self.inner.is_end_stream() => self.done.store(true, Ordering::Relaxed),
            _ => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

async fn jwks(State(app): State<AppState>) -> Response {
    let keys = app.keys.read().await;
    if keys.broken || keys.entries.is_empty() {
        return api::ApiError::retry("issuance_unavailable", 10).into_response();
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    api::json(StatusCode::OK, &keys.jwks(now))
}

async fn healthz() -> Response {
    text(StatusCode::OK, "ok\n")
}

/// Answered from memory (DESIGN.md section 14): the database as the last check,
/// every five seconds, found it.
async fn readyz(State(app): State<AppState>) -> Response {
    if !app.database_reached.load(std::sync::atomic::Ordering::Relaxed) {
        return text(StatusCode::SERVICE_UNAVAILABLE, "database unreachable\n");
    }
    let keys = app.keys.read().await;
    if keys.broken || keys.entries.is_empty() {
        return text(StatusCode::SERVICE_UNAVAILABLE, "signing keys not loaded\n");
    }
    text(StatusCode::OK, "ready\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nostr::tests::proof;
    use crate::nostr::NostrKeys;
    use crate::test_app::TestApp;
    use axum::http::Method;

    /// A body that gives its parts as separate frames.
    struct Frames(std::collections::VecDeque<&'static str>);

    impl HttpBody for Frames {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            Poll::Ready(self.0.pop_front().map(|s| Ok(Frame::data(Bytes::from_static(s.as_bytes())))))
        }

        fn is_end_stream(&self) -> bool {
            self.0.is_empty()
        }
    }

    fn three_frames() -> Body {
        Body::new(Frames(["0123", "4567", "89"].into()))
    }

    #[tokio::test]
    async fn a_body_counts_as_read_only_once_it_is_read_to_its_end() {
        let (body, read) = track(three_frames());
        assert!(!read.load(Ordering::Relaxed), "not read yet");
        assert_eq!(axum::body::to_bytes(body, 64).await.unwrap(), "0123456789");
        assert!(read.load(Ordering::Relaxed), "read to its end");

        // Over a size limit: the read stops with a frame still unread.
        let (body, read) = track(three_frames());
        assert!(axum::body::to_bytes(body, 5).await.is_err());
        assert!(!read.load(Ordering::Relaxed), "cut short by the limit");

        // A route that answers without reading it.
        let (body, read) = track(three_frames());
        drop(body);
        assert!(!read.load(Ordering::Relaxed), "never read");

        // A request without a body counts as read from the start.
        let (_, read) = track(Body::empty());
        assert!(read.load(Ordering::Relaxed), "nothing to read");
    }

    async fn sign_out(t: &TestApp, from: &str, token: &str) -> u16 {
        let bearer = format!("Bearer {token}");
        t.ask(from, Method::POST, "/v1/auth/logout", &[("authorization", &bearer)], "").await.status().as_u16()
    }

    #[tokio::test]
    async fn sign_out_is_limited_per_address_and_reads_the_database_only_for_a_session_token() {
        let t = TestApp::new().await;
        assert_eq!(sign_out(&t, "192.0.2.1", "made-up").await, 204);
        assert_eq!(t.reached(), 0, "no session starts like that");
        assert_eq!(sign_out(&t, "192.0.2.1", "bsi_s_made-up").await, 204, "though the database does not answer");
        assert_eq!(t.reached(), 1);
        // Three at once, and then the flood stops short of the database.
        assert_eq!(sign_out(&t, "192.0.2.1", "bsi_s_another").await, 204);
        for i in 0..20 {
            assert_eq!(sign_out(&t, "192.0.2.1", &format!("bsi_s_{i}")).await, 429, "{i}");
        }
        assert_eq!(t.reached(), 2);
        assert_eq!(sign_out(&t, "192.0.2.2", "bsi_s_made-up").await, 204, "a neighbour has its own allowance");
    }

    #[tokio::test]
    async fn sign_out_is_refused_to_an_address_with_too_many_failed_credentials() {
        let t = TestApp::new().await;
        let from = limits::address_key("192.0.2.1".parse().unwrap());
        t.app.limits.count_failed(from);
        assert_eq!(sign_out(&t, "192.0.2.1", "bsi_s_made-up").await, 204);
        t.app.limits.count_failed(from);
        assert_eq!(sign_out(&t, "192.0.2.1", "bsi_s_made-up").await, 429);
        assert_eq!(t.reached(), 1);
    }

    /// Requests from an office, one address, which somebody else's made-up
    /// tokens have used up the allowance of: a credential the server gave
    /// out goes on to the database, and a made-up one is refused before it.
    #[tokio::test]
    async fn nobody_is_refused_for_somebody_elses_made_up_tokens() {
        let t = TestApp::that_gave_out(&["bsi_s_ada", "bsi_g_agent"]).await;
        let office = limits::address_key("192.0.2.1".parse().unwrap());
        for _ in 0..2 {
            t.app.limits.count_failed(office);
        }
        let agent = NostrKeys::generate();
        let body = format!(r#"{{"relay_url":"wss://relay.test","nostr_pubkey":"{}"}}"#, agent.pubkey());
        let ask = async |method: Method, path: &str, credential: &str| {
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            let url = format!("https://signin.test{path}");
            let before = t.reached();
            let r = if path == "/v1/nip-fi/agent-grant" {
                let form = grant_form(credential, &agent);
                let proof = proof(&agent, &url, form.as_bytes(), now, true);
                let headers = [("content-type", "application/x-www-form-urlencoded"), ("nostr-authorization", proof.as_str())];
                t.ask("192.0.2.1", method, path, &headers, &form).await
            } else {
                let (bearer, proof) = (format!("Bearer {credential}"), proof(&agent, &url, body.as_bytes(), now, true));
                let form = path == "/v1/nip-fi/agent-revoke";
                let kind = if form { "application/x-www-form-urlencoded" } else { "application/json" };
                let sent = if form { format!("agent_pubkey={}", agent.pubkey()) } else { body.clone() };
                let headers = [("authorization", bearer.as_str()), ("content-type", kind), ("nostr-authorization", &proof)];
                t.ask("192.0.2.1", method, path, &headers, &sent).await
            };
            (r.status().as_u16(), t.reached() - before)
        };
        let routes = [
            (Method::GET, "/v1/session", "bsi_s_ada", 503),
            (Method::POST, "/v1/identity/assertions", "bsi_s_ada", 503),
            (Method::POST, "/v1/nip-fi/agent-grant", "bsi_s_ada", 503),
            (Method::POST, "/v1/nip-fi/agent-revoke", "bsi_s_ada", 503),
            (Method::POST, "/v1/nip-fi/agent-assertion", "bsi_g_agent", 503),
            (Method::POST, "/v1/auth/logout", "bsi_s_ada", 204),
        ];
        let refused = t.app.limits.refused_by(Class::Failed);
        for (method, path, right, status) in routes.clone() {
            // The database behind this test's server doesn't answer, so 503
            // is what a session check says once it has let the request on.
            assert_eq!(ask(method, path, right).await, (status, 1), "{path}");
        }
        assert_eq!(t.app.limits.refused_by(Class::Failed), refused, "none of them counts as refused");
        for (method, path, _, _) in routes.clone() {
            assert_eq!(ask(method, path, "bsi_s_made-up").await, (429, 0), "{path}");
        }
        assert_eq!(t.app.limits.refused_by(Class::Failed), refused + 6);
        // A server that found another database behind it recognises nobody.
        t.app.refusing.store(true, Ordering::Relaxed);
        for (method, path, right, _) in routes {
            assert_eq!(ask(method, path, right).await, (429, 0), "{path}");
        }
    }

    #[tokio::test]
    async fn a_flood_of_sign_outs_keeps_nobody_signed_in() {
        let t = TestApp::that_gave_out(&["bsi_s_ada"]).await;
        for i in 0..5 {
            assert_eq!(sign_out(&t, "192.0.2.1", &format!("bsi_s_{i}")).await, if i < 3 { 204 } else { 429 });
        }
        assert_eq!(t.reached(), 3);
        assert_eq!(sign_out(&t, "192.0.2.1", "bsi_s_ada").await, 204);
        assert_eq!(t.reached(), 4, "her session goes to the database to be ended");
        assert_eq!(sign_out(&t, "192.0.2.1", "bsi_s_made-up").await, 429);
        // As often as a session may ask for anything, and no more often.
        while t.app.limits.take(Class::Session, limits::secret_key("bsi_s_ada")).is_none() {}
        assert_eq!(sign_out(&t, "192.0.2.1", "bsi_s_ada").await, 429);
        assert_eq!(t.reached(), 4);
    }

    #[tokio::test]
    async fn a_sign_out_is_recognised_by_either_session_it_names() {
        let mut t = TestApp::that_gave_out(&["bsi_s_ada"]).await;
        for _ in 0..2 {
            t.app.limits.count_failed(limits::address_key("192.0.2.1".parse().unwrap()));
        }
        let ask = async |t: &TestApp, headers: &[(&str, &str)]| {
            let before = t.reached();
            let r = t.ask("192.0.2.1", Method::POST, "/v1/auth/logout", headers, "").await;
            (r.status().as_u16(), t.reached() - before)
        };
        let (made_up, ada) = (("authorization", "Bearer bsi_s_made-up"), ("x-bb-session-credential", "bsi_s_ada"));
        assert_eq!(ask(&t, &[ada]).await, (429, 0), "the app's own header counts for nothing by default");
        Arc::get_mut(&mut t.app).expect("nobody else has it").cfg.accept_app_signout_header = true;
        assert_eq!(ask(&t, &[ada]).await, (204, 1));
        assert_eq!(ask(&t, &[made_up, ada]).await, (204, 2), "both go to the database to be ended");
        assert_eq!(ask(&t, &[made_up]).await, (429, 0));
    }

    fn grant_form(session: &str, agent: &NostrKeys) -> String {
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange")
            .append_pair("subject_token", session)
            .append_pair("subject_token_type", "urn:nostr:params:oauth:token-type:nip-fa-session")
            .append_pair("requested_token_type", "urn:nostr:params:oauth:token-type:nip-fi-agent-grant")
            .append_pair("agent_pubkey", &agent.pubkey())
            .append_pair("owner_attestation", "{}")
            .finish()
    }

    #[tokio::test]
    async fn the_directorys_token_comes_first_and_a_wrong_one_counts_as_failed() {
        let t = TestApp::new().await;
        let ask = async |from: &str, method: Method, path: &str, token: Option<&str>| {
            let bearer = token.map(|t| format!("Bearer {t}"));
            let headers: Vec<(&str, &str)> = bearer.iter().map(|b| ("authorization", b.as_str())).collect();
            let r = t.ask(from, method, path, &headers, "{").await;
            let status = r.status().as_u16();
            (status, axum::body::to_bytes(r.into_body(), 4096).await.unwrap())
        };
        let refused = ask("192.0.2.1", Method::GET, "/scim/v2/Users", None).await;
        assert_eq!(refused.0, 401);
        // Two from one address, whatever they ask, and then that address waits.
        assert_eq!(ask("192.0.2.1", Method::POST, "/scim/v2/nothing", Some("guess")).await, refused);
        assert_eq!(ask("192.0.2.1", Method::GET, "/scim/v2", Some("guess")).await.0, 429);
        assert_eq!(ask("192.0.2.2", Method::DELETE, "/scim/v2/Users/x", Some("the-directorys-toke")).await, refused);
        assert_eq!(t.reached(), 0, "none of them reached the database");
        for token in ["older", crate::test_app::DIRECTORY_TOKEN] {
            // The address with the wrong ones holds up no right one.
            assert_eq!(ask("192.0.2.1", Method::GET, "/scim/v2/ServiceProviderConfig", Some(token)).await.0, 200);
            assert_eq!(ask("192.0.2.1", Method::GET, "/scim/v2/ServiceProviderConfig", Some("guess")).await.0, 429);
            assert_eq!(ask("192.0.2.3", Method::GET, "/scim/v2/ServiceProviderConfig", Some(token)).await.0, 200);
            assert_eq!(ask("192.0.2.3", Method::GET, "/scim/v2/nothing", Some(token)).await.0, 404);
            assert_eq!(ask("192.0.2.3", Method::POST, "/scim/v2/Users", Some(token)).await.0, 400);
        }
        assert_eq!(t.reached(), 0);
        assert_eq!(
            ask("192.0.2.3", Method::GET, "/scim/v2/Users", Some("older")).await.0,
            503,
            "the database doesn't answer here"
        );
    }

    #[tokio::test]
    async fn an_agent_grant_with_a_bad_proof_never_reaches_the_database() {
        let t = TestApp::new().await;
        let agent = NostrKeys::generate();
        let form = |session: &str| grant_form(session, &agent);
        let ask = async |body: &str, proof: &str| {
            let headers = [("content-type", "application/x-www-form-urlencoded"), ("nostr-authorization", proof)];
            t.ask("192.0.2.1", Method::POST, "/v1/nip-fi/agent-grant", &headers, body).await.status().as_u16()
        };
        let url = "https://signin.test/v1/nip-fi/agent-grant";
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let sign = |keys: &NostrKeys, url: &str, body: &str| proof(keys, url, body.as_bytes(), now, true);
        // A new made-up session each time, so no limit per session is met.
        for i in 0..20 {
            let body = form(&format!("bsi_s_{i}"));
            assert_eq!(ask(&body, "Nostr bm90IGpzb24=").await, 400, "no event");
            assert_eq!(ask(&body, &sign(&NostrKeys::generate(), url, &body)).await, 400, "another key's");
            assert_eq!(ask(&body, &sign(&agent, "https://signin.test/", &body)).await, 400, "another address");
            assert_eq!(ask(&body, &sign(&agent, url, "another body")).await, 400, "another body");
        }
        assert_eq!(t.reached(), 0);
        // A good one goes on to the database, for its clock and the session.
        let body = form("bsi_s_made-up");
        assert_eq!(ask(&body, &sign(&agent, url, &body)).await, 503, "which does not answer here");
        assert_eq!(t.reached(), 1);
    }

    #[test]
    fn an_answer_given_before_the_body_is_read_ends_the_connection() {
        let early = with_headers(api::ApiError::limited(3).into_response(), false, true);
        assert_eq!(early.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(early.headers().get("connection").unwrap(), "close");
        assert_eq!(early.headers().get("retry-after").unwrap(), "3");
        let routed = with_headers(text(StatusCode::OK, "ok\n"), false, false);
        assert!(routed.headers().get("connection").is_none(), "an answer from a route keeps the connection");
        for r in [&early, &routed] {
            assert_eq!(r.headers().get("cache-control").unwrap(), "no-store");
            assert_eq!(r.headers().get("referrer-policy").unwrap(), "no-referrer");
            assert_eq!(r.headers().get("x-content-type-options").unwrap(), "nosniff");
        }
        let page = with_headers(text(StatusCode::TOO_MANY_REQUESTS, "slow down\n"), true, true);
        assert_eq!(page.headers().get("connection").unwrap(), "close");
        assert_eq!(page.headers().get("content-security-policy").unwrap(), "default-src 'none'; frame-ancestors 'none'");
    }
}
