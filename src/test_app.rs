//! For unit tests: the whole server without Postgres. What answers at its
//! database's address counts the connections and hangs up, so a test sees
//! whether a request reached for the database at all.

use crate::app::AppState;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request};
use axum::response::Response;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tower::ServiceExt;

/// `trusted_proxies` is set, so failed credentials are counted, and none of
/// the tests' callers is in it.
const CONFIG: &str = r#"
public_url = "https://signin.test"
listen = "127.0.0.1:0"
master_secret_files = []
trusted_proxies = ["10.0.0.0/8"]
app_callbacks = ["com.example.app:/auth/callback"]

[rate_limits]
login = { burst = 3, per_minute = 1 }
session = { burst = 10, per_minute = 1 }
failed_credentials = { burst = 2, per_minute = 1 }

[oidc]
issuer = "https://provider.test"
client_id = "client"

[access]
rules = [{ email_domains = ["team.test"] }]

[[relays]]
url = "wss://relay.test"

[directory]
token_files = ["/not/read/here"]
"#;

/// The directory's token.
pub const DIRECTORY_TOKEN: &str = "the-directorys-token";

pub struct TestApp {
    pub app: AppState,
    reached: Arc<AtomicUsize>,
}

impl TestApp {
    /// A server that recognises no credential as its own (`recognise`).
    pub async fn new() -> TestApp {
        TestApp::that_gave_out(&[]).await
    }

    /// A server that has given out these credentials, and knows so without
    /// its database.
    pub async fn that_gave_out(credentials: &[&str]) -> TestApp {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a port on this machine");
        let port = listener.local_addr().expect("address").port();
        let reached = Arc::new(AtomicUsize::new(0));
        let count = reached.clone();
        tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                count.fetch_add(1, Ordering::SeqCst);
            }
        });
        let database = sqlx::postgres::PgConnectOptions::new_without_pgpass()
            .host("127.0.0.1")
            .port(port)
            .username("nobody")
            .ssl_mode(sqlx::postgres::PgSslMode::Disable);
        let pool = sqlx::postgres::PgPoolOptions::new().connect_lazy_with(database);
        let mut cfg: crate::config::Config = toml::from_str(CONFIG).expect("configuration");
        cfg.directory.as_mut().expect("a directory").token_hashes =
            vec![crate::app::hash("older"), crate::app::hash(DIRECTORY_TOKEN)];
        let sealer = crate::seal::Sealer::from_secret(zeroize::Zeroizing::new([7; 32]));
        let mut app = crate::build_app(cfg, sealer, pool, Arc::new(AtomicBool::new(false))).await.expect("app");
        Arc::get_mut(&mut app).expect("nobody else has it yet").recogniser = crate::recognise::tests::knowing(credentials).0;
        TestApp { app, reached }
    }

    /// The answer to one request, made from the address `from`.
    pub async fn ask(&self, from: &str, method: Method, uri: &str, headers: &[(&str, &str)], body: &str) -> Response {
        let peer: IpAddr = from.parse().expect("address");
        let mut req = Request::builder().method(method).uri(uri).extension(ConnectInfo(SocketAddr::new(peer, 40000)));
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let req = req.body(Body::from(body.to_string())).expect("request");
        crate::routes::router(self.app.clone()).oneshot(req).await.expect("answer")
    }

    /// How many times the server has tried to reach its database.
    pub fn reached(&self) -> usize {
        self.reached.load(Ordering::SeqCst)
    }
}
