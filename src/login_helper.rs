//! `buzz-signin login` (DESIGN.md sections 12 and 14): the one command that acts as a
//! client. It signs in through the browser as the desktop app does (6.1,
//! 6.2) and writes the session token to a file only its owner can read, for
//! the `buzz` command line and for tests. It needs no configuration file and
//! no database.

use anyhow::{anyhow, bail, Context, Result};
use axum::extract::{Query, State};
use axum::response::Html;
use axum::routing::get;
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use base64::Engine;
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::mpsc;

pub struct Options {
    pub server: String,
    pub out: PathBuf,
    pub ca_file: Option<PathBuf>,
    pub no_browser: bool,
    pub prompt_login: bool,
}

/// A login attempt lasts 10 minutes, the app's own wait (DESIGN.md section 6.1).
const WAIT: Duration = Duration::from_secs(600);

type Answer = HashMap<String, String>;

pub async fn login(o: Options) -> Result<()> {
    let server = url::Url::parse(&o.server).context("--server must be the sign-in server's URL")?;
    if server.scheme() != "https" && !(server.scheme() == "http" && crate::config::is_loopback(&server)) {
        bail!("--server must be an https URL; plain http only for a server on this machine");
    }
    let base = o.server.trim_end_matches('/').to_string();

    // 6.1: a random handoff secret, and its SHA-256 over the bytes of the
    // string as sent (6.2), as the desktop app does.
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    let secret = B64U.encode(b);
    let challenge = B64U.encode(Sha256::digest(secret.as_bytes()));
    let mut s = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut s);
    let state = hex::encode(s);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.context("listening on 127.0.0.1")?;
    let return_to = format!("http://127.0.0.1:{}/callback", listener.local_addr()?.port());
    let (tx, mut rx) = mpsc::channel::<Answer>(1);
    let router = Router::new().route("/callback", get(callback)).with_state(tx);
    let listening = tokio::spawn(async move { axum::serve(listener, router).await });

    let mut start = url::Url::parse(&format!("{base}/v1/login/start"))?;
    {
        let mut q = start.query_pairs_mut();
        q.append_pair("return_to", &return_to)
            .append_pair("handoff_challenge", &challenge)
            .append_pair("handoff_challenge_method", "S256")
            .append_pair("state", &state);
        if o.prompt_login {
            q.append_pair("prompt", "login");
        }
    }
    eprintln!("Sign in through the browser. If none opens, visit:\n{start}");
    if !o.no_browser {
        open_browser(start.as_str());
    }

    let answer = tokio::time::timeout(WAIT, rx.recv()).await;
    listening.abort();
    let answer = answer
        .map_err(|_| anyhow!("no sign-in came back within 10 minutes; nothing was saved"))?
        .ok_or_else(|| anyhow!("the listener stopped; nothing was saved"))?;
    let code = check_answer(&answer, &server, &state)?;

    let client = crate::net::client(crate::net::Policy::PrivateProvider, o.ca_file.as_deref(), Duration::from_secs(30))?;
    let r = client
        .post(format!("{base}/v1/login/exchange"))
        .header("Content-Type", "application/json")
        .body(serde_json::to_vec(&json!({ "code": code, "handoff_secret": secret }))?)
        .send()
        .await
        .context("exchanging the code")?;
    let status = r.status();
    let body: Value = r.json().await.unwrap_or(Value::Null);
    if !status.is_success() {
        bail!("the sign-in server refused the code exchange: {status} {}; nothing was saved", body["error"]);
    }
    let token = body["session_token"].as_str().ok_or_else(|| anyhow!("the exchange answer has no session_token"))?;
    write_private(&o.out, token.as_bytes())?;
    let who = body["email"].as_str().map(|e| format!(" as {e}")).unwrap_or_default();
    println!(
        "signed in{who}; the session token, valid until {}, is in {}, which only you can read",
        body["expires_at"].as_str().unwrap_or("?"),
        o.out.display()
    );
    println!("For the buzz command line:");
    println!("  export BUZZ_FEDERATED_IDENTITY_ADAPTER={base}");
    println!("  export BUZZ_FEDERATED_IDENTITY_TOKEN=\"$(cat {})\"", o.out.display());
    Ok(())
}

/// The checks the app makes before the exchange: the answer is for this
/// attempt (`state`) and from this server (`iss`, RFC 9207 section 2.4), and
/// it carries a code, not an error (6.1). Returns the code.
fn check_answer<'a>(a: &'a Answer, server: &url::Url, state: &str) -> Result<&'a str> {
    if a.get("state").map(String::as_str) != Some(state) {
        bail!("the answer that came back is not for this sign-in (state); nothing was saved");
    }
    let iss = a.get("iss").and_then(|i| url::Url::parse(i).ok());
    if iss.as_ref() != Some(server) {
        bail!(
            "the answer that came back names another issuer ({}); nothing was saved",
            a.get("iss").map(String::as_str).unwrap_or("none")
        );
    }
    if let Some(e) = a.get("error") {
        bail!(
            "the sign-in server refused: {e}: {}; nothing was saved",
            a.get("error_description").map(String::as_str).unwrap_or("")
        );
    }
    a.get("code").map(String::as_str).ok_or_else(|| anyhow!("the answer carries no code; nothing was saved"))
}

async fn callback(State(tx): State<mpsc::Sender<Answer>>, Query(q): Query<Answer>) -> Html<&'static str> {
    let _ = tx.try_send(q);
    Html("<!doctype html><meta charset=utf-8><title>buzz-signin</title><p>The sign-in came back to buzz-signin. You can close this window; the terminal shows the result.</p>")
}

fn open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let cmd = std::process::Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let cmd = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(windows)]
    let cmd = std::process::Command::new("rundll32").args(["url.dll,FileProtocolHandler", url]).spawn();
    if cmd.is_err() {
        eprintln!("(no browser could be opened)");
    }
}

/// Writes `data` to a new file beside `path`, readable and writable by its
/// owner only, and renames it over `path`, so the token is never readable
/// by anyone else, even for a moment, and an older file is replaced whole.
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = path.file_name().ok_or_else(|| anyhow!("--out must name a file"))?;
    let mut r = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut r);
    let tmp = dir.join(format!(".{}.{}", name.to_string_lossy(), hex::encode(r)));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let result = (|| -> Result<()> {
        let mut f = opts.open(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(pairs: &[(&str, &str)]) -> Answer {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn the_answer_must_be_for_this_attempt_and_from_this_server() {
        let server = url::Url::parse("https://signin.test:9444").unwrap();
        let good = answer(&[("code", "c"), ("state", "s1"), ("iss", "https://signin.test:9444")]);
        assert_eq!(check_answer(&good, &server, "s1").unwrap(), "c");
        assert!(check_answer(&good, &server, "s2").is_err());
        let other = answer(&[("code", "c"), ("state", "s1"), ("iss", "https://evil.test")]);
        assert!(check_answer(&other, &server, "s1").is_err());
        let none = answer(&[("code", "c"), ("state", "s1")]);
        assert!(check_answer(&none, &server, "s1").is_err());
        let refused = answer(&[("error", "access_denied"), ("state", "s1"), ("iss", "https://signin.test:9444/")]);
        assert!(check_answer(&refused, &server, "s1").unwrap_err().to_string().contains("access_denied"));
    }

    #[test]
    fn the_token_file_is_its_owners_alone_and_replaced_whole() {
        let dir = std::env::temp_dir().join(format!("bsi-login-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session");
        std::fs::write(&path, b"older").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        write_private(&path, b"newer").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"newer");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
