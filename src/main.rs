//! buzz-signin: a NIP-FA sign-in adapter and NIP-FI issuer for Buzz.
//! See DESIGN.md. One binary: the server and its operator commands.

mod api;
mod app;
mod checker;
mod config;
mod db;
mod delivery;
mod directory;
mod limits;
mod login_helper;
mod members;
mod net;
mod nostr;
mod oidc;
mod proxies;
mod recognise;
mod relay_info;
mod revoke;
mod rewrap;
mod routes;
mod rules;
mod scim;
mod seal;
mod signing;
#[cfg(test)]
mod test_app;

use anyhow::{bail, Context, Result};
use app::{App, AppState};
use clap::{Parser, Subcommand};
use config::Config;
use serde_json::json;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "buzz-signin", version, about = "Sign-in adapter and NIP-FI issuer for Buzz")]
struct Cli {
    #[arg(long, env = "BSI_CONFIG", default_value = "/etc/buzz-signin/signin.toml")]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server.
    Serve,
    /// Apply the database migrations and stop.
    Migrate,
    /// Validate the configuration and the provider's discovery document.
    CheckConfig,
    /// Show keys, accounts, commands and the database check.
    Status,
    /// After a restore that went back in time: end everything, tell relays.
    Recover,
    /// After a planned move that lost nothing: record this database.
    AdoptDatabase {
        #[arg(long)]
        yes: bool,
    },
    /// Write 32 random bytes to a new file, readable only by its owner.
    NewMasterSecret { path: PathBuf },
    /// Sign in through the browser, as the desktop app does, and write the
    /// session token to a file only you can read, for the `buzz` command
    /// line and for tests. Needs no configuration file or database.
    Login {
        /// The sign-in server's public URL.
        #[arg(long, env = "BUZZ_FEDERATED_IDENTITY_ADAPTER")]
        server: String,
        /// The file to write the session token to.
        #[arg(long)]
        out: PathBuf,
        /// A certificate authority to trust beside the built-in ones, in PEM.
        #[arg(long, env = "SSL_CERT_FILE")]
        ca_file: Option<PathBuf>,
        /// Print the address to visit and open no browser.
        #[arg(long)]
        no_browser: bool,
        /// Ask the provider to sign the person in again, as after a sign-out.
        #[arg(long)]
        prompt_login: bool,
    },
    #[command(subcommand)]
    Print(PrintCmd),
    #[command(subcommand)]
    Keys(KeysCmd),
    #[command(subcommand)]
    Users(UsersCmd),
    #[command(subcommand)]
    Agents(AgentsCmd),
    /// The company's directory and the member lists (DESIGN.md section 19).
    #[command(subcommand)]
    Directory(DirectoryCmd),
}

#[derive(Subcommand)]
enum DirectoryCmd {
    /// Every key that was to go on or come off a member list: one JSON
    /// object per line, oldest first.
    Log,
    /// After a restore and `recover`, when the directory won't send everybody
    /// again: keep the member lists by what the restored data says.
    Confirm {
        /// Whoever has left since the backup is switched off or blocked here.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum PrintCmd {
    /// The relay's environment lines for this server.
    RelayEnv,
    /// A desktop build descriptor naming this server, with `signIn` set to
    /// `at-launch`, for BUZZ_BUILD_FEDERATED_IDENTITY_CONFIG (DESIGN.md section 12).
    DesktopDescriptor {
        /// The organization's name for the app's sign-in copy.
        #[arg(long)]
        organization: Option<String>,
    },
}

#[derive(Subcommand)]
enum KeysCmd {
    List,
    Rotate,
    Revoke {
        kid: String,
    },
    /// Seal every stored secret again under the first master secret, while
    /// the server runs, and print what each master secret still seals.
    Rewrap,
    /// Replace every key, end every session and grant, delete refresh tokens.
    Reset {
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum UsersCmd {
    List,
    Show {
        who: String,
    },
    Revoke {
        who: String,
    },
    Block {
        who: String,
    },
    Unblock {
        who: String,
    },
    /// For a lost or stolen device: revoke and retire the person's key.
    Unlink {
        who: String,
    },
    /// After an unlink, when the provider sends no `auth_time` (Google with
    /// its "Session age claims" setting off): once an admin has ended all of
    /// the person's sessions at the provider (Google: the Admin SDK's
    /// users.signOut), let the next sign-in in without a provider login
    /// newer than the unlink. Confirmed with --yes.
    AllowLogin {
        who: String,
        /// The person's sessions at the provider have been ended.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum AgentsCmd {
    List,
    Revoke { agent: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    // No TLS provider is installed here: ring is the only one compiled in
    // (Cargo.toml), and reqwest, the only user of rustls in this server,
    // takes ring itself when no default is installed. rustls 0.23.48
    // deprecated ring's default_provider for lacking post-quantum key
    // exchange; that needs the aws-lc-rs provider, which is not built here.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("buzz_signin=info")),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    if let Cmd::NewMasterSecret { path } = &cli.cmd {
        return new_master_secret(path);
    }
    if let Cmd::Login { server, out, ca_file, no_browser, prompt_login } = cli.cmd {
        return login_helper::login(login_helper::Options { server, out, ca_file, no_browser, prompt_login }).await;
    }
    let cfg = Config::load(&cli.config)?;
    // Neither `print` nor `check-config` opens the database: an operator
    // runs them before there is one, and expects them to change nothing.
    if let Cmd::Print(what) = &cli.cmd {
        match what {
            PrintCmd::RelayEnv => print_relay_env(&cfg),
            PrintCmd::DesktopDescriptor { organization } => print_desktop_descriptor(&cfg, organization.as_deref()),
        }
        return Ok(());
    }
    let sealer = seal::Sealer::from_files(&cfg.master_secret_files)?;
    let db_url = cfg.database_url.clone().context("database_url or BSI_DATABASE_URL is required")?;
    if let Cmd::CheckConfig = cli.cmd {
        return check_config(&cfg, &sealer).await;
    }
    // Only the server checks each new connection (DESIGN.md section 14).
    let refusing = matches!(cli.cmd, Cmd::Serve).then(|| Arc::new(AtomicBool::new(false)));
    let pool = db::connect(&db_url, refusing.clone()).await?;
    db::migrate(&pool).await?;
    match cli.cmd {
        Cmd::Serve => {
            let mut cfg = cfg;
            settle_refresh_tokens(&mut cfg).await?;
            serve(cfg, sealer, pool, refusing.expect("set for serve")).await
        }
        Cmd::Migrate => {
            println!("migrations applied");
            Ok(())
        }
        Cmd::Status => status(&cfg, &sealer, &pool).await,
        Cmd::Recover => {
            let (accounts, commands, held) = revoke::recover(&pool, &cfg, &sealer).await?;
            println!("recover: {accounts} accounts revoked, {commands} relay commands queued, signing keys replaced, database recorded");
            if held > 0 && cfg.directory.is_some() {
                println!("directory: what this data says about {held} people changes no member list yet. Go on with \"After restoring a backup\" in OPERATORS.md, up to `directory confirm --yes`");
            }
            Ok(())
        }
        Cmd::AdoptDatabase { yes } => {
            let last: Option<i64> = sqlx::query_scalar("select max(at) from audit_events").fetch_one(&pool).await?;
            match last {
                Some(t) => println!("The newest change this data holds is from {}.", app::rfc3339(t)),
                None => println!("This data holds no changes yet."),
            }
            if !yes {
                bail!("confirm that this database holds every change the server made on the old one, with --yes. After a restore that went back in time, run `recover` instead.");
            }
            let mut c = pool.acquire().await?;
            let id = db::read_identity(&mut c).await?;
            db::record_identity(&mut c, &id).await?;
            // adopt-database records the timeline too (DESIGN.md section 14).
            let changed = db::check_timeline(&mut c).await?;
            db::audit(&mut *c, None, "adopt-database", json!({ "timeline_change": changed })).await?;
            println!("adopted: {id:?}");
            if let Some((before, after)) = changed {
                println!("the database's timeline changed from {before} to {after}; recorded");
            }
            for line in db::unreadable(&id) {
                println!("{line}");
            }
            Ok(())
        }
        Cmd::NewMasterSecret { .. } | Cmd::Login { .. } | Cmd::Print(_) | Cmd::CheckConfig => unreachable!(),
        Cmd::Keys(k) => keys_cmd(k, &cfg, &sealer, &pool).await,
        Cmd::Users(u) => users_cmd(u, &cfg, &pool).await,
        Cmd::Agents(a) => agents_cmd(a, &cfg, &pool).await,
        Cmd::Directory(DirectoryCmd::Confirm { yes }) => {
            if !yes {
                bail!("this puts everybody the restored data lists as active back on the member lists. First switch off in the directory, or block here, whoever has left since the backup, then run it again with --yes");
            }
            println!(
                "confirmed: {} people; a running server compares the member lists within seconds",
                directory::confirm(&pool).await?
            );
            Ok(())
        }
        Cmd::Directory(DirectoryCmd::Log) => {
            use std::io::Write;
            let mut out = std::io::BufWriter::new(std::io::stdout().lock());
            directory::print_log(&pool, &cfg, &mut out).await?;
            match out.flush() {
                Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(e.into()),
                _ => Ok(()),
            }
        }
    }
}

fn new_master_secret(path: &PathBuf) -> Result<()> {
    use rand::RngCore;
    use std::io::Write;
    if path.exists() {
        println!("{} already exists; left as it is", path.display());
        return Ok(());
    }
    let mut b = zeroize::Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(b.as_mut());
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(b.as_ref())?;
    let id = seal::Sealer::from_secret(b).ids();
    println!("wrote a new 32-byte secret to {} (id {})", path.display(), id[0]);
    Ok(())
}

async fn build_app(cfg: Config, sealer: seal::Sealer, pool: sqlx::PgPool, refusing: Arc<AtomicBool>) -> Result<AppState> {
    let provider = oidc::Provider::new(&cfg.oidc, &cfg.public_url, cfg.dev_insecure)?;
    let mut relay_http = HashMap::new();
    for r in &cfg.relays {
        let http = net::client(net::Policy::Relay, r.ca_file.as_deref(), Duration::from_secs(10))
            .with_context(|| format!("relay {}", r.url))?;
        relay_http.insert(r.url.clone(), http);
    }
    let limits = limits::Limits::new(&cfg.rate_limits, !cfg.trusted_proxies.is_empty());
    let proxies = proxies::Proxies::new(&cfg.trusted_proxies, &cfg.client_address_header)?;
    let rules_fingerprint = rules::fingerprint(&cfg.oidc, &cfg.access.rules);
    let recogniser = recognise::Recogniser::new(pool.clone());
    Ok(Arc::new(App {
        cfg,
        pool,
        sealer,
        keys: Default::default(),
        provider,
        relay_http,
        refusing,
        database_reached: AtomicBool::new(false),
        instance: Uuid::new_v4(),
        limits,
        recogniser,
        proxies,
        rules_fingerprint,
        due: tokio::sync::watch::channel(()).0,
    }))
}

/// What the server does to a database before it serves from it: makes the
/// signing keys where there are none, loads them, and judges the accounts
/// by today's rules. A database it refuses to serve from is left alone.
async fn prepare(app: &AppState) -> Result<()> {
    signing::ensure_keys(&app.pool, &app.sealer).await?;
    let set = signing::load(&app.pool, &app.sealer).await.context("opening the signing keys")?;
    *app.keys.write().await = set;
    directory::prepare(app).await.context("bringing the directory's record up to date")?;
    // Accounts judged by other rules, before anything more is issued
    // (DESIGN.md section 10). If this fails, each is judged at its next request.
    if let Err(e) = checker::after_rules_change(app).await {
        tracing::error!(error = %e, "judging accounts by the rules before serving failed; each is judged at its next request");
    }
    Ok(())
}

/// Every five seconds, once the database has proved to be the one recorded:
/// the signing keys as they are now. After `recover` or `adopt-database`,
/// first what the start left undone, and then the server serves again.
async fn catch_up(app: &AppState) -> Result<()> {
    let refusing = app.refusing();
    if refusing {
        prepare(app).await?;
    }
    app.refresh_keys(db::key_counter(&app.pool).await?).await?;
    // Checked again: a connection made since may have met another database.
    if refusing && db::check_identity(&app.pool).await?.is_empty() {
        app.refusing.store(false, Ordering::Relaxed);
        tracing::warn!("the database is the one recorded; serving again");
    }
    Ok(())
}

async fn serve(cfg: Config, sealer: seal::Sealer, pool: sqlx::PgPool, refusing: Arc<AtomicBool>) -> Result<()> {
    let differ = db::check_identity(&pool).await?;
    {
        let mut c = pool.acquire().await?;
        if let Some((before, after)) = db::check_timeline(&mut c).await? {
            db::warn_timeline(before, after);
        }
        for line in db::unreadable(&db::read_identity(&mut c).await?) {
            tracing::warn!("{line}");
        }
    }
    tracing::info!("{}", failed_checks_line(&cfg));
    if cfg.dev_insecure {
        tracing::warn!("dev_insecure is on: plain http and a loopback provider are allowed and the login cookie is not Secure; this is for testing on one machine only (DESIGN.md section 14)");
    }
    let listen = cfg.listen.clone();
    let tick = cfg.worker_tick_seconds.max(1);
    let app = build_app(cfg, sealer, pool, refusing).await?;
    let ours = differ.is_empty();
    if ours {
        prepare(&app).await?;
    } else {
        tracing::error!(?differ, "this database is not the one recorded: run `recover` after a restore that went back in time, or `adopt-database` after a planned move; serving nothing until then");
        app.refusing.store(true, Ordering::Relaxed);
    }
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    tracing::info!(listen, issuer = app.cfg.public_url, "serving");
    if ours {
        // Listening with the keys in the set: record their publication.
        app.refresh_keys(db::key_counter(&app.pool).await?).await?;
    }
    app.database_reached.store(true, Ordering::Relaxed);

    // Key changes reach a running server within five seconds (section 7).
    let a = app.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let reached = db::key_counter(&a.pool).await.is_ok();
            if a.database_reached.swap(reached, Ordering::Relaxed) != reached {
                tracing::warn!(reached, "database reachability changed");
            }
            // Which database this is comes first: nothing in another one is
            // changed.
            match db::check_identity(&a.pool).await {
                Ok(differ) if differ.is_empty() => {
                    if let Err(e) = catch_up(&a).await {
                        tracing::warn!(error = %format!("{e:#}"), "the signing keys could not be brought up to date; trying again");
                    }
                }
                Ok(differ) => {
                    if !a.refusing.swap(true, Ordering::Relaxed) {
                        tracing::warn!(?differ, "the database is not the one recorded any more; serving nothing");
                    }
                }
                Err(_) => {}
            }
            // The timeline: a change warns and serving goes on (DESIGN.md section 14).
            if let Ok(mut c) = a.pool.acquire().await {
                if let Ok(Some((before, after))) = db::check_timeline(&mut c).await {
                    db::warn_timeline(before, after);
                }
            }
            // DESIGN.md section 14: every request from one address the server does
            // not trust is the sign of a proxy it has not been told about.
            let one = a.proxies.review();
            if let Some(ip) = one {
                tracing::warn!(address = %ip, "every request from outside this machine in the last ten minutes came from one address; if a proxy sits in front of this server, name it in trusted_proxies, or every caller shares one rate limit");
            }
            if !a.refusing() {
                if let Err(e) = a.write_counters(one).await {
                    tracing::debug!(error = %e, "writing the counters failed");
                }
            }
        }
    });
    // Each relay's commands on a timer of their own, so a relay that does not
    // answer holds up no other (DESIGN.md section 10).
    for relay in app.cfg.relays.iter().map(|r| r.url.clone()) {
        let a = app.clone();
        tokio::spawn(async move {
            let mut due = a.due.subscribe();
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(tick)) => {}
                    _ = due.changed() => {}
                }
                while !a.refusing() {
                    match delivery::round(&a, &relay).await {
                        Ok(true) => {}
                        Ok(false) => break,
                        Err(e) => {
                            tracing::warn!(relay, error = %e, "delivery round failed");
                            break;
                        }
                    }
                }
            }
        });
    }
    // Each member list, sent to and compared on its own (DESIGN.md section 19).
    for relay in app.cfg.member_lists().map(|r| r.url.clone()) {
        tokio::spawn(members::worker(app.clone(), relay.clone()));
        tokio::spawn(members::comparer(app.clone(), relay));
    }
    let a = app.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(tick)).await;
            if a.refusing() {
                continue;
            }
            if let Err(e) = checker::round(&a).await {
                tracing::warn!(error = %e, "provider check round failed");
            }
        }
    });
    // Held refusals whose deadline has passed: a search and a timer of their
    // own, so that a slow provider check never holds them up (section 10).
    let a = app.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(checker::HELD_EVERY)).await;
            if a.refusing() {
                continue;
            }
            if let Err(e) = checker::held_round(&a).await {
                tracing::warn!(error = %e, "looking for held refusals failed");
            }
        }
    });
    // Each relay's information document, at start and every minute
    // (DESIGN.md sections 10 and 13).
    let a = app.clone();
    tokio::spawn(async move {
        loop {
            if !a.refusing() {
                if let Err(e) = relay_info::read_all(&a).await {
                    tracing::warn!(error = %e, "reading the relays' information documents failed");
                }
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
    let a = app.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            if a.refusing() {
                continue;
            }
            if let Err(e) = housekeeping(&a).await {
                tracing::warn!(error = %e, "housekeeping failed");
            }
        }
    });
    let router = routes::router(app.clone());
    // The peer address is the client address, or the trusted proxy that
    // names the client (DESIGN.md section 14).
    axum::serve(listener, router.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .with_graceful_shutdown(shutdown())
        .await?;
    Ok(())
}

async fn shutdown() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

/// What must be true of an account `a` before its refresh token is deleted
/// for having nothing left to protect (DESIGN.md section 14): `$1` is the
/// time, `$2` how long `watch_signed_out` still watches after the last
/// assertion. The lease, the last check, the mark and the login code cover a
/// sign-in that is between the provider's answer and its code.
const NOTHING_LEFT: &str = "a.refresh_sealed is not null and coalesce(a.latest_exp, 0) + $2 < $1
     and (a.lease_until is null or a.lease_until < $1)
     and coalesce(a.last_check_at, 0) < $1 - 900
     and coalesce(a.signin_mark_at, 0) < $1 - 900
     and not exists (select 1 from sessions s where s.account_id = a.id and s.expires_at > $1 and s.auth_counter = a.auth_counter)
     and not exists (select 1 from agent_grants g join agents ag on ag.agent_pubkey = g.agent_pubkey
                     where ag.account_id = a.id and g.final_expiry > $1 and g.auth_counter = a.auth_counter)
     and not exists (select 1 from login_codes c where c.account_id = a.id and c.used_at is null and c.expires_at > $1)";

/// How long a signing key is in use before it is rotated (section 7).
const KEY_IN_USE_SECONDS: i64 = 90 * 86400;

/// Deletes what has run out (section 14), and rotates the signing key when
/// it has been in use for 90 days.
async fn housekeeping(app: &App) -> Result<()> {
    let now = db::now(&app.pool).await?;
    sqlx::query("delete from login_codes where created_at < $1").bind(now - 900).execute(&app.pool).await?;
    sqlx::query("delete from proof_replays where accepted_at < $1").bind(now - 600).execute(&app.pool).await?;
    sqlx::query("delete from process_counters where seen_at < $1").bind(now - 86400).execute(&app.pool).await?;
    sqlx::query("delete from sessions where expires_at < $1").bind(now - 7 * 86400).execute(&app.pool).await?;
    sqlx::query("delete from agent_grants where final_expiry < $1 or last_used_at < $2")
        .bind(now - 7 * 86400)
        .bind(now - app.cfg.grant_idle_seconds - 7 * 86400)
        .execute(&app.pool)
        .await?;
    sqlx::query("delete from relay_commands where delivered_at is not null and until_at < $1")
        .bind(now - 30 * 86400)
        .execute(&app.pool)
        .await?;
    sqlx::query("update signing_keys set state = 'revoked' where state = 'retired' and publish_until < $1")
        .bind(now)
        .execute(&app.pool)
        .await?;
    // Refresh tokens with nothing left to protect, each under its lock.
    // With watch_signed_out on, a token outlives the last assertion by as
    // long as a scheduled message could still be waiting (DESIGN.md section 10).
    let watch = if app.cfg.watch_signed_out { relay_info::watch_seconds(&app.pool, &app.cfg, now).await? } else { 0 };
    let ids: Vec<Uuid> = sqlx::query_scalar(&format!("select a.id from accounts a where {NOTHING_LEFT}"))
        .bind(now)
        .bind(watch)
        .fetch_all(&app.pool)
        .await?;
    for id in ids {
        let mut tx = app.pool.begin().await?;
        if app::lock_account(&mut tx, id).await?.is_some() {
            // The second look, under the lock and with the time read there.
            let now = db::now(&mut *tx).await?;
            sqlx::query(&format!(
                "update accounts a set refresh_sealed = null, refresh_client_id = null, token_count = token_count + 1
                 where a.id = $3 and {NOTHING_LEFT}"
            ))
            .bind(now)
            .bind(watch)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
    }
    let due = signing::Due { in_use: KEY_IN_USE_SECONDS, published: app.cfg.publish_wait() };
    if signing::rotate(&app.pool, &app.sealer, app.cfg.assertion_lifetime_seconds, Some(due)).await? {
        tracing::info!("rotated the signing key after 90 days in use");
    }
    Ok(())
}

async fn check_config(cfg: &Config, sealer: &seal::Sealer) -> Result<()> {
    println!("configuration: OK");
    println!("issuer: {}", cfg.public_url);
    println!("master secret ids: {}", sealer.ids().join(", "));
    let p = oidc::Provider::new(&cfg.oidc, &cfg.public_url, cfg.dev_insecure)?;
    let d = p.discovery().await?;
    println!("provider: {} (discovery OK)", d.issuer);
    if d.userinfo_endpoint.is_none() {
        println!("warning: the provider lists no UserInfo endpoint");
    }
    if cfg.oidc.preset == "generic" && !d.scopes_supported.iter().any(|s| s == "offline_access") {
        println!("warning: the provider does not list the offline_access scope");
    }
    let mut unsettled = false;
    match cfg.oidc.refresh_tokens.as_str() {
        "" => match config::refresh_tokens_from(&d.scopes_supported) {
            Some(v) => println!("refresh_tokens: not set, so {v}: the provider lists the offline_access scope"),
            None => {
                println!("error: {NO_REFRESH_TOKENS}");
                unsettled = true;
            }
        },
        "none" => println!("warning: refresh_tokens is none: every account is under the 24-hour rule"),
        v => println!("refresh_tokens: {v}"),
    }
    let latest = checker::HOLD_SECONDS + checker::HELD_EVERY as i64;
    if cfg.oidc.refresh_tokens != "none" && cfg.check_interval_connected_seconds < latest {
        println!("warning: check_interval_connected_seconds is under {latest}: a refusal held after a sign-in can be acted on later than that interval (DESIGN.md section 10)");
    }
    for r in &cfg.relays {
        println!("relay: {} (commands to {})", r.url, r.command_url.as_deref().unwrap_or("its public address"));
        let http = net::client(net::Policy::Relay, r.ca_file.as_deref(), Duration::from_secs(10))?;
        match relay_info::fetch(&http, r).await {
            Ok((doc, _)) => match relay_info::send_later(&doc) {
                Some((delta, window)) => {
                    println!("relay {}: offers scheduled messages, up to {delta} s ahead and {window} s late", r.url);
                    if !cfg.watch_signed_out {
                        println!("{}", relay_info::UNWATCHED);
                    }
                }
                None => println!("relay {}: no scheduled messages", r.url),
            },
            Err(e) => println!("relay {}: its information document could not be read: {e}", r.url),
        }
        match (r.operator(), &cfg.directory) {
            (None, None) => {}
            (None, Some(_)) => println!(
                "member list {}: kept by hand, since community_id, operator_origin and operator_key_file are not set",
                r.url
            ),
            (Some(_), None) => println!("warning: member list {}: its settings do nothing without a [directory] section", r.url),
            (Some(_), Some(_)) => match members::probe(&http, r).await {
                Ok(()) => println!("member list {}: OK", r.url),
                Err(e) => println!("warning: member list {}: {e}", r.url),
            },
        }
    }
    if let Some(d) = &cfg.directory {
        println!(
            "directory: {}, {} token{}, matched by the claim {}, member lists compared every {} s",
            cfg.endpoint("/scim/v2"),
            d.token_files.len(),
            if d.token_files.len() == 1 { "" } else { "s" },
            d.match_claim,
            d.compare_interval_seconds
        );
    }
    if unsettled {
        bail!("refresh_tokens is not set and cannot be settled: the server will not start");
    }
    Ok(())
}

const NO_REFRESH_TOKENS: &str = "refresh_tokens is not set, and the provider's discovery document does not list the offline_access scope. \
Set refresh_tokens = \"required\" if this client is given refresh tokens all the same (Authentik, for one, lists that scope only for the clients it is mapped to), \
or \"none\" if it is not, which puts every account under the 24-hour rule (DESIGN.md section 10)";

/// `refresh_tokens` left unset, for a provider other than Google: `required`
/// if the provider's discovery document lists `offline_access`; otherwise the
/// server does not start (DESIGN.md section 10). The document is read as the server
/// starts, for up to 30 seconds while the provider cannot be reached.
async fn settle_refresh_tokens(cfg: &mut Config) -> Result<()> {
    if !cfg.oidc.refresh_tokens.is_empty() {
        return Ok(());
    }
    let p = oidc::Provider::new(&cfg.oidc, &cfg.public_url, cfg.dev_insecure)?;
    let started = std::time::Instant::now();
    let d = loop {
        match p.discovery().await {
            Ok(d) => break d,
            Err(e) if started.elapsed() < Duration::from_secs(30) => {
                tracing::warn!(error = %e, "refresh_tokens is not set; reading the provider's discovery document to settle it, trying again");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(e) => bail!(
                "refresh_tokens is not set, and the provider's discovery document could not be read in 30 seconds to settle it: {e:#}. \
                 Set refresh_tokens to required or none to start without reading it"
            ),
        }
    };
    match config::refresh_tokens_from(&d.scopes_supported) {
        Some(v) => {
            tracing::info!("refresh_tokens is not set, so {v}: the provider lists the offline_access scope");
            cfg.oidc.refresh_tokens = v.into();
            Ok(())
        }
        None => bail!("{NO_REFRESH_TOKENS}"),
    }
}

/// The descriptor a desktop build takes in BUZZ_BUILD_FEDERATED_IDENTITY_CONFIG:
/// the server's origin as identity origin and adapter base, API base `/`,
/// each relay's authority as a community host, and `signIn` `at-launch`
/// (DESIGN.md section 12). The first-run limits go to standard error.
fn print_desktop_descriptor(cfg: &Config, organization: Option<&str>) {
    let origin = cfg.public_url.trim_end_matches('/').to_string();
    let host = origin.trim_start_matches("https://").split([':', '/']).next().unwrap_or("signin");
    let id: String = host.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).take(64).collect();
    let hosts: Vec<String> = cfg.relays.iter().map(|r| config::relay_authority(&r.url)).collect();
    let mut d = json!({
        "version": 1, "id": id, "identityOrigin": origin, "communityHosts": hosts,
        "adapterBase": origin, "apiBasePath": "/", "signIn": "at-launch",
    });
    if let Some(o) = organization {
        d["organization"] = json!(o);
    }
    println!("{d}");
    eprintln!("First run: in an unchanged desktop app, a person with no key yet cannot get in through this server (DESIGN.md section 12).");
    if cfg.member_lists().next().is_some() {
        eprintln!("Membership: whom the directory lists is put on the member lists at their first assertion. Invite anyone else from the community's admin account.");
    } else {
        eprintln!(
            "Membership: signing in does not make anyone a member. Invite each new key from the community's admin account."
        );
    }
}

fn print_relay_env(cfg: &Config) {
    let audiences: Vec<String> = cfg.relays.iter().map(|r| config::relay_audience(&r.url)).collect();
    let issuers = json!([{
        "issuer": cfg.public_url,
        "command_audiences": audiences,
        "token_class": "nip-fi+jwt",
        "algorithms": ["ES256"],
        "skew_seconds": 60,
        "maximum_assertion_age_seconds": cfg.assertion_lifetime_seconds,
        "jwks_uri": cfg.endpoint("/.well-known/jwks.json"),
        "jwks_refresh_interval_seconds": cfg.jwks_refresh_interval_seconds,
        "jwks_hard_deadline_seconds": 86400,
        "maximum_command_age_seconds": 60,
        "authorized_principals": [cfg.principal],
    }]);
    let communities: Vec<_> =
        audiences.iter().map(|a| json!({ "canonical_uri": a, "authorized_issuers": [cfg.public_url] })).collect();
    println!("BUZZ_NIP_FI_MODE=enforce");
    println!("BUZZ_NIP_FI_MAX_CONNECTION_LIFETIME_SECS=86400");
    println!("BUZZ_NIP_FI_ISSUERS={issuers}");
    println!("BUZZ_NIP_FI_COMMUNITIES={}", json!(communities));
    eprintln!("If this relay lets people schedule messages, turn watch_signed_out on here too (DESIGN.md sections 10 and 11).");
    eprintln!("RELAY_OWNER_PUBKEY stays the community admin's own key, which signs in like anyone else.");
    let operators: Vec<String> = cfg.relays.iter().filter_map(|r| r.operator()).map(|o| o.keys.pubkey()).collect();
    if operators.is_empty() {
        eprintln!("This server holds no Nostr key of its own.");
    } else {
        eprintln!("For the member lists, each relay also needs RELAY_OPERATOR_API_ORIGIN, the operator_origin set here, and this server's operator key in RELAY_OPERATOR_PUBKEYS: {} (DESIGN.md section 19).", operators.join(", "));
    }
}

async fn status(cfg: &Config, sealer: &seal::Sealer, pool: &sqlx::PgPool) -> Result<()> {
    let now = db::now(pool).await?;
    println!("issuer: {}", cfg.public_url);
    println!("master secret ids: {}", sealer.ids().join(", "));
    for line in rewrap::counts(pool, sealer).await? {
        println!("{line}");
    }
    let differ = db::check_identity(pool).await?;
    if differ.is_empty() {
        println!("database: the recorded one");
    } else {
        println!("database: DIFFERS in {differ:?}; run `recover` after a restore that went back in time, or `adopt-database` after a planned move");
    }
    {
        let mut c = pool.acquire().await?;
        for line in db::unreadable(&db::read_identity(&mut c).await?) {
            println!("database check: {line}");
        }
        let _ = db::check_timeline(&mut c).await?;
        let (timeline, before, at): (Option<i64>, Option<i64>, Option<i64>) =
            sqlx::query_as("select timeline, timeline_before, timeline_changed_at from server_state where id = 1")
                .fetch_one(&mut *c)
                .await?;
        // DESIGN.md section 14: the last change shows until the next, with nothing to clear.
        match (timeline, before, at) {
            (None, _, _) => println!("database timeline: cannot be read here"),
            (Some(t), Some(b), Some(at)) => {
                println!("database timeline: {t}; it changed from {b} at {}: {}", app::rfc3339(at), db::TIMELINE_CAUSES)
            }
            (Some(t), _, _) => println!("database timeline: {t}, no change seen"),
        }
    }
    for (kid, state, created, published, until) in signing::list(pool).await? {
        let age = (now - created) / 86400;
        let wait = published.map(|p| (p + cfg.publish_wait() - now).max(0));
        println!(
            "key {kid} {state} age {age} d, published {}, may sign in {} s{}",
            published.is_some(),
            wait.map(|w| w.to_string()).unwrap_or("-".into()),
            until.map(|u| format!(", published until {}", app::rfc3339(u))).unwrap_or_default()
        );
    }
    let counts: Vec<(String, i64)> =
        sqlx::query_as("select status, count(*) from accounts group by 1 order by 1").fetch_all(pool).await?;
    for (s, n) in counts {
        println!("accounts {s}: {n}");
    }
    for line in directory::status_lines(pool, cfg).await? {
        println!("{line}");
    }
    let rows: Vec<(i64, String, String, i64, Option<i64>, i32, Option<String>, Option<i64>, i64)> = sqlx::query_as(
        "select id, relay_url, target_pubkey, until_at, revoke_through, attempts, last_result, delivered_at, created_at
         from relay_commands order by id",
    )
    .fetch_all(pool)
    .await?;
    for (id, relay, target, until, through, attempts, result, delivered, created) in rows {
        println!(
            "command {id} {relay} target {} until {} through {} attempts {attempts} last {} delivered {} age {} s{}",
            &target[..12],
            until,
            through.map(|t| t.to_string()).unwrap_or("-".into()),
            result.unwrap_or("-".into()),
            delivered.map(|d| format!("+{} s", d - created)).unwrap_or("NO".into()),
            now - created,
            if cfg.relay(&relay).is_none() { ", not sent: this relay is not in the configuration" } else { "" }
        );
    }
    // Each relay's information document, its clock, and scheduled messages
    // (DESIGN.md sections 10 and 13).
    let docs = relay_info::docs(pool, cfg).await?;
    for (url, d) in &docs {
        match d.read_at {
            None => println!(
                "relay {url}: its information document has not been read; scheduled messages are assumed, up to {} days",
                (relay_info::ASSUMED_DELTA + relay_info::ASSUMED_WINDOW) / 86400
            ),
            Some(read) => {
                let offered = match (d.seen_at, d.watch(now)) {
                    (None, _) => "no scheduled messages".to_string(),
                    (Some(seen), 0) => format!("scheduled messages last offered at {}, no longer counted", app::rfc3339(seen)),
                    (Some(seen), _) => format!(
                        "scheduled messages offered, last seen at {}, up to {} s ahead and {} s late",
                        app::rfc3339(seen),
                        d.delta.unwrap_or(0),
                        d.window.unwrap_or(0)
                    ),
                };
                println!(
                    "relay {url}: information document read {} s ago; relay clock {} against the database; {offered}",
                    now - read,
                    d.clock_offset.map(|o| format!("{o:+} s")).unwrap_or("not given".into())
                );
            }
        }
    }
    let watch = docs.iter().map(|(_, d)| d.watch(now)).max().unwrap_or(0);
    if cfg.watch_signed_out {
        if watch > 0 {
            println!("watch_signed_out: on; a token is kept and checked {watch} s after the account's last assertion expires");
        } else {
            println!("watch_signed_out: on; no relay offers scheduled messages, so no token is kept for it");
        }
    } else if watch > 0 {
        println!("{}", relay_info::UNWATCHED);
    }
    let unavailable: i64 =
        sqlx::query_scalar("select count(*) from accounts where unavailable_at > $1 - 3600").bind(now).fetch_one(pool).await?;
    println!("accounts whose provider check could not be made in the last hour: {unavailable}");
    let (day, all): (i64, i64) =
        sqlx::query_as("select count(*) filter (where at > $2 - 86400), count(*) from audit_events where action = $1")
            .bind(routes::login::WITHOUT_REFRESH_TOKEN)
            .bind(now)
            .fetch_one(pool)
            .await?;
    println!("sign-ins refused for bringing no refresh token for an account with none: {day} in the last day, {all} in all");
    #[allow(clippy::type_complexity)]
    let procs: Vec<(Uuid, i64, i64, i64, i64, i64, i64, Option<String>, Option<i64>)> = sqlx::query_as(
        "select instance, started_at, seen_at, proxy_faults, rate_limited, failed_refused, unlisted_forwarded,
                one_address, one_address_at
         from process_counters where seen_at > $1 - 600 order by started_at",
    )
    .bind(now)
    .fetch_all(pool)
    .await?;
    if procs.is_empty() {
        println!("server processes: none seen in the last ten minutes");
    }
    for (id, started, seen, faults, limited, failed, unlisted, one, one_at) in procs {
        println!(
            "server process {} up since {}, seen {} s ago: requests refused by rate limits {limited}, of them after too many failed credential checks from their address {failed}; requests from a trusted proxy with no usable client address {faults}; requests with a forwarding header from an address not in trusted_proxies {unlisted}",
            &id.to_string()[..8], app::rfc3339(started), now - seen
        );
        if let (Some(ip), Some(at)) = (one, one_at) {
            if at > now - 3600 {
                println!("  every request from outside the machine in a ten-minute window before {} came from {ip}: if a proxy sits in front of this server, name it in trusted_proxies", app::rfc3339(at));
            }
        }
    }
    if !cfg.trusted_proxies.is_empty() {
        println!("trusted proxies: {}; client address from {}", cfg.trusted_proxies.join(", "), cfg.client_address_header);
    }
    println!("{}", failed_checks_line(cfg));
    Ok(())
}

/// Whether failed credential checks are counted per client address, for the
/// start-up log and `status` (DESIGN.md section 14).
fn failed_checks_line(cfg: &Config) -> String {
    let r = cfg.rate_limits.failed_credentials;
    if cfg.trusted_proxies.is_empty() {
        "failed credential checks per client address: not counted, since trusted_proxies is empty".into()
    } else {
        format!("failed credential checks per client address: {} at once, then {} a minute", r.burst, r.per_minute)
    }
}

async fn keys_cmd(k: KeysCmd, cfg: &Config, sealer: &seal::Sealer, pool: &sqlx::PgPool) -> Result<()> {
    match k {
        KeysCmd::List => {
            for (kid, state, created, published, until) in signing::list(pool).await? {
                println!(
                    "{kid} {state} created {} published {} until {}",
                    app::rfc3339(created),
                    published.map(app::rfc3339).unwrap_or("-".into()),
                    until.map(app::rfc3339).unwrap_or("-".into())
                );
            }
        }
        KeysCmd::Rotate => {
            signing::rotate(pool, sealer, cfg.assertion_lifetime_seconds, None).await?;
            println!("rotated");
        }
        KeysCmd::Revoke { kid } => {
            signing::revoke(pool, sealer, &kid).await?;
            tokio::time::sleep(Duration::from_secs(10)).await;
            println!(
                "revoked {kid}; check {} no longer lists it before restarting the relay",
                cfg.endpoint("/.well-known/jwks.json")
            );
        }
        KeysCmd::Rewrap => {
            let out = rewrap::rewrap(pool, sealer).await?;
            db::audit(
                pool,
                None,
                "keys-rewrap",
                json!({
                    "rewrapped": out.rewrapped, "already": out.already, "read_again": out.read_again, "unopened": out.unopened,
                }),
            )
            .await?;
            println!("rewrap: {} sealed again under the first master secret, {} already under it, {} read again after a change, {} that no listed secret opens",
                out.rewrapped, out.already, out.read_again, out.unopened);
            for line in rewrap::counts(pool, sealer).await? {
                println!("{line}");
            }
        }
        KeysCmd::Reset { yes } => {
            if !yes {
                bail!("keys reset ends every session and grant; confirm with --yes");
            }
            let mut tx = pool.begin().await?;
            signing::replace_all(&mut tx, sealer).await?;
            sqlx::query("update accounts set auth_counter = auth_counter + 1, refresh_sealed = null, refresh_client_id = null, token_count = token_count + 1")
                .execute(&mut *tx)
                .await?;
            sqlx::query("delete from sessions").execute(&mut *tx).await?;
            sqlx::query("delete from agent_grants").execute(&mut *tx).await?;
            db::audit(&mut *tx, None, "keys-reset", json!({})).await?;
            tx.commit().await?;
            println!("every key replaced; every session and grant ended");
        }
    }
    Ok(())
}

async fn find_account(pool: &sqlx::PgPool, who: &str) -> Result<app::Account> {
    let q = format!(
        "select {} from accounts where id::text = $1 or lower(email) = lower($1) or nostr_pubkey = $1 or provider_subject = $1",
        app::ACCOUNT_COLS
    );
    let rows: Vec<app::Account> = sqlx::query_as(&q).bind(who).fetch_all(pool).await?;
    match rows.len() {
        1 => Ok(rows.into_iter().next().expect("one")),
        0 => bail!("no account matches {who}"),
        n => bail!("{n} accounts match {who}; use the account id"),
    }
}

/// One account per line. `place` is where the timer checks it inside each
/// interval, in seconds from the interval's start (DESIGN.md section 14).
fn show(a: &app::Account, cfg: &Config) {
    println!(
        "{} {} email {} key {} counter {} cutoff {} latest_exp {} refresh {} last_check {} place {}/{} {}/{}",
        a.id,
        a.status,
        a.email.as_deref().unwrap_or("-"),
        a.nostr_pubkey.as_deref().unwrap_or("-"),
        a.auth_counter,
        a.cutoff.map(|c| c.to_string()).unwrap_or("-".into()),
        a.latest_exp.map(|c| c.to_string()).unwrap_or("-".into()),
        a.has_refresh,
        a.last_check_at.map(app::rfc3339).unwrap_or("-".into()),
        checker::place(a.id, cfg.check_interval_connected_seconds),
        cfg.check_interval_connected_seconds,
        checker::place(a.id, cfg.check_interval_idle_seconds),
        cfg.check_interval_idle_seconds,
    );
}

async fn users_cmd(u: UsersCmd, cfg: &Config, pool: &sqlx::PgPool) -> Result<()> {
    let actor = "operator";
    match u {
        UsersCmd::List => {
            let rows: Vec<app::Account> =
                sqlx::query_as(&format!("select {} from accounts order by created_at", app::ACCOUNT_COLS))
                    .fetch_all(pool)
                    .await?;
            for a in &rows {
                show(a, cfg);
            }
        }
        UsersCmd::Show { who } => {
            let a = find_account(pool, &who).await?;
            show(&a, cfg);
            if let Some(line) = directory::show_line(pool, cfg, &a).await? {
                println!("{line}");
            }
        }
        UsersCmd::Revoke { who } => {
            let a = find_account(pool, &who).await?;
            let o = revoke::revoke(pool, cfg, a.id, revoke::Kind::Revoke, actor).await?;
            println!("revoked {}: cutoff {}, {} relay commands queued", a.id, o.cutoff, o.commands.len());
        }
        UsersCmd::Block { who } => {
            let a = find_account(pool, &who).await?;
            let o = revoke::revoke(pool, cfg, a.id, revoke::Kind::Block, actor).await?;
            println!("blocked {}: cutoff {}, {} relay commands queued", a.id, o.cutoff, o.commands.len());
        }
        UsersCmd::Unblock { who } => {
            let a = find_account(pool, &who).await?;
            revoke::unblock(pool, cfg, a.id, actor).await?;
            println!("unblocked {}", a.id);
        }
        UsersCmd::Unlink { who } => {
            let a = find_account(pool, &who).await?;
            let o = revoke::revoke(pool, cfg, a.id, revoke::Kind::Unlink, actor).await?;
            println!("unlinked {}: key retired, {} relay commands queued", a.id, o.commands.len());
        }
        UsersCmd::AllowLogin { who, yes } => {
            let a = find_account(pool, &who).await?;
            if !yes {
                bail!(
                    "this lets {}'s next sign-in in without a provider login newer than their unlink. First end all \
                     of their sessions at the provider (Google: the Admin SDK's users.signOut), then run it again with --yes",
                    a.id
                );
            }
            match revoke::allow_login(pool, a.id, actor).await? {
                Some(at) => println!(
                    "allowed {}: the next sign-in needs no provider login newer than the unlink at {}",
                    a.id,
                    app::rfc3339(at)
                ),
                None => println!("nothing to clear for {}: no unlink waits for a new provider login", a.id),
            }
        }
    }
    Ok(())
}

async fn agents_cmd(a: AgentsCmd, cfg: &Config, pool: &sqlx::PgPool) -> Result<()> {
    match a {
        AgentsCmd::List => {
            let rows: Vec<(String, Uuid, String, Option<i64>)> =
                sqlx::query_as("select agent_pubkey, account_id, owner_pubkey, revoked_at from agents order by created_at")
                    .fetch_all(pool)
                    .await?;
            for (agent, acct, owner, revoked) in rows {
                println!(
                    "{agent} account {acct} owner {} {}",
                    &owner[..12],
                    if revoked.is_some() { "revoked" } else { "active" }
                );
            }
        }
        AgentsCmd::Revoke { agent } => {
            let acct: Option<Uuid> = sqlx::query_scalar("select account_id from agents where agent_pubkey = $1")
                .bind(&agent)
                .fetch_optional(pool)
                .await?;
            let Some(acct) = acct else { bail!("no agent {agent}") };
            let mut tx = pool.begin().await?;
            let owner = app::lock_account(&mut tx, acct).await?.context("owner")?;
            match revoke::revoke_agent_locked(&mut tx, cfg, &owner, &agent, "operator").await? {
                revoke::AgentRevoke::Revoked => println!("revoked agent {agent}"),
                revoke::AgentRevoke::AlreadyRevoked => println!("agent {agent} was already revoked"),
                revoke::AgentRevoke::NotFound => bail!("no agent {agent}"),
            }
            tx.commit().await?;
        }
    }
    Ok(())
}
