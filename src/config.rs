//! Configuration: one TOML file, with a few values that may come from the
//! environment instead (DESIGN.md section 9). Everything deployment-specific, such
//! as the provider, the domain and the relay addresses, lives here and never
//! in code.

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The server's public URL and NIP-FI issuer, with no trailing slash.
    pub public_url: String,
    pub listen: String,
    pub database_url: Option<String>,
    /// Files holding 32-byte master secrets; the first seals everything new.
    pub master_secret_files: Vec<PathBuf>,
    #[serde(default = "d_principal")]
    pub principal: String,
    #[serde(default = "d_lifetime")]
    pub assertion_lifetime_seconds: i64,
    #[serde(default = "d_session")]
    pub session_lifetime_seconds: i64,
    #[serde(default = "d_unlinked")]
    pub unlinked_session_seconds: i64,
    #[serde(default = "d_grant_idle")]
    pub grant_idle_seconds: i64,
    #[serde(default = "d_grant_max")]
    pub grant_max_seconds: i64,
    /// The relay's key-set refresh interval; a new signing key waits this
    /// plus `publish_margin_seconds` before it signs (section 7).
    #[serde(default = "d_refresh")]
    pub jwks_refresh_interval_seconds: i64,
    #[serde(default = "d_margin")]
    pub publish_margin_seconds: i64,
    #[serde(default = "d_true")]
    pub agents_enabled: bool,
    #[serde(default = "d_max_agents")]
    pub max_agents_per_owner: i64,
    #[serde(default = "d_check_connected")]
    pub check_interval_connected_seconds: i64,
    #[serde(default = "d_check_idle")]
    pub check_interval_idle_seconds: i64,
    /// Section 6.9: accept the app's own sign-out header on this one route.
    #[serde(default)]
    pub accept_app_signout_header: bool,
    /// App callbacks accepted as `return_to` besides loopback
    /// (block/buzz#10475, change 1): a private-use scheme that is a reverse
    /// domain name, or a claimed `https` URL. `return_to` must equal one of
    /// them as a whole string (`check_app_callback`).
    #[serde(default)]
    pub app_callbacks: Vec<String>,
    /// When the person is asked "Continue as ...?" before a login code goes
    /// to a private-use app callback (`Confirm`; DESIGN.md 6.1).
    #[serde(default)]
    pub confirm_sign_in: Confirm,
    /// Ask the same before a code goes to a loopback callback, which any
    /// program on the computer can open. Off by default.
    #[serde(default)]
    pub confirm_loopback: bool,
    /// How often the background workers run, in seconds. Tests set it low.
    #[serde(default = "d_tick")]
    pub worker_tick_seconds: u64,
    /// Rate limits (DESIGN.md section 14). See `RateLimits`.
    #[serde(default)]
    pub rate_limits: RateLimits,
    /// Keep a token after the last assertion has expired, and go on
    /// checking it, while a scheduled message could still be waiting at a
    /// relay (DESIGN.md section 10). Off by default.
    #[serde(default)]
    pub watch_signed_out: bool,
    /// Testing on one machine (DESIGN.md section 14): plain http for public_url
    /// and the provider on a loopback address, a loopback provider without
    /// allow_private_provider, and the login cookie without `Secure` and
    /// `__Host-`. Refused unless public_url is a loopback address.
    #[serde(default)]
    pub dev_insecure: bool,
    /// Address ranges of the operator's proxies (DESIGN.md section 14), such as
    /// `10.0.0.0/8` or a single address. Empty by default.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// The header a trusted proxy names the client in: `X-Forwarded-For`,
    /// read from the right past any trusted address, or a single-value
    /// header such as `CF-Connecting-IP`.
    #[serde(default = "d_client_header")]
    pub client_address_header: String,
    pub oidc: Oidc,
    pub access: Access,
    pub relays: Vec<Relay>,
    /// Directory sync (DESIGN.md section 19). Left out, there is none.
    pub directory: Option<Directory>,
}

/// The company's directory, which tells this server over SCIM who joins and
/// who leaves (DESIGN.md section 19).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Directory {
    /// Files that each hold one bearer token. Any of them is good, so a
    /// token can be changed without a gap.
    pub token_files: Vec<PathBuf>,
    /// The claim of the ID token that equals the directory's `externalId`.
    #[serde(default = "d_match_claim")]
    pub match_claim: String,
    /// How often each member list is read and compared.
    #[serde(default = "d_compare")]
    pub compare_interval_seconds: u64,
    /// The SHA-256 of each token, read from `token_files` at start.
    #[serde(skip)]
    pub token_hashes: Vec<Vec<u8>>,
}

impl std::fmt::Debug for Directory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Directory")
            .field("token_files", &self.token_files)
            .field("match_claim", &self.match_claim)
            .field("compare_interval_seconds", &self.compare_interval_seconds)
            .finish()
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Oidc {
    #[serde(default = "d_preset")]
    pub preset: String,
    pub issuer: String,
    pub client_id: String,
    /// When neither this nor `client_secret_file` is set: the file named by
    /// `BSI_OIDC_CLIENT_SECRET_FILE`, else the environment variable
    /// `BSI_OIDC_CLIENT_SECRET`.
    pub client_secret: Option<String>,
    /// A file holding the client secret and nothing else, read once at
    /// start, with whitespace around it trimmed (DESIGN.md section 9).
    pub client_secret_file: Option<PathBuf>,
    /// `required` or `none`. Left out, it is `required` for the `google`
    /// preset, and the server settles it from the provider's discovery
    /// document as it starts (DESIGN.md section 10, `refresh_tokens_from`).
    #[serde(default)]
    pub refresh_tokens: String,
    #[serde(default)]
    pub hosted_domains: Vec<String>,
    /// An extra certificate authority for the provider's endpoints only.
    pub ca_file: Option<PathBuf>,
    #[serde(default)]
    pub allow_private_provider: bool,
}

/// Every field but the client secret, which is never printed.
impl std::fmt::Debug for Oidc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Oidc")
            .field("preset", &self.preset)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret.as_ref().map(|_| "(set)"))
            .field("client_secret_file", &self.client_secret_file)
            .field("refresh_tokens", &self.refresh_tokens)
            .field("hosted_domains", &self.hosted_domains)
            .field("ca_file", &self.ca_file)
            .field("allow_private_provider", &self.allow_private_provider)
            .finish()
    }
}

/// When the server asks the person "Continue as ...?" before it sends a
/// login code to a private-use app callback. Any app on a phone may
/// register the same private-use scheme, so a hostile one can start a
/// sign-in of its own and receive the code (RFC 8252 sections 8.1 and 8.6).
/// A claimed `https` callback never gets the page: the phone opens it only
/// in the app that holds the domain.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Confirm {
    /// When the provider did not make the person log in during this
    /// sign-in: the ID token has no `auth_time`, or one from before the
    /// sign-in began (`routes::login::logged_in_during`).
    #[default]
    WhenSilent,
    /// On every such sign-in, for a provider whose `auth_time` can't be
    /// relied on.
    Always,
    /// Never.
    Never,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default)]
    pub emails: Vec<String>,
    #[serde(default)]
    pub email_domains: Vec<String>,
    /// A claim name, or a dotted path into nested claims.
    pub claim: Option<String>,
    #[serde(default)]
    pub claim_values: Vec<String>,
}

/// Rate limits (DESIGN.md section 14), counted in each process. Each is a burst
/// and a steady rate: a caller may send `burst` requests at once, and one
/// more for every `60 / per_minute` seconds after that.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimits {
    /// Each of the login start, the provider's callback, the code exchange
    /// and sign-out, counted on its own per client address: room for an
    /// office behind one address. A sign-in takes one of each of the first
    /// three, and one more from the callback's count when it shows the
    /// "Continue as ...?" page.
    #[serde(default = "d_rate_login")]
    pub login: Rate,
    /// The key set, per client address, counted apart from every other
    /// route: far above a relay's one fetch per refresh interval.
    #[serde(default = "d_rate_keys")]
    pub keys: Rate,
    /// Each of `/healthz` and `/readyz`, per client address.
    #[serde(default = "d_rate_health")]
    pub health: Rate,
    /// Routes that take a session, per session: room for the desktop app's
    /// seven requests in the last 15 seconds of a session (DESIGN.md section 14).
    #[serde(default = "d_rate_session")]
    pub session: Rate,
    /// The agent assertion route, per grant.
    #[serde(default = "d_rate_grant")]
    pub grant: Rate,
    /// Failed credential checks per client address: requests on the routes
    /// that take a session or grant whose credential is not valid, so a
    /// stranger's made-up tokens cost a bounded number of database reads.
    /// Counted only while `trusted_proxies` is set, and only under an
    /// address that is one client's (DESIGN.md section 14).
    #[serde(default = "d_rate_failed")]
    pub failed_credentials: Rate,
    /// The most callers each limit keeps in memory.
    #[serde(default = "d_max_tracked")]
    pub max_tracked: usize,
}

impl Default for RateLimits {
    fn default() -> RateLimits {
        RateLimits {
            login: d_rate_login(),
            keys: d_rate_keys(),
            health: d_rate_health(),
            session: d_rate_session(),
            grant: d_rate_grant(),
            failed_credentials: d_rate_failed(),
            max_tracked: d_max_tracked(),
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Rate {
    pub burst: u32,
    pub per_minute: u32,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Relay {
    /// The canonical `wss://host[:port]` form NIP-FA requires.
    pub url: String,
    /// A private address for commands and `/info`, such as
    /// `http://relay:3000`.
    pub command_url: Option<String>,
    /// An extra certificate authority for this relay's public address.
    pub ca_file: Option<PathBuf>,
    /// The three settings for keeping this relay's member list (DESIGN.md
    /// section 19): all of them or none. The community's id at the relay;
    pub community_id: Option<uuid::Uuid>,
    /// the relay's `RELAY_OPERATOR_API_ORIGIN`, which requests are signed for;
    pub operator_origin: Option<String>,
    /// and a file with an operator's Nostr secret key, 64 hex characters.
    pub operator_key_file: Option<PathBuf>,
    /// The key from `operator_key_file`, read at start.
    #[serde(skip)]
    pub operator_key: Option<crate::nostr::NostrKeys>,
}

/// What it takes to change a relay's member list.
#[derive(Clone, Copy)]
pub struct Operator<'a> {
    pub community: uuid::Uuid,
    pub origin: &'a str,
    pub keys: &'a crate::nostr::NostrKeys,
}

impl Relay {
    /// The settings for this relay's member list, when it has them.
    pub fn operator(&self) -> Option<Operator<'_>> {
        match (self.community_id, &self.operator_origin, &self.operator_key) {
            (Some(community), Some(origin), Some(keys)) => Some(Operator { community, origin, keys }),
            _ => None,
        }
    }

    /// All three settings or none, and an origin written as the relay has it.
    fn check_operator(&self) -> Result<()> {
        let settings = [
            ("community_id", self.community_id.is_some()),
            ("operator_origin", self.operator_origin.is_some()),
            ("operator_key_file", self.operator_key_file.is_some()),
        ];
        let named = |set: bool| settings.iter().filter(|s| s.1 == set).map(|s| s.0).collect::<Vec<_>>().join(" and ");
        if settings.iter().any(|s| s.1) && !settings.iter().all(|s| s.1) {
            bail!("relay {} sets {} but is missing {}: its member list needs all three", self.url, named(true), named(false));
        }
        if let Some(o) = &self.operator_origin {
            check_command_url(o).with_context(|| format!("operator_origin {o} of relay {}", self.url))?;
            if o.ends_with('/') {
                bail!("operator_origin {o} of relay {} must have no trailing slash", self.url);
            }
        }
        Ok(())
    }
}

fn d_principal() -> String {
    "buzz-signin".into()
}
fn d_lifetime() -> i64 {
    3600
}
fn d_session() -> i64 {
    30 * 86400
}
fn d_unlinked() -> i64 {
    900
}
fn d_grant_idle() -> i64 {
    30 * 86400
}
fn d_grant_max() -> i64 {
    90 * 86400
}
fn d_refresh() -> i64 {
    300
}
fn d_margin() -> i64 {
    60
}
fn d_true() -> bool {
    true
}
fn d_max_agents() -> i64 {
    20
}
fn d_check_connected() -> i64 {
    900
}
fn d_check_idle() -> i64 {
    3600
}
fn d_tick() -> u64 {
    10
}
fn d_client_header() -> String {
    "X-Forwarded-For".into()
}
fn d_rate_login() -> Rate {
    Rate { burst: 300, per_minute: 300 }
}
fn d_rate_keys() -> Rate {
    Rate { burst: 120, per_minute: 120 }
}
fn d_rate_health() -> Rate {
    Rate { burst: 120, per_minute: 120 }
}
fn d_rate_session() -> Rate {
    Rate { burst: 60, per_minute: 60 }
}
fn d_rate_grant() -> Rate {
    Rate { burst: 60, per_minute: 60 }
}
fn d_rate_failed() -> Rate {
    Rate { burst: 120, per_minute: 120 }
}
fn d_max_tracked() -> usize {
    50_000
}
fn d_match_claim() -> String {
    "sub".into()
}
fn d_compare() -> u64 {
    3600
}
fn d_preset() -> String {
    "generic".into()
}

impl Oidc {
    /// The client secret from the file, once, at start: `client_secret`,
    /// `client_secret_file`, then the environment's file and value, in that
    /// order. The file's name is the only thing about it ever printed.
    fn read_client_secret(&mut self, env_file: Option<PathBuf>, env_value: Option<String>) -> Result<()> {
        if self.client_secret.is_some() && self.client_secret_file.is_some() {
            bail!("[oidc] sets both client_secret and client_secret_file: keep one");
        }
        if self.client_secret.is_some() {
            return Ok(());
        }
        let Some(path) = self.client_secret_file.clone().or(env_file) else {
            self.client_secret = env_value;
            return Ok(());
        };
        self.client_secret = Some(read_secret_text("client secret", &path)?.to_string());
        self.client_secret_file = Some(path);
        Ok(())
    }
}

/// The text in a secret file, with whitespace around it trimmed. The file's
/// name is the only thing about it an error ever says.
fn read_secret_text(what: &str, path: &std::path::Path) -> Result<zeroize::Zeroizing<String>> {
    let raw =
        zeroize::Zeroizing::new(std::fs::read(path).with_context(|| format!("reading the {what} file {}", path.display()))?);
    let text = std::str::from_utf8(&raw).map_err(|_| anyhow::anyhow!("the {what} file {} is not text", path.display()))?.trim();
    if text.is_empty() {
        bail!("the {what} file {} is empty", path.display());
    }
    Ok(zeroize::Zeroizing::new(text.to_string()))
}

/// What `refresh_tokens` left unset comes to, by the scopes the provider's
/// discovery document lists: `required` where `offline_access` is one, which
/// is how the `generic` preset asks for a refresh token; nothing for any
/// other provider, which then needs the operator to set it (DESIGN.md section 10).
pub fn refresh_tokens_from(scopes_supported: &[String]) -> Option<&'static str> {
    scopes_supported.iter().any(|s| s == "offline_access").then_some("required")
}

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Config> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let mut cfg: Config = toml::from_str(&text).context("parsing the configuration")?;
        if let Ok(url) = std::env::var("BSI_DATABASE_URL") {
            cfg.database_url = Some(url);
        }
        if let Ok(files) = std::env::var("BSI_MASTER_SECRET_FILES") {
            cfg.master_secret_files = files.split(',').filter(|s| !s.is_empty()).map(PathBuf::from).collect();
        }
        if let Ok(v) = std::env::var("BSI_WATCH_SIGNED_OUT") {
            cfg.watch_signed_out = switch(&v).context("BSI_WATCH_SIGNED_OUT")?;
        }
        cfg.oidc.read_client_secret(
            std::env::var_os("BSI_OIDC_CLIENT_SECRET_FILE").map(PathBuf::from),
            std::env::var("BSI_OIDC_CLIENT_SECRET").ok(),
        )?;
        if cfg.oidc.refresh_tokens.is_empty() && cfg.oidc.preset == "google" {
            cfg.oidc.refresh_tokens = "required".into();
        }
        cfg.validate()?;
        cfg.read_directory_secrets()?;
        Ok(cfg)
    }

    /// The directory's tokens and the operators' keys, once, at start.
    fn read_directory_secrets(&mut self) -> Result<()> {
        if let Some(d) = &mut self.directory {
            for path in &d.token_files {
                let token = read_secret_text("directory token", path)?;
                if token.contains(char::is_whitespace) {
                    bail!("the directory token file {} must hold one token and nothing else", path.display());
                }
                d.token_hashes.push(crate::app::hash(&token));
            }
        }
        for r in &mut self.relays {
            if let Some(path) = &r.operator_key_file {
                let text = read_secret_text("operator key", path)?;
                let keys = crate::nostr::NostrKeys::from_hex(&text).with_context(|| {
                    format!("the operator key file {} must hold a Nostr secret key as 64 hex characters", path.display())
                })?;
                r.operator_key = Some(keys);
            }
        }
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        let u = url::Url::parse(&self.public_url).context("public_url")?;
        if self.dev_insecure && !is_loopback(&u) {
            bail!("dev_insecure is for testing on one machine: public_url must be a loopback address");
        }
        let plain_ok = self.dev_insecure && u.scheme() == "http";
        if (u.scheme() != "https" && !plain_ok) || u.path() != "/" || u.query().is_some() || self.public_url.ends_with('/') {
            bail!("public_url must be https://host[:port] with no path or trailing slash");
        }
        if !(300..=86400).contains(&self.assertion_lifetime_seconds) && std::env::var("BSI_TEST_SHORT_LIFETIMES").is_err() {
            bail!("assertion_lifetime_seconds must be from 300 to 86400");
        }
        if self.master_secret_files.is_empty() {
            bail!("master_secret_files must name at least one file");
        }
        for (i, r) in self.relays.iter().enumerate() {
            let expected = canonical_relay(&r.url).with_context(|| format!("relay url {}", r.url))?;
            if expected != r.url {
                bail!("relay url {} must be written as {expected}", r.url);
            }
            if self.relays[..i].iter().any(|o| o.url == r.url) {
                bail!("relay {} is listed twice", r.url);
            }
            if let Some(c) = &r.command_url {
                check_command_url(c).with_context(|| format!("command_url {c} of relay {}", r.url))?;
            }
            r.check_operator()?;
        }
        if self.relays.is_empty() {
            bail!("at least one relay is required");
        }
        if let Some(d) = &self.directory {
            if d.token_files.is_empty() {
                bail!("[directory] token_files must name at least one file");
            }
            if d.match_claim.trim().is_empty() {
                bail!("[directory] match_claim must name a claim of the ID token");
            }
            if d.compare_interval_seconds == 0 {
                bail!("[directory] compare_interval_seconds must be at least 1");
            }
        }
        crate::proxies::Proxies::new(&self.trusted_proxies, &self.client_address_header)?;
        let r = &self.rate_limits;
        for (name, rate) in [
            ("login", r.login),
            ("keys", r.keys),
            ("health", r.health),
            ("session", r.session),
            ("grant", r.grant),
            ("failed_credentials", r.failed_credentials),
        ] {
            if rate.burst == 0 || rate.per_minute == 0 {
                bail!("rate_limits.{name}: burst and per_minute must be at least 1");
            }
        }
        if self.oidc.issuer.contains("accounts.google.com") && self.oidc.preset != "google" {
            bail!("Google's issuer needs the google preset");
        }
        match self.oidc.refresh_tokens.as_str() {
            "" | "required" | "none" => {}
            other => bail!("refresh_tokens must be required or none, not {other}"),
        }
        if self.access.rules.is_empty() {
            bail!("at least one access rule is required; access is refused by default");
        }
        for c in &self.app_callbacks {
            check_app_callback(c).with_context(|| format!("app callback {c}"))?;
        }
        Ok(())
    }

    pub fn relay(&self, url: &str) -> Option<&Relay> {
        self.relays.iter().find(|r| r.url == url)
    }

    /// The relays whose member lists this server keeps: with a directory,
    /// those that have the three settings.
    pub fn member_lists(&self) -> impl Iterator<Item = &Relay> {
        self.relays.iter().filter(|r| self.directory.is_some() && r.operator().is_some())
    }

    pub fn endpoint(&self, path: &str) -> String {
        format!("{}{}", self.public_url, path)
    }

    /// How long a new signing key is published before it signs.
    pub fn publish_wait(&self) -> i64 {
        self.jwks_refresh_interval_seconds + self.publish_margin_seconds
    }
}

/// A setting that is on or off, from the environment. Anything else is an
/// error, so a misspelled `true` cannot turn the setting off.
fn switch(v: &str) -> Result<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => bail!("must be true or false, not {v:?}"),
    }
}

/// A relay's address for commands and `/info`: `http` or `https`, a host the
/// server may call (`net.rs`), and nothing after the port.
fn check_command_url(raw: &str) -> Result<()> {
    let u = url::Url::parse(raw).context("not a URL")?;
    if !matches!(u.scheme(), "http" | "https") {
        bail!("must begin with http:// or https://");
    }
    if !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some() || u.path() != "/" {
        bail!("nothing may follow the host and port");
    }
    crate::net::check_url(raw, crate::net::Policy::Relay)
}

/// NIP-FA's canonical relay URL: `wss://` and a lowercase host, no default
/// port, never port 80, nothing after the authority.
pub fn canonical_relay(raw: &str) -> Result<String> {
    let u = url::Url::parse(raw)?;
    if u.scheme() != "wss" {
        bail!("scheme must be wss");
    }
    if !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some() || u.path() != "/" {
        bail!("nothing may follow the host and port");
    }
    let host = u.host_str().context("host")?.to_ascii_lowercase();
    match u.port() {
        Some(80) => bail!("port 80 is not supported"),
        Some(p) => Ok(format!("wss://{host}:{p}")),
        None => Ok(format!("wss://{host}")),
    }
}

/// An app callback the operator lists (block/buzz#10475, change 1; RFC 8252
/// sections 7.1 and 7.2): a private-use scheme that is a reverse domain
/// name, such as `com.example.app:/callback`, or a claimed `https` URL on a
/// domain name. It must be written as the URL parser writes it, since
/// `return_to` is compared with it as a whole string, and it carries no
/// user, query or fragment. Loopback needs no listing; plain `http` is
/// refused.
pub fn check_app_callback(raw: &str) -> Result<()> {
    if raw.len() > 512 {
        bail!("longer than 512 characters");
    }
    let u = url::Url::parse(raw).context("not a URL")?;
    if u.as_str() != raw {
        bail!("must be written as {}", u.as_str());
    }
    if !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some() {
        bail!("no user, query or fragment");
    }
    match u.scheme() {
        "https" => {
            if !matches!(u.host(), Some(url::Host::Domain(_))) {
                bail!("an https callback needs a domain name, not an address");
            }
        }
        "http" => bail!("plain http is for loopback only, which needs no listing"),
        s => {
            if s.split('.').count() < 2 || s.split('.').any(|l| l.is_empty()) {
                bail!("a private-use scheme must be a reverse domain name, such as com.example.app");
            }
        }
    }
    Ok(())
}

/// Whether a URL's host is a loopback address, or `localhost`, which
/// resolves only to one (RFC 6761 section 6.3).
pub fn is_loopback(u: &url::Url) -> bool {
    match u.host() {
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// `https://` plus the relay URL's authority: the assertion's `aud`.
pub fn relay_audience(relay_url: &str) -> String {
    format!("https://{}", relay_url.trim_start_matches("wss://"))
}

/// The relay URL's authority, sent as `Host` on every request to the relay.
pub fn relay_authority(relay_url: &str) -> String {
    relay_url.trim_start_matches("wss://").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oidc() -> Oidc {
        toml::from_str("issuer = \"https://login.example.com\"\nclient_id = \"c\"").unwrap()
    }

    #[test]
    fn refresh_tokens_left_out_is_settled_from_the_providers_scopes() {
        assert_eq!(oidc().refresh_tokens, "", "left out, it is not set until the server starts");
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(refresh_tokens_from(&s(&["openid", "email", "offline_access"])), Some("required"));
        assert_eq!(refresh_tokens_from(&s(&["openid", "email", "profile"])), None);
        assert_eq!(refresh_tokens_from(&[]), None, "a document with no scopes listed");
    }

    #[test]
    fn the_client_secret_file_is_read_once_and_trimmed() {
        let dir = std::env::temp_dir().join(format!("bsi-config-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("client");
        std::fs::write(&file, "  s3cr3t-value\n").unwrap();
        let mut o = Oidc { client_secret_file: Some(file.clone()), ..oidc() };
        o.read_client_secret(None, Some("from-env".into())).unwrap();
        assert_eq!(o.client_secret.as_deref(), Some("s3cr3t-value"));
        // The file from the environment, when the configuration names none.
        let mut o = oidc();
        o.read_client_secret(Some(file.clone()), Some("from-env".into())).unwrap();
        assert_eq!(o.client_secret.as_deref(), Some("s3cr3t-value"));
        // The value from the environment, when no file is named anywhere.
        let mut o = oidc();
        o.read_client_secret(None, Some("from-env".into())).unwrap();
        assert_eq!(o.client_secret.as_deref(), Some("from-env"));
        // The value in the configuration wins over the environment.
        let mut o = Oidc { client_secret: Some("in-file".into()), ..oidc() };
        o.read_client_secret(Some(file.clone()), None).unwrap();
        assert_eq!(o.client_secret.as_deref(), Some("in-file"));
        // Both in the configuration, an empty file, a missing file: refused,
        // and no error names the secret.
        let mut o = Oidc { client_secret: Some("in-file".into()), client_secret_file: Some(file.clone()), ..oidc() };
        assert!(o.read_client_secret(None, None).is_err());
        std::fs::write(&file, " \n").unwrap();
        let e = Oidc { client_secret_file: Some(file.clone()), ..oidc() }.read_client_secret(None, None).unwrap_err();
        assert!(e.to_string().contains("is empty"), "{e}");
        let gone = dir.join("missing");
        let e = Oidc { client_secret_file: Some(gone), ..oidc() }.read_client_secret(None, None).unwrap_err();
        assert!(format!("{e:#}").contains("missing"), "{e:#}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_client_secret_is_never_printed() {
        let o = Oidc { client_secret: Some("s3cr3t-value".into()), ..oidc() };
        let shown = format!("{o:?}");
        assert!(!shown.contains("s3cr3t-value") && shown.contains("(set)"), "{shown}");
    }

    #[test]
    fn app_callbacks() {
        assert!(check_app_callback("xyz.block.buzz.mobile:/auth/callback").is_ok());
        assert!(check_app_callback("com.example.app://callback").is_ok());
        assert!(check_app_callback("https://app.example.com/buzz/callback").is_ok());
        // Not as the parser writes it, so it could never match.
        assert!(check_app_callback("XYZ.block.buzz.mobile:/auth/callback").is_err());
        assert!(check_app_callback("https://App.example.com/cb").is_err());
        assert!(check_app_callback("https://app.example.com").is_err());
        // No query, fragment or user.
        assert!(check_app_callback("com.example.app:/cb?x=1").is_err());
        assert!(check_app_callback("com.example.app:/cb#f").is_err());
        assert!(check_app_callback("https://u@app.example.com/cb").is_err());
        // Not a reverse domain name, plain http, an address.
        assert!(check_app_callback("myapp:/cb").is_err());
        assert!(check_app_callback("com..app:/cb").is_err());
        assert!(check_app_callback("http://app.example.com/cb").is_err());
        assert!(check_app_callback("https://192.0.2.1/cb").is_err());
        assert!(check_app_callback("https://[::1]/cb").is_err());
        assert!(check_app_callback(&format!("com.example.app:/{}", "a".repeat(600))).is_err());
    }

    #[test]
    fn the_continue_page_settings() {
        let mut c: Config = toml::from_str(include_str!("../stack/signin.toml")).unwrap();
        assert_eq!(c.confirm_sign_in, Confirm::WhenSilent, "left out");
        assert!(!c.confirm_loopback, "left out");
        #[derive(Deserialize)]
        struct One {
            confirm_sign_in: Confirm,
        }
        for (raw, want) in [("when_silent", Confirm::WhenSilent), ("always", Confirm::Always), ("never", Confirm::Never)] {
            let one: One = toml::from_str(&format!("confirm_sign_in = \"{raw}\"")).unwrap();
            assert_eq!(one.confirm_sign_in, want, "{raw}");
        }
        for raw in ["", "silent", "Always", "true"] {
            assert!(toml::from_str::<One>(&format!("confirm_sign_in = \"{raw}\"")).is_err(), "{raw}");
        }
        c.confirm_sign_in = Confirm::Always;
        c.confirm_loopback = true;
        c.master_secret_files = vec!["/data/master.bin".into()];
        c.validate().expect("any value is valid");
    }

    #[test]
    fn rate_limits_take_their_defaults_one_by_one() {
        let r: RateLimits = toml::from_str("session = { burst = 7, per_minute = 28 }").unwrap();
        assert_eq!(r.session, Rate { burst: 7, per_minute: 28 });
        assert_eq!(r.login, d_rate_login());
        assert_eq!(r.keys, d_rate_keys());
        assert_eq!(r.max_tracked, d_max_tracked());
        assert!(toml::from_str::<RateLimits>("sessions = { burst = 7, per_minute = 28 }").is_err());
        assert!(toml::from_str::<RateLimits>("session = { burst = 7 }").is_err());
    }

    #[test]
    fn command_addresses() {
        for good in
            ["http://relay:3000", "http://relay:3000/", "https://relay.internal", "http://10.0.0.5:3000", "http://[fd12::1]:3000"]
        {
            check_command_url(good).unwrap_or_else(|e| panic!("{good}: {e:#}"));
        }
        for bad in [
            "relay:3000",
            "relay",
            "",
            "wss://relay:3000",
            "http://relay:3000/buzz",
            "http://relay:3000?x=1",
            "http://u@relay:3000",
            "http://169.254.169.254",
        ] {
            assert!(check_command_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_relay_is_listed_once_with_a_usable_address() {
        let mut c: Config = toml::from_str(include_str!("../stack/signin.toml")).unwrap();
        c.master_secret_files = vec!["/data/master.bin".into()];
        c.validate().expect("the stack's own configuration");
        let again = Relay { url: c.relays[0].url.clone(), ..Default::default() };
        c.relays.push(again);
        assert!(c.validate().unwrap_err().to_string().contains("listed twice"));
        c.relays.pop();
        c.relays[0].command_url = Some("relay:3000".into());
        assert!(c.validate().is_err(), "an address without http://");
    }

    #[test]
    fn a_member_list_needs_all_three_settings_or_none() {
        let with = |settings: &str| {
            let text = include_str!("../stack/signin.toml");
            let mut c: Config = toml::from_str(&format!("{text}\n{settings}")).unwrap();
            c.master_secret_files = vec!["/data/master.bin".into()];
            c.validate().map_err(|e| format!("{e:#}"))
        };
        let id = "community_id = \"0f8f3c52-6a51-4c37-9a5b-6f0d1c2b3a4d\"\n";
        let origin = "operator_origin = \"https://admin.buzz.example.com\"\n";
        let key = "operator_key_file = \"/k\"\n";
        assert_eq!(with(""), Ok(()));
        assert_eq!(with(&format!("{id}{origin}{key}")), Ok(()));
        assert!(with(&format!("{id}{key}")).unwrap_err().contains("missing operator_origin"));
        assert!(with(origin).unwrap_err().contains("missing community_id and operator_key_file"));
        assert!(with(&format!("{id}{key}operator_origin = \"https://admin.buzz.example.com/\"")).is_err());
        let directory = |d: &str| with(&format!("[directory]\n{d}"));
        assert_eq!(directory("token_files = [\"/t\"]\ncompare_interval_seconds = 1"), Ok(()));
        for bad in [
            "token_files = []",
            "token_files = [\"/t\"]\ncompare_interval_seconds = 0",
            "token_files = [\"/t\"]\nmatch_claim = \" \"",
        ] {
            assert!(directory(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_switch_is_on_or_off_and_nothing_else() {
        for v in ["true", "True", "TRUE", "1", "yes", "on", " true\n"] {
            assert!(switch(v).unwrap(), "{v:?}");
        }
        for v in ["false", "False", "0", "no", "OFF"] {
            assert!(!switch(v).unwrap(), "{v:?}");
        }
        for v in ["", "tru", "enabled", "2"] {
            assert!(switch(v).is_err(), "{v:?}");
        }
    }

    #[test]
    fn no_rate_limit_is_zero() {
        let zero = Rate { burst: 0, per_minute: 60 };
        let changes: [fn(&mut RateLimits, Rate); 6] = [
            |r, z| r.login = z,
            |r, z| r.keys = z,
            |r, z| r.health = z,
            |r, z| r.session = z,
            |r, z| r.grant = z,
            |r, z| r.failed_credentials = z,
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut c: Config = toml::from_str(include_str!("../stack/signin.toml")).unwrap();
            c.master_secret_files = vec!["/data/master.bin".into()];
            change(&mut c.rate_limits, zero);
            assert!(c.validate().is_err(), "limit {i}");
        }
    }

    #[test]
    fn dev_insecure_is_for_one_machine_only() {
        let mut c: Config = toml::from_str(include_str!("../stack/signin.toml")).unwrap();
        c.master_secret_files = vec!["/data/master.bin".into()];
        c.validate().expect("the stack's own configuration");
        c.public_url = "http://127.0.0.1:8443".into();
        assert!(c.validate().is_err(), "plain http without dev_insecure");
        c.dev_insecure = true;
        c.validate().expect("plain http on a loopback address with dev_insecure");
        c.public_url = "http://localhost:8443".into();
        c.validate().expect("localhost with dev_insecure");
        c.public_url = "http://10.0.0.5:8443".into();
        assert!(c.validate().is_err(), "a private address");
        c.public_url = "https://signin.example.com".into();
        assert!(c.validate().is_err(), "dev_insecure with a public URL that is not loopback");
    }
}
