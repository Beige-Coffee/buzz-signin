//! The OpenID Connect provider (DESIGN.md sections 6.1, 9 and 10):
//! discovery, the authorization request, code exchange with PKCE, refresh,
//! ID token validation and UserInfo. Every request goes through the checked
//! client in `net`, with no redirects and no proxy.

use crate::config::Oidc;
use crate::net::{self, Policy};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use base64::Engine;
use jsonwebtoken::jwk::{AlgorithmParameters, JwkSet};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

#[derive(Debug, Clone, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub userinfo_endpoint: Option<String>,
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: bool,
    #[serde(default)]
    pub scopes_supported: Vec<String>,
}

#[derive(Deserialize)]
pub struct Tokens {
    pub id_token: Option<String>,
    pub refresh_token: Option<String>,
    pub access_token: Option<String>,
}

/// Shows which tokens came, never their values.
impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tokens")
            .field("id_token", &self.id_token.is_some())
            .field("refresh_token", &self.refresh_token.is_some())
            .field("access_token", &self.access_token.is_some())
            .finish()
    }
}

#[derive(Debug)]
pub enum Refresh {
    Ok(Tokens),
    /// The provider refused the token with `invalid_grant`.
    Refused(String),
    /// Anything else: the provider is unavailable for now.
    Unavailable(String),
    /// No answer arrived: the call failed or timed out.
    NoAnswer {
        timed_out: bool,
        detail: String,
    },
}

/// One authorization request's own values.
#[derive(Clone, Copy)]
pub struct AuthRequest<'a> {
    pub state: &'a str,
    pub nonce: &'a str,
    pub pkce_challenge: &'a str,
    /// The app asked for a new provider login (`prompt=login`).
    pub prompt_login: bool,
    /// A second trip: the provider's consent screen, with this subject
    /// offered as the account (`login_hint`).
    pub consent_for: Option<&'a str>,
    /// The server needs a login made now, after `users unlink`: `max_age=0`,
    /// so the provider authenticates the person again and puts `auth_time`
    /// in the ID token (OpenID Connect Core 1.0, section 3.1.2.1), and
    /// `prompt=login` unless this is the consent trip.
    pub fresh_login: bool,
}

pub struct Provider {
    pub cfg: Oidc,
    pub redirect_uri: String,
    http: reqwest::Client,
    policy: Policy,
    dev_insecure: bool,
    discovery: RwLock<Option<(Instant, Discovery)>>,
    keys: RwLock<Option<(Instant, JwkSet)>>,
}

const ALLOWED: [Algorithm; 8] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
];

/// The claims request for Google's `auth_time` (DESIGN.md section 9).
const GOOGLE_AUTH_TIME: &str = r#"{"id_token":{"auth_time":{"essential":true}}}"#;

impl Provider {
    pub fn new(cfg: &Oidc, public_url: &str, dev_insecure: bool) -> Result<Provider> {
        let policy = if cfg.allow_private_provider {
            Policy::PrivateProvider
        } else if dev_insecure {
            Policy::PublicOrLoopback
        } else {
            Policy::Public
        };
        let http = net::client(policy, cfg.ca_file.as_deref(), Duration::from_secs(20))?;
        Ok(Provider {
            cfg: cfg.clone(),
            redirect_uri: format!("{public_url}/oidc/callback"),
            http,
            policy,
            dev_insecure,
            discovery: RwLock::new(None),
            keys: RwLock::new(None),
        })
    }

    /// Every call to the provider goes over https, to an address its policy
    /// allows (DESIGN.md section 13): discovery, the key set, the token endpoint
    /// and UserInfo alike, whatever the discovery document names.
    fn endpoint_ok(&self, url: &str) -> Result<()> {
        net::check_url(url, self.policy)?;
        // dev_insecure: plain http to a provider on a loopback address only.
        let plain_ok = self.dev_insecure
            && url::Url::parse(url).map(|u| u.scheme() == "http" && crate::config::is_loopback(&u)).unwrap_or(false);
        if !url.starts_with("https://") && !plain_ok {
            bail!("{url} is not https");
        }
        Ok(())
    }

    async fn get_json(&self, url: &str) -> Result<Value> {
        self.endpoint_ok(url)?;
        let resp = self.http.get(url).header("accept", "application/json").send().await?;
        if !resp.status().is_success() {
            bail!("{url} answered {}", resp.status());
        }
        let body = net::read_limited(resp, 256 * 1024).await?;
        Ok(serde_json::from_slice(&body)?)
    }

    pub async fn discovery(&self) -> Result<Discovery> {
        if let Some((at, d)) = &*self.discovery.read().await {
            if at.elapsed() < Duration::from_secs(3600) {
                return Ok(d.clone());
            }
        }
        let url = format!("{}/.well-known/openid-configuration", self.cfg.issuer.trim_end_matches('/'));
        let d: Discovery = serde_json::from_value(self.get_json(&url).await?).context("discovery document")?;
        if d.issuer != self.cfg.issuer {
            bail!("the discovery document names issuer {}, not {}", d.issuer, self.cfg.issuer);
        }
        *self.discovery.write().await = Some((Instant::now(), d.clone()));
        Ok(d)
    }

    pub fn scope(&self) -> &'static str {
        if self.cfg.preset == "google" || self.cfg.refresh_tokens == "none" {
            "openid email profile"
        } else {
            "openid email profile offline_access"
        }
    }

    /// Whether a sign-in that brings no refresh token, for an account that has
    /// none, goes back to the provider once for its consent screen (DESIGN.md
    /// 6.1, a second trip). Google gives a refresh token at an account's first
    /// consent to this client and, later, only when asked for that screen.
    pub fn second_trip(&self) -> bool {
        self.cfg.preset == "google" && self.cfg.refresh_tokens == "required"
    }

    /// Whether the provider answers `prompt=login` and `max_age=0` with a new
    /// login, so the trip back after an unlink can help (DESIGN.md 6.1).
    /// Google does not: it answers at once with the browser's existing login
    /// and its older `auth_time`, so the `google` preset makes no such trip.
    pub fn takes_new_login(&self) -> bool {
        self.cfg.preset != "google"
    }

    pub async fn authorization_url(&self, r: &AuthRequest<'_>) -> Result<String> {
        let d = self.discovery().await?;
        self.authorization_url_at(&d.authorization_endpoint, r)
    }

    fn authorization_url_at(&self, endpoint: &str, r: &AuthRequest<'_>) -> Result<String> {
        let mut u = url::Url::parse(endpoint)?;
        {
            let mut q = u.query_pairs_mut();
            q.append_pair("response_type", "code")
                .append_pair("client_id", &self.cfg.client_id)
                .append_pair("redirect_uri", &self.redirect_uri)
                .append_pair("scope", self.scope())
                .append_pair("state", r.state)
                .append_pair("nonce", r.nonce)
                .append_pair("code_challenge", r.pkce_challenge)
                .append_pair("code_challenge_method", "S256");
            if self.second_trip() {
                q.append_pair("access_type", "offline");
            }
            match r.consent_for {
                // Not prompt=login as well: the person signed in a moment ago.
                Some(subject) if self.second_trip() => {
                    q.append_pair("prompt", "consent").append_pair("login_hint", subject);
                }
                _ if r.prompt_login || r.fresh_login => {
                    q.append_pair("prompt", "login");
                }
                _ => {}
            }
            if r.fresh_login {
                q.append_pair("max_age", "0");
            }
            // Google takes no request for a new login: it answered
            // prompt=login without one. It sends the time of the person's
            // last Google login when asked for it this way and its "Session
            // age claims" setting is on, and a sign-in after an unlink is
            // judged by that time (DESIGN.md 6.1;
            // https://developers.google.com/identity/siwg/security-bundle).
            if self.cfg.preset == "google" {
                q.append_pair("claims", GOOGLE_AUTH_TIME);
            }
        }
        Ok(u.to_string())
    }

    fn secret(&self) -> Result<&str> {
        self.cfg.client_secret.as_deref().ok_or_else(|| anyhow!("no OIDC client secret configured"))
    }

    async fn token_request(&self, form: &[(&str, &str)]) -> std::result::Result<(u16, Value), (bool, String)> {
        let d = self.discovery().await.map_err(|e| (false, e.to_string()))?;
        self.endpoint_ok(&d.token_endpoint).map_err(|e| (false, e.to_string()))?;
        let secret = self.secret().map_err(|e| (false, e.to_string()))?;
        let mut all: Vec<(&str, &str)> = form.to_vec();
        all.push(("client_id", &self.cfg.client_id));
        all.push(("client_secret", secret));
        let resp = self
            .http
            .post(&d.token_endpoint)
            .header("accept", "application/json")
            .form(&all)
            .send()
            .await
            .map_err(|e| (e.is_timeout(), e.to_string()))?;
        let status = resp.status().as_u16();
        let body = net::read_limited(resp, 256 * 1024).await.map_err(|e| (false, e.to_string()))?;
        let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        Ok((status, v))
    }

    pub async fn exchange_code(&self, code: &str, verifier: &str) -> Result<Tokens> {
        let (status, v) = self
            .token_request(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &self.redirect_uri),
                ("code_verifier", verifier),
            ])
            .await
            .map_err(|(_, e)| anyhow!("token endpoint: {e}"))?;
        if status != 200 {
            bail!("token endpoint answered {status}: {}", v.get("error").and_then(|e| e.as_str()).unwrap_or("?"));
        }
        Ok(serde_json::from_value(v)?)
    }

    pub async fn refresh(&self, refresh_token: &str) -> Refresh {
        match self.token_request(&[("grant_type", "refresh_token"), ("refresh_token", refresh_token)]).await {
            Err((timed_out, detail)) => Refresh::NoAnswer { timed_out, detail },
            Ok((200, v)) => match serde_json::from_value::<Tokens>(v) {
                Ok(t) => Refresh::Ok(t),
                Err(e) => Refresh::Unavailable(format!("unreadable answer: {e}")),
            },
            Ok((status, v)) => {
                let err = v.get("error").and_then(|e| e.as_str()).unwrap_or("").to_string();
                if status == 400 && err == "invalid_grant" {
                    Refresh::Refused(v.get("error_description").and_then(|e| e.as_str()).unwrap_or("").to_string())
                } else {
                    Refresh::Unavailable(format!("{status} {err}"))
                }
            }
        }
    }

    async fn jwks(&self, force: bool) -> Result<JwkSet> {
        if !force {
            if let Some((at, k)) = &*self.keys.read().await {
                if at.elapsed() < Duration::from_secs(3600) {
                    return Ok(k.clone());
                }
            }
        }
        let d = self.discovery().await?;
        let set: JwkSet = serde_json::from_value(self.get_json(&d.jwks_uri).await?).context("provider key set")?;
        *self.keys.write().await = Some((Instant::now(), set.clone()));
        Ok(set)
    }

    /// Validates an ID token: signature against the provider's keys, issuer,
    /// audience, expiry, and the nonce or subject when given. Shared-secret
    /// and unsigned algorithms are refused.
    pub async fn validate_id_token(&self, token: &str, nonce: Option<&str>, subject: Option<&str>) -> Result<Value> {
        let header = jsonwebtoken::decode_header(token)?;
        if !ALLOWED.contains(&header.alg) {
            bail!("ID token algorithm {:?} is not accepted", header.alg);
        }
        let kid = header.kid.clone();
        let mut set = self.jwks(false).await?;
        let find = |set: &JwkSet| -> Option<jsonwebtoken::jwk::Jwk> {
            match &kid {
                Some(k) => set.find(k).cloned(),
                None if set.keys.len() == 1 => set.keys.first().cloned(),
                None => None,
            }
        };
        let jwk = match find(&set) {
            Some(j) => j,
            None => {
                set = self.jwks(true).await?;
                find(&set).ok_or_else(|| anyhow!("no provider key for the ID token"))?
            }
        };
        // RFC 7518 section 3.3 asks for 2,048 bits. The library takes 1,024.
        if let AlgorithmParameters::RSA(rsa) = &jwk.algorithm {
            if rsa_bits(&rsa.n)? < 2048 {
                bail!("the provider's RSA key is shorter than 2,048 bits");
            }
        }
        let key = DecodingKey::from_jwk(&jwk)?;
        let mut v = Validation::new(header.alg);
        v.set_audience(&[&self.cfg.client_id]);
        v.set_issuer(&[&self.cfg.issuer]);
        v.leeway = 60;
        v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        let data = jsonwebtoken::decode::<Value>(token, &key, &v)?;
        let claims = data.claims;
        // Two things the library leaves to its caller: it never looks for
        // `iat`, and it takes a list of issuers that has the right one in it.
        if !claims.get("iat").is_some_and(Value::is_number) {
            bail!("ID token has no issue time");
        }
        if claims.get("iss").and_then(Value::as_str) != Some(self.cfg.issuer.as_str()) {
            bail!("ID token issuer is not one string, the provider's");
        }
        if let Some(azp) = claims.get("azp").and_then(|a| a.as_str()) {
            if azp != self.cfg.client_id {
                bail!("ID token azp is another client");
            }
        }
        if let Some(n) = nonce {
            if claims.get("nonce").and_then(|x| x.as_str()) != Some(n) {
                bail!("ID token nonce does not match");
            }
        }
        if let Some(s) = subject {
            if claims.get("sub").and_then(|x| x.as_str()) != Some(s) {
                bail!("ID token subject changed");
            }
        }
        Ok(claims)
    }

    pub async fn userinfo(&self, access_token: &str, subject: &str) -> Result<Value> {
        let d = self.discovery().await?;
        let Some(url) = d.userinfo_endpoint else { bail!("no UserInfo endpoint") };
        self.endpoint_ok(&url)?;
        let resp = self.http.get(&url).bearer_auth(access_token).header("accept", "application/json").send().await?;
        if !resp.status().is_success() {
            bail!("UserInfo answered {}", resp.status());
        }
        let v: Value = serde_json::from_slice(&net::read_limited(resp, 64 * 1024).await?)?;
        if v.get("sub").and_then(|x| x.as_str()) != Some(subject) {
            bail!("UserInfo subject does not match");
        }
        Ok(v)
    }

    /// Fills in claims the rules need that the ID token lacks, from UserInfo.
    /// An error means UserInfo could not be asked and the claims at hand do
    /// not pass the rules: they are incomplete, so nobody may be refused or
    /// revoked on them.
    pub async fn complete_claims(
        &self,
        rules: &[crate::config::Rule],
        mut claims: Value,
        access_token: Option<&str>,
    ) -> Result<Value> {
        if !crate::rules::missing(rules, &claims) {
            return Ok(claims);
        }
        let Some(at) = access_token else { return Ok(claims) };
        if self.discovery().await?.userinfo_endpoint.is_none() {
            return Ok(claims);
        }
        let sub = claims.get("sub").and_then(|s| s.as_str()).unwrap_or("").to_string();
        match self.userinfo(at, &sub).await {
            Ok(extra) => {
                if let (Some(c), Value::Object(e)) = (claims.as_object_mut(), extra) {
                    add_userinfo(c, e);
                }
                Ok(claims)
            }
            Err(_) if crate::rules::judge(&self.cfg, rules, &claims).is_ok() => Ok(claims),
            Err(e) => Err(e.context("the UserInfo endpoint could not be asked for claims the rules need")),
        }
    }
}

/// Adds what only UserInfo says to the ID token's claims. `email_verified`
/// speaks of the address in its own answer, so it is not carried over to
/// another one.
fn add_userinfo(claims: &mut Map<String, Value>, mut extra: Map<String, Value>) {
    let same = match (claims.get("email"), extra.get("email")) {
        (Some(Value::String(a)), Some(Value::String(b))) => a.eq_ignore_ascii_case(b),
        _ => false,
    };
    if !same && claims.contains_key("email") {
        extra.remove("email_verified");
    } else if !same && extra.contains_key("email") {
        claims.remove("email_verified");
    }
    fill_in(claims, &extra);
}

/// Adds to `claims` what only `extra` has, inside nested objects too, since
/// a rule may test `realm_access.roles`. What `claims` says already stays:
/// it comes from the signed ID token.
fn fill_in(claims: &mut Map<String, Value>, extra: &Map<String, Value>) {
    for (name, more) in extra {
        match (claims.get_mut(name), more) {
            (None, _) => {
                claims.insert(name.clone(), more.clone());
            }
            (Some(Value::Object(c)), Value::Object(e)) => fill_in(c, e),
            _ => {}
        }
    }
}

/// The length of an RSA key, from the modulus in its JWK.
fn rsa_bits(modulus: &str) -> Result<usize> {
    let bytes = B64U.decode(modulus).context("RSA key")?;
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    let bytes = &bytes[start..];
    Ok(bytes.first().map_or(0, |b| bytes.len() * 8 - b.leading_zeros() as usize))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::{jwk_for, sign_jws};
    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::Generate;
    use serde_json::json;

    fn provider(preset: &str) -> Provider {
        let cfg = Oidc {
            preset: preset.into(),
            issuer: "https://provider.test".into(),
            client_id: "client".into(),
            client_secret: None,
            client_secret_file: None,
            refresh_tokens: "required".into(),
            hosted_domains: vec![],
            ca_file: None,
            allow_private_provider: false,
        };
        Provider::new(&cfg, "https://signin.test", false).expect("provider")
    }

    /// A provider whose key set is at hand, so nothing is fetched, and the
    /// key it signs with.
    async fn with_a_key() -> (Provider, SigningKey) {
        let key = SigningKey::generate();
        // Providers list keys of other kinds beside it.
        let set = json!({ "keys": [
            { "kty": "RSA", "kid": "enc", "use": "enc", "alg": "RSA-OAEP", "n": "AQAB", "e": "AQAB" },
            { "kty": "NEW", "kid": "new", "use": "sig", "alg": "NEW-1", "pub": "AQAB" },
            jwk_for("k", &key),
        ] });
        let p = provider("generic");
        *p.keys.write().await = Some((Instant::now(), serde_json::from_value(set).expect("key set")));
        (p, key)
    }

    fn good_claims() -> Value {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        json!({ "iss": "https://provider.test", "aud": "client", "sub": "1234", "iat": now, "exp": now + 300, "nonce": "n" })
    }

    #[tokio::test]
    async fn an_id_token_needs_every_claim_in_its_own_type_and_value() {
        let (p, key) = with_a_key().await;
        let taken = async |claims: Value| {
            p.validate_id_token(&sign_jws("JWT", "k", &key, &claims), Some("n"), Some("1234")).await.is_ok()
        };
        let with = |name: &str, v: Value| {
            let mut c = good_claims();
            c[name] = v;
            c
        };
        assert!(taken(good_claims()).await);
        assert!(taken(with("aud", json!(["client"]))).await, "a list with this client in it");
        assert!(taken(with("azp", json!("client"))).await);
        for name in ["iss", "aud", "sub", "iat", "exp", "nonce"] {
            let mut c = good_claims();
            c.as_object_mut().expect("claims").remove(name);
            assert!(!taken(c).await, "without {name}");
        }
        // Another type than the standard's. Versions of the library before
        // 10.3 took such a claim for one that is absent (CVE-2026-25537).
        let soon = good_claims()["exp"].to_string();
        for (name, v) in [
            ("exp", json!(soon)),
            ("exp", json!(null)),
            ("iat", json!("1")),
            ("iss", json!(["https://provider.test"])),
            ("iss", json!(["https://provider.test", "https://other.test"])),
            ("iss", json!({ "https://provider.test": true })),
            ("aud", json!({ "client": true })),
            ("aud", json!(1)),
            ("sub", json!(1234)),
            ("nonce", json!(["n"])),
        ] {
            assert!(!taken(with(name, v.clone())).await, "{name} as {v}");
        }
        for (name, v) in [
            ("exp", json!(good_claims()["iat"].as_i64().expect("time") - 120)),
            ("iss", json!("https://other.test")),
            ("aud", json!("another")),
            ("aud", json!(["another"])),
            ("azp", json!("another")),
            ("sub", json!("5678")),
            ("nonce", json!("m")),
        ] {
            assert!(!taken(with(name, v.clone())).await, "{name} of {v}");
        }
    }

    #[tokio::test]
    async fn an_id_token_needs_the_providers_signature() {
        let (p, key) = with_a_key().await;
        let taken = async |token: String| p.validate_id_token(&token, Some("n"), None).await.is_ok();
        let good = sign_jws("JWT", "k", &key, &good_claims());
        assert!(taken(good.clone()).await);
        assert!(!taken(sign_jws("JWT", "k", &SigningKey::generate(), &good_claims())).await, "another key under its name");
        for kid in ["enc", "new"] {
            assert!(!taken(sign_jws("JWT", kid, &key, &good_claims())).await, "a key that does not sign: {kid}");
        }
        // The same claims under a header that asks for less.
        let rest = good.split_once('.').expect("token").1;
        for alg in ["none", "HS256", "RS256", "ES384", "EdDSA"] {
            let head = B64U.encode(json!({ "alg": alg, "typ": "JWT", "kid": "k" }).to_string());
            assert!(!taken(format!("{head}.{rest}")).await, "{alg}");
        }
        let claims = rest.split_once('.').expect("token").0;
        let unsigned = format!("{}.{claims}.", B64U.encode(json!({ "alg": "none" }).to_string()));
        assert!(!taken(unsigned).await, "no signature");
    }

    /// The server asks for 2,048 bits itself. Such a key gets as far as its
    /// signature, which is made up here.
    #[tokio::test]
    async fn an_rsa_key_needs_2048_bits() {
        let p = provider("generic");
        let head = B64U.encode(json!({ "alg": "RS256", "typ": "JWT", "kid": "r" }).to_string());
        let claims = B64U.encode(good_claims().to_string());
        for (leading, len, long_enough) in [
            (vec![], 128, false),
            (vec![0; 256], 128, false),
            (vec![0x7f], 255, false),
            (vec![0x80], 255, true),
            (vec![], 384, true),
        ] {
            let modulus = [leading, vec![0xff; len]].concat();
            let set = json!({ "keys": [{ "kty": "RSA", "kid": "r", "n": B64U.encode(&modulus), "e": "AQAB" }] });
            *p.keys.write().await = Some((Instant::now(), serde_json::from_value(set).expect("key set")));
            let token = format!("{head}.{claims}.{}", B64U.encode(vec![1; modulus.len()]));
            let e = p.validate_id_token(&token, None, None).await.expect_err("no such signature");
            let refused_for = if long_enough { "InvalidSignature" } else { "the provider's RSA key is shorter than 2,048 bits" };
            assert_eq!(e.to_string(), refused_for, "{} bytes, the first {:#x}", modulus.len(), modulus[0]);
        }
    }

    #[test]
    fn userinfo_fills_in_what_the_id_token_lacks_and_changes_nothing_it_says() {
        let mut c = json!({
            "sub": "1234", "email": "a@team.test", "email_verified": false,
            "realm_access": { "from": "token", "deep": {} }, "groups": ["a"]
        });
        let extra = json!({
            "sub": "5678", "email": "b@team.test", "email_verified": true, "name": "A",
            "realm_access": { "from": "userinfo", "roles": ["chat"], "deep": { "er": 1 } }, "groups": { "b": true }
        });
        fill_in(c.as_object_mut().expect("claims"), extra.as_object().expect("claims"));
        assert_eq!(
            c,
            json!({
                "sub": "1234", "email": "a@team.test", "email_verified": false, "name": "A",
                "realm_access": { "from": "token", "roles": ["chat"], "deep": { "er": 1 } }, "groups": ["a"]
            })
        );
    }

    #[test]
    fn email_verified_counts_only_for_the_address_in_its_own_answer() {
        let verified = |id_token: Value, userinfo: Value| {
            let (mut c, Value::Object(extra)) = (id_token, userinfo) else { panic!("claims") };
            add_userinfo(c.as_object_mut().expect("claims"), extra);
            crate::rules::verified_email(&c)
        };
        let ours = Some("a@team.test".to_string());
        // The ID token names the address and UserInfo says it is verified.
        let named = json!({ "email": "a@team.test" });
        assert_eq!(verified(named.clone(), json!({ "email": "A@Team.test", "email_verified": true })), ours);
        for other in [
            json!({ "email": "b@else.test", "email_verified": true }),
            json!({ "email": ["a@team.test"], "email_verified": true }),
            json!({ "email": null, "email_verified": true }),
            json!({ "email_verified": true }),
        ] {
            assert_eq!(verified(named.clone(), other.clone()), None, "{other}");
        }
        // UserInfo names it, and what the ID token calls verified has no name.
        let unnamed = json!({ "email_verified": true });
        assert_eq!(verified(json!({}), json!({ "email": "a@team.test", "email_verified": true })), ours);
        assert_eq!(verified(unnamed.clone(), json!({ "email": "a@team.test", "email_verified": true })), ours);
        for other in [json!({ "email": "a@team.test", "email_verified": false }), json!({ "email": "a@team.test" })] {
            assert_eq!(verified(unnamed.clone(), other.clone()), None, "{other}");
        }
        // What the ID token says about its own address stands.
        let said = json!({ "email": "a@team.test", "email_verified": false });
        assert_eq!(verified(said, json!({ "email": "a@team.test", "email_verified": true })), None);
    }

    #[test]
    fn every_provider_endpoint_must_be_https() {
        let p = provider("generic");
        assert!(p.endpoint_ok("https://provider.test/token").is_ok());
        assert!(p.endpoint_ok("http://provider.test/token").is_err());
        assert!(p.endpoint_ok("http://provider.test/userinfo").is_err());
        assert!(p.endpoint_ok("https://127.0.0.1/token").is_err());
        let cfg = p.cfg.clone();
        let dev = Provider::new(&cfg, "http://127.0.0.1:8443", true).expect("provider");
        assert!(dev.endpoint_ok("http://127.0.0.1:8080/token").is_ok());
        assert!(dev.endpoint_ok("http://localhost:8080/token").is_ok());
        assert!(dev.endpoint_ok("http://provider.test/token").is_err());
        assert!(dev.endpoint_ok("http://10.0.0.5/token").is_err());
        assert!(dev.endpoint_ok("https://10.0.0.5/token").is_err());
    }

    fn params(p: &Provider, r: &AuthRequest<'_>) -> Vec<(String, String)> {
        let u = p.authorization_url_at("https://provider.test/auth", r).expect("url");
        url::Url::parse(&u).expect("parse").query_pairs().into_owned().collect()
    }

    fn values<'a>(q: &'a [(String, String)], name: &str) -> Vec<&'a str> {
        q.iter().filter(|(k, _)| k == name).map(|(_, v)| v.as_str()).collect()
    }

    const FIRST: AuthRequest<'static> =
        AuthRequest { state: "s", nonce: "n", pkce_challenge: "c", prompt_login: false, consent_for: None, fresh_login: false };

    #[test]
    fn a_fresh_login_asks_again_and_for_auth_time() {
        for preset in ["generic", "google"] {
            let p = provider(preset);
            let q = params(&p, &AuthRequest { fresh_login: true, ..FIRST });
            assert_eq!(values(&q, "prompt"), ["login"], "{preset}");
            assert_eq!(values(&q, "max_age"), ["0"], "{preset}");
            let q = params(&p, &FIRST);
            assert!(values(&q, "max_age").is_empty(), "{preset}");
        }
        // Google's consent trip after a fresh login: consent, and auth_time again.
        let q = params(&provider("google"), &AuthRequest { fresh_login: true, consent_for: Some("1234"), ..FIRST });
        assert_eq!(values(&q, "prompt"), ["consent"]);
        assert_eq!(values(&q, "max_age"), ["0"]);
    }

    #[test]
    fn only_google_is_not_sent_back_for_a_new_login() {
        assert!(provider("generic").takes_new_login());
        assert!(!provider("google").takes_new_login());
    }

    #[test]
    fn google_asks_for_auth_time_in_every_request() {
        let p = provider("google");
        for r in [FIRST, AuthRequest { fresh_login: true, ..FIRST }, AuthRequest { consent_for: Some("1234"), ..FIRST }] {
            let q = params(&p, &r);
            let c: serde_json::Value = serde_json::from_str(values(&q, "claims")[0]).unwrap();
            assert_eq!(c, serde_json::json!({"id_token": {"auth_time": {"essential": true}}}));
        }
        assert!(values(&params(&provider("generic"), &FIRST), "claims").is_empty());
    }

    #[test]
    fn google_asks_for_consent_only_on_a_second_trip() {
        let p = provider("google");
        assert!(p.second_trip());
        let q = params(&p, &FIRST);
        assert_eq!(values(&q, "access_type"), ["offline"]);
        assert!(values(&q, "prompt").is_empty());
        assert!(values(&q, "login_hint").is_empty());
        let q = params(&p, &AuthRequest { prompt_login: true, ..FIRST });
        assert_eq!(values(&q, "prompt"), ["login"]);
        // The second trip: consent, with the account offered, and no new login.
        let q = params(&p, &AuthRequest { prompt_login: true, consent_for: Some("1234"), ..FIRST });
        assert_eq!(values(&q, "prompt"), ["consent"]);
        assert_eq!(values(&q, "login_hint"), ["1234"]);
        assert_eq!(values(&q, "access_type"), ["offline"]);
        assert_eq!(values(&q, "state"), ["s"]);
    }

    #[test]
    fn other_providers_get_none_of_googles_parameters() {
        let p = provider("generic");
        assert!(!p.second_trip());
        let q = params(&p, &AuthRequest { consent_for: Some("1234"), ..FIRST });
        assert!(values(&q, "access_type").is_empty());
        assert!(values(&q, "prompt").is_empty());
        assert!(values(&q, "login_hint").is_empty());
        assert!(values(&q, "max_age").is_empty());
        assert!(values(&q, "scope")[0].contains("offline_access"));
    }
}
