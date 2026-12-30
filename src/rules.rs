//! Access rules (DESIGN.md section 9): refused unless a rule allows. Email
//! and domain tests count only when `email_verified` is the boolean true.

use crate::config::{Oidc, Rule};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub fn claim<'a>(claims: &'a Value, path: &str) -> Option<&'a Value> {
    if let Some(v) = claims.get(path) {
        return Some(v);
    }
    let mut cur = claims;
    for part in path.split('.') {
        cur = cur.get(part)?;
    }
    Some(cur)
}

fn as_strings(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a.iter().flat_map(as_strings).collect(),
        Value::Bool(b) => vec![b.to_string()],
        Value::Number(n) => vec![n.to_string()],
        _ => vec![],
    }
}

pub fn verified_email(claims: &Value) -> Option<String> {
    if claims.get("email_verified") != Some(&Value::Bool(true)) {
        return None;
    }
    claims.get("email").and_then(|v| v.as_str()).map(|s| s.to_ascii_lowercase())
}

fn rule_allows(rule: &Rule, claims: &Value) -> bool {
    let mut tested = false;
    if !rule.emails.is_empty() {
        tested = true;
        let Some(email) = verified_email(claims) else { return false };
        if !rule.emails.iter().any(|e| e.to_ascii_lowercase() == email) {
            return false;
        }
    }
    if !rule.email_domains.is_empty() {
        tested = true;
        let Some(email) = verified_email(claims) else { return false };
        let domain = email.rsplit_once('@').map(|(_, d)| d.to_string()).unwrap_or_default();
        if !rule.email_domains.iter().any(|d| d.to_ascii_lowercase() == domain) {
            return false;
        }
    }
    if let Some(name) = &rule.claim {
        tested = true;
        let Some(v) = claim(claims, name) else { return false };
        let have = as_strings(v);
        if !rule.claim_values.iter().any(|want| have.contains(want)) {
            return false;
        }
    }
    tested
}

/// The provider-level checks and the rules. Returns the reason for a refusal.
pub fn judge(oidc: &Oidc, rules: &[Rule], claims: &Value) -> Result<(), &'static str> {
    if oidc.preset == "google" {
        let hd = claims.get("hd").and_then(|v| v.as_str());
        match hd {
            Some(hd) if oidc.hosted_domains.iter().any(|d| d.eq_ignore_ascii_case(hd)) => {}
            _ => return Err("hosted domain"),
        }
    }
    if rules.iter().any(|r| rule_allows(r, claims)) {
        Ok(())
    } else {
        Err("no rule allows")
    }
}

/// The claims the rules use, as kept with an account's last check.
pub fn needed(rules: &[Rule]) -> Vec<String> {
    let mut out = vec!["email".to_string(), "email_verified".to_string(), "hd".to_string()];
    for r in rules {
        if let Some(c) = &r.claim {
            if !out.contains(c) {
                out.push(c.clone());
            }
        }
    }
    out
}

pub fn kept(rules: &[Rule], claims: &Value) -> Value {
    let mut m = Map::new();
    for name in needed(rules) {
        if let Some(v) = claim(claims, &name) {
            m.insert(name, v.clone());
        }
    }
    Value::Object(m)
}

/// Whether a rule tests a claim that is not there, so that no answer but
/// "allowed" can be relied on. An email or domain rule tests two: `email`,
/// and `email_verified`, which some providers put only in UserInfo.
pub fn missing(rules: &[Rule], claims: &Value) -> bool {
    rules.iter().any(|r| match &r.claim {
        Some(c) => claim(claims, c).is_none(),
        None => false,
    }) || (rules.iter().any(|r| !r.emails.is_empty() || !r.email_domains.is_empty())
        && (claims.get("email").is_none() || claims.get("email_verified").is_none()))
}

/// The fingerprint kept with each account's check and sign-in, for the
/// re-check after the rules change (DESIGN.md section 10): the rules, and the
/// provider-level settings `judge` uses with them.
pub fn fingerprint(oidc: &Oidc, rules: &[Rule]) -> String {
    let text = format!("{:?}|{:?}|{rules:?}", oidc.preset, oidc.hosted_domains);
    hex::encode(&Sha256::digest(text.as_bytes())[..8])
}

/// The rules' answer on the claims kept from an account's last check or
/// sign-in, for an account with no refresh token to check with after the
/// rules change (DESIGN.md section 10).
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// A rule allows on the kept claims.
    Allowed,
    /// No rule allows, and the kept claims hold every claim a rule tests.
    Refused(&'static str),
    /// No rule allows on the kept claims, but a rule tests a claim that was
    /// not kept: the server cannot judge either way, and nobody is revoked
    /// on a guess.
    Undecided,
}

pub fn rejudge(oidc: &Oidc, rules: &[Rule], kept: &Value) -> Verdict {
    match judge(oidc, rules, kept) {
        Ok(()) => Verdict::Allowed,
        Err(_) if missing(rules, kept) => Verdict::Undecided,
        Err(why) => Verdict::Refused(why),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn oidc() -> Oidc {
        Oidc {
            preset: "generic".into(),
            issuer: "https://idp".into(),
            client_id: "c".into(),
            client_secret: None,
            client_secret_file: None,
            refresh_tokens: "required".into(),
            hosted_domains: vec![],
            ca_file: None,
            allow_private_provider: false,
        }
    }

    #[test]
    fn domains_need_verified_email() {
        let rules = vec![Rule { email_domains: vec!["acme.test".into()], ..Default::default() }];
        let ok = json!({"email": "A@Acme.test", "email_verified": true});
        let unverified = json!({"email": "a@acme.test", "email_verified": "true"});
        let other = json!({"email": "a@evil.test", "email_verified": true});
        assert!(judge(&oidc(), &rules, &ok).is_ok());
        assert!(judge(&oidc(), &rules, &unverified).is_err());
        assert!(judge(&oidc(), &rules, &other).is_err());
        assert!(judge(&oidc(), &[], &ok).is_err());
    }

    #[test]
    fn an_email_rule_needs_to_know_whether_the_email_is_verified() {
        let rules = vec![Rule { email_domains: vec!["team.test".into()], ..Default::default() }];
        let unknown = json!({"email": "a@team.test"});
        assert!(missing(&rules, &unknown), "so UserInfo is asked");
        assert_eq!(rejudge(&oidc(), &rules, &unknown), Verdict::Undecided, "and nobody is removed on it");
        assert!(judge(&oidc(), &rules, &unknown).is_err(), "nor let in");
        // An answer that is there decides, and one of another type than the
        // boolean is no yes.
        for v in [json!(false), json!("true"), json!(1)] {
            let said = json!({"email": "a@team.test", "email_verified": v});
            assert!(!missing(&rules, &said));
            assert_eq!(rejudge(&oidc(), &rules, &said), Verdict::Refused("no rule allows"), "{said}");
        }
        assert!(missing(&rules, &json!({"email_verified": true})));
        let groups = vec![Rule { claim: Some("groups".into()), claim_values: vec!["staff".into()], ..Default::default() }];
        assert!(!missing(&groups, &json!({"groups": []})), "a rule on another claim does not ask for it");
    }

    #[test]
    fn hosted_domains_match_in_any_case_and_an_account_without_one_is_refused() {
        let rules = vec![Rule { email_domains: vec!["team.test".into()], ..Default::default() }];
        let google = Oidc { preset: "google".into(), hosted_domains: vec!["Team.test".into()], ..oidc() };
        let person = |hd: Value| json!({"email": "a@team.test", "email_verified": true, "hd": hd});
        assert!(judge(&google, &rules, &person(json!("team.test"))).is_ok());
        assert!(judge(&google, &rules, &person(json!("TEAM.TEST"))).is_ok());
        assert_eq!(judge(&google, &rules, &person(json!("evil.test"))), Err("hosted domain"));
        // A personal Google account has no `hd`, whatever its email address.
        let personal = json!({"email": "a@team.test", "email_verified": true});
        assert_eq!(judge(&google, &rules, &personal), Err("hosted domain"));
        assert_eq!(rejudge(&google, &rules, &personal), Verdict::Refused("hosted domain"));
    }

    #[test]
    fn claim_paths() {
        let rules = vec![Rule { claim: Some("groups".into()), claim_values: vec!["staff".into()], ..Default::default() }];
        assert!(judge(&oidc(), &rules, &json!({"groups": ["x", "staff"]})).is_ok());
        assert!(judge(&oidc(), &rules, &json!({"groups": ["x"]})).is_err());
        let nested =
            vec![Rule { claim: Some("realm_access.roles".into()), claim_values: vec!["chat".into()], ..Default::default() }];
        assert!(judge(&oidc(), &nested, &json!({"realm_access": {"roles": ["chat"]}})).is_ok());
    }

    #[test]
    fn after_the_rules_change_kept_claims_allow_refuse_or_leave_it_open() {
        let old = vec![Rule { email_domains: vec!["team.test".into()], ..Default::default() }];
        let kept_a = kept(&old, &json!({"email": "a@team.test", "email_verified": true, "name": "A", "groups": ["staff"]}));
        let kept_b = kept(&old, &json!({"email": "b@team.test", "email_verified": true}));
        assert_eq!(kept_a, json!({"email": "a@team.test", "email_verified": true}), "only what the rules used is kept");
        // New rules on a claim that was kept: they decide.
        let emails = vec![Rule { emails: vec!["a@team.test".into()], ..Default::default() }];
        assert_eq!(rejudge(&oidc(), &emails, &kept_a), Verdict::Allowed);
        assert_eq!(rejudge(&oidc(), &emails, &kept_b), Verdict::Refused("no rule allows"));
        // A rule on a claim that was never kept: no answer, unless another
        // rule allows on what was kept.
        let groups = Rule { claim: Some("groups".into()), claim_values: vec!["staff".into()], ..Default::default() };
        assert_eq!(rejudge(&oidc(), std::slice::from_ref(&groups), &kept_a), Verdict::Undecided);
        let both = vec![groups, emails[0].clone()];
        assert_eq!(rejudge(&oidc(), &both, &kept_a), Verdict::Allowed);
        assert_eq!(rejudge(&oidc(), &both, &kept_b), Verdict::Undecided);
        // Nothing kept at all.
        assert_eq!(rejudge(&oidc(), &emails, &json!({})), Verdict::Undecided);
    }

    #[test]
    fn the_fingerprint_follows_the_rules_and_the_settings_judged_with_them() {
        let rules = vec![Rule { email_domains: vec!["team.test".into()], ..Default::default() }];
        let fp = fingerprint(&oidc(), &rules);
        assert_eq!(fp, fingerprint(&oidc(), &rules.clone()));
        assert_ne!(fp, fingerprint(&oidc(), &[Rule { email_domains: vec!["other.test".into()], ..Default::default() }]));
        let google = Oidc { preset: "google".into(), hosted_domains: vec!["team.test".into()], ..oidc() };
        assert_ne!(fp, fingerprint(&google, &rules));
        let other_domain = Oidc { hosted_domains: vec!["other.test".into()], ..google.clone() };
        assert_ne!(fingerprint(&google, &rules), fingerprint(&other_domain, &rules));
        assert_eq!(fp, fingerprint(&Oidc { client_id: "another".into(), ..oidc() }, &rules), "other settings leave it");
    }
}
