//! Rate limits (DESIGN.md section 14).
//!
//! Routes without a credential are counted per client address, each route
//! on its own: the login start, the provider's callback (limited like the
//! login start, and counting the answers to the "Continue as ...?" page it
//! shows) and the code exchange, whose code is not a session, grant or
//! account. Sign-out is counted that way too, since it answers alike
//! whatever token it is given. The key set and the two health routes are
//! counted apart from every other route, each per client address, so a flood
//! of login starts cannot keep a relay from the keys. The other routes with
//! a credential are counted per session or per agent grant, so one busy
//! machine cannot lock out its neighbours.
//!
//! Failed credential checks are also counted per client address, so a
//! stranger's made-up tokens cost a bounded number of database reads: an
//! address that has used up its allowance is refused before the read,
//! unless the server recognises the credential as one it gave out
//! (`recognise`). The same goes for sign-out over its limit, which then
//! counts per session, too. So nobody is kept in or out by somebody else's
//! tokens from the same address.
//! Behind a proxy the server has not been told about, everyone would share
//! one address, and one stranger's made-up tokens would get them all
//! refused. So this count runs only while
//! `trusted_proxies` is set, and only under an address that is one
//! client's: the client a trusted proxy names, or a peer that sent no
//! forwarding header (`proxies::Origin`). A success takes nothing from it.
//!
//! A login start or callback over its limit sends the browser back to the
//! app with `temporarily_unavailable` when its return address can be checked
//! without database work and is accepted, and gets the 429 with
//! `Retry-After` otherwise (`routes::login::limited`).
//!
//! Everything is counted in this process, in memory (DESIGN.md section 14), so
//! traffic from strangers writes nothing to the database (DESIGN.md section 6).
//! Each count keeps at most `max_tracked` callers. When it is full, callers
//! whose allowance has refilled are dropped, since they are the same as
//! callers never seen; if that frees too little, the count starts again
//! from empty, which only ever gives callers a full allowance.

use crate::config::{Rate, RateLimits};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// What a request is counted against.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Class {
    /// `/v1/login/start`, per client address.
    Start,
    /// The provider's callback and the answer to the "Continue as ...?"
    /// page, counted together, per client address.
    Callback,
    /// `/v1/login/exchange`, per client address.
    Exchange,
    /// `/v1/auth/logout`, per client address.
    Logout,
    /// The key set, per client address.
    Keys,
    /// `/healthz`, per client address.
    Healthz,
    /// `/readyz`, per client address.
    Readyz,
    /// Routes that take a session, per session.
    Session,
    /// The agent assertion route, per grant.
    Grant,
    /// Failed credential checks, per client address.
    Failed,
}

const CLASSES: [Class; 10] = [
    Class::Start,
    Class::Callback,
    Class::Exchange,
    Class::Logout,
    Class::Keys,
    Class::Healthz,
    Class::Readyz,
    Class::Session,
    Class::Grant,
    Class::Failed,
];

/// The key a request is counted under: a client address or a credential's hash.
pub type Key = [u8; 16];

struct Bucket {
    tokens: f64,
    at: Instant,
}

struct Table {
    rate: Rate,
    entries: Mutex<HashMap<Key, Bucket>>,
    refused: AtomicU64,
}

pub struct Limits {
    tables: HashMap<Class, Table>,
    max_tracked: usize,
    /// Whether failed credential checks are counted: while
    /// `trusted_proxies` is set.
    failures: bool,
}

impl Limits {
    pub fn new(cfg: &RateLimits, failures: bool) -> Limits {
        let rate = |c: Class| match c {
            Class::Start | Class::Callback | Class::Exchange | Class::Logout => cfg.login,
            Class::Keys => cfg.keys,
            Class::Healthz | Class::Readyz => cfg.health,
            Class::Session => cfg.session,
            Class::Grant => cfg.grant,
            Class::Failed => cfg.failed_credentials,
        };
        let tables = CLASSES
            .iter()
            .map(|&c| (c, Table { rate: rate(c), entries: Mutex::new(HashMap::new()), refused: AtomicU64::new(0) }))
            .collect();
        Limits { tables, max_tracked: cfg.max_tracked.max(1), failures }
    }

    /// Whether failed credential checks are counted per client address.
    pub fn failures(&self) -> bool {
        self.failures
    }

    /// Requests refused under one class since this process started.
    pub fn refused_by(&self, class: Class) -> u64 {
        self.tables[&class].refused.load(Ordering::Relaxed)
    }

    /// Requests refused since this process started, all routes together.
    pub fn refused(&self) -> u64 {
        self.tables.values().map(|t| t.refused.load(Ordering::Relaxed)).sum()
    }

    /// Takes one request from the caller's allowance. `None` lets it
    /// through; `Some(seconds)` says that nothing is left, with the whole
    /// seconds until one more request is allowed, for `Retry-After`.
    pub fn take(&self, class: Class, key: Key) -> Option<u64> {
        self.take_at(class, key, Instant::now())
    }

    /// Counts a request that is refused for this limit.
    pub fn note_refused(&self, class: Class) {
        // Logged at 1, 10, 100, ... refusals, so a flood cannot fill the log.
        let n = self.tables[&class].refused.fetch_add(1, Ordering::Relaxed) + 1;
        if power_of_ten(n) {
            tracing::warn!(?class, refused = n, "rate limit: requests refused since start");
        }
    }

    /// Before the database read on a route with a credential: `Some(seconds)`
    /// when the address has used up its allowance of failed credential
    /// checks. It takes nothing, and keeps nothing for an address with no
    /// failures.
    pub fn out_of_failures(&self, key: Key) -> Option<u64> {
        self.failures.then(|| self.out_of_failures_at(key, Instant::now())).flatten()
    }

    fn out_of_failures_at(&self, key: Key, now: Instant) -> Option<u64> {
        let t = &self.tables[&Class::Failed];
        let per_second = f64::from(t.rate.per_minute) / 60.0;
        let m = t.entries.lock().expect("rate limit count");
        let b = m.get(&key)?;
        let tokens = (b.tokens + now.saturating_duration_since(b.at).as_secs_f64() * per_second).min(f64::from(t.rate.burst));
        (tokens < 1.0).then(|| wait(tokens, per_second))
    }

    /// After a credential check failed: one from the address's allowance.
    /// Requests that passed `out_of_failures` together can take it below
    /// nothing, down to minus the burst, and the address then waits that
    /// much longer.
    pub fn count_failed(&self, key: Key) {
        if self.failures {
            self.count_failed_at(key, Instant::now());
        }
    }

    fn count_failed_at(&self, key: Key, now: Instant) {
        let burst = f64::from(self.tables[&Class::Failed].rate.burst);
        self.with_bucket(Class::Failed, key, now, |b, _| b.tokens = (b.tokens - 1.0).max(-burst));
    }

    fn take_at(&self, class: Class, key: Key, now: Instant) -> Option<u64> {
        self.with_bucket(class, key, now, |b, per_second| {
            if b.tokens >= 1.0 {
                b.tokens -= 1.0;
                None
            } else {
                Some(wait(b.tokens, per_second))
            }
        })
    }

    /// The caller's allowance, refilled to `now`, for `f` to use.
    fn with_bucket<R>(&self, class: Class, key: Key, now: Instant, f: impl FnOnce(&mut Bucket, f64) -> R) -> R {
        let t = &self.tables[&class];
        let burst = f64::from(t.rate.burst);
        let per_second = f64::from(t.rate.per_minute) / 60.0;
        let mut m = t.entries.lock().expect("rate limit count");
        if !m.contains_key(&key) && m.len() >= self.max_tracked {
            m.retain(|_, b| b.tokens + now.saturating_duration_since(b.at).as_secs_f64() * per_second < burst);
            if m.len() >= self.max_tracked - self.max_tracked / 10 {
                tracing::warn!(?class, tracked = m.len(), "rate limit count full: starting it again");
                m.clear();
            }
        }
        let b = m.entry(key).or_insert(Bucket { tokens: burst, at: now });
        let elapsed = now.saturating_duration_since(b.at).as_secs_f64();
        b.tokens = (b.tokens + elapsed * per_second).min(burst);
        b.at = now;
        f(b, per_second)
    }
}

/// Whole seconds until an allowance at `tokens` has one request again.
fn wait(tokens: f64, per_second: f64) -> u64 {
    ((1.0 - tokens) / per_second).ceil().max(1.0) as u64
}

fn power_of_ten(n: u64) -> bool {
    let s = n.to_string();
    s.starts_with('1') && s[1..].bytes().all(|b| b == b'0')
}

/// The key for a client address: an IPv4 address whole, an IPv6 address by
/// its /64, the block one subscriber is usually given.
pub fn address_key(ip: IpAddr) -> Key {
    match normalize(ip) {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => {
            let mut k = [0u8; 16];
            k[..8].copy_from_slice(&v6.octets()[..8]);
            k
        }
    }
}

/// The key for a session or grant: the first half of its SHA-256, so the
/// credential itself is not kept.
pub fn secret_key(secret: &str) -> Key {
    let d = Sha256::digest(secret.as_bytes());
    let mut k = [0u8; 16];
    k.copy_from_slice(&d[..16]);
    k
}

/// An IPv4 address written as IPv6 (`::ffff:192.0.2.7`) is the IPv4 address.
pub fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// The address a request is counted under when it carries no peer address.
pub const UNKNOWN: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn limits(burst: u32, per_minute: u32, max_tracked: usize) -> Limits {
        let r = Rate { burst, per_minute };
        Limits::new(&RateLimits { login: r, keys: r, health: r, session: r, grant: r, failed_credentials: r, max_tracked }, true)
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_burst_then_the_refill_rate() {
        let l = limits(3, 60, 100);
        let t0 = Instant::now();
        let k = address_key(ip("192.0.2.1"));
        for _ in 0..3 {
            assert_eq!(l.take_at(Class::Start, k, t0), None);
        }
        assert_eq!(l.take_at(Class::Start, k, t0), Some(1));
        // One a second at 60 a minute.
        assert_eq!(l.take_at(Class::Start, k, t0 + Duration::from_millis(1000)), None);
        assert_eq!(l.take_at(Class::Start, k, t0 + Duration::from_millis(1000)), Some(1));
        // Never more than the burst, however long the wait.
        let later = t0 + Duration::from_secs(3600);
        for _ in 0..3 {
            assert_eq!(l.take_at(Class::Start, k, later), None);
        }
        assert_eq!(l.take_at(Class::Start, k, later), Some(1));
    }

    #[test]
    fn retry_after_is_the_whole_seconds_until_the_next_request() {
        let l = limits(1, 6, 100); // one every 10 s
        let t0 = Instant::now();
        let k = address_key(ip("192.0.2.1"));
        assert_eq!(l.take_at(Class::Keys, k, t0), None);
        assert_eq!(l.take_at(Class::Keys, k, t0), Some(10));
        assert_eq!(l.take_at(Class::Keys, k, t0 + Duration::from_millis(2500)), Some(8));
        assert_eq!(l.take_at(Class::Keys, k, t0 + Duration::from_secs(10)), None);
    }

    #[test]
    fn each_route_and_caller_is_counted_apart() {
        let l = limits(1, 1, 100);
        let t0 = Instant::now();
        let a = address_key(ip("192.0.2.1"));
        let b = address_key(ip("192.0.2.2"));
        assert_eq!(l.take_at(Class::Start, a, t0), None);
        assert!(l.take_at(Class::Start, a, t0).is_some());
        // A flood of login starts leaves the same address its key set,
        // health, readiness, callback, exchange and sign-out allowances.
        for c in [Class::Keys, Class::Healthz, Class::Readyz, Class::Callback, Class::Exchange, Class::Logout] {
            assert_eq!(l.take_at(c, a, t0), None, "{c:?}");
        }
        // And a neighbour its own.
        assert_eq!(l.take_at(Class::Start, b, t0), None);
        // Sessions and grants are counted by their own key.
        assert_eq!(l.take_at(Class::Session, secret_key("one"), t0), None);
        assert_eq!(l.take_at(Class::Session, secret_key("two"), t0), None);
        assert!(l.take_at(Class::Session, secret_key("one"), t0).is_some());
        assert_eq!(l.take_at(Class::Grant, secret_key("one"), t0), None);
    }

    #[test]
    fn the_default_session_limit_leaves_room_for_the_end_of_a_session() {
        // DESIGN.md section 14: the desktop app was seen to ask seven times
        // in the last 15 seconds of a session. Forty more asks straight after
        // still go through.
        let l = Limits::new(&RateLimits::default(), true);
        let t0 = Instant::now();
        let k = secret_key("a session");
        for i in 0..7 {
            assert_eq!(l.take_at(Class::Session, k, t0 + Duration::from_millis(i * 2000)), None, "ask {i}");
        }
        for i in 0..40 {
            assert_eq!(l.take_at(Class::Session, k, t0 + Duration::from_secs(15) + Duration::from_millis(i * 10)), None);
        }
    }

    #[test]
    fn the_default_key_set_allowance_is_far_above_a_relays_fetches() {
        // A relay fetches once per refresh interval (DESIGN.md section 14). Even one
        // fetching every second for ten minutes is never refused.
        let l = Limits::new(&RateLimits::default(), true);
        let t0 = Instant::now();
        let k = address_key(ip("192.0.2.9"));
        for i in 0..600 {
            assert_eq!(l.take_at(Class::Keys, k, t0 + Duration::from_secs(i)), None, "fetch {i}");
        }
    }

    #[test]
    fn a_full_count_drops_refilled_callers_then_starts_again() {
        let l = limits(1, 60, 2);
        let t0 = Instant::now();
        let k = |i: u8| address_key(IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)));
        assert_eq!(l.take_at(Class::Start, k(1), t0), None);
        assert_eq!(l.take_at(Class::Start, k(2), t0), None);
        // A third address, two seconds later: both have refilled and go.
        assert_eq!(l.take_at(Class::Start, k(3), t0 + Duration::from_secs(2)), None);
        assert_eq!(l.tables[&Class::Start].entries.lock().unwrap().len(), 1);
        // Two more at once: the count is full of callers still in use, and
        // starts again rather than grow.
        assert_eq!(l.take_at(Class::Start, k(4), t0 + Duration::from_secs(2)), None);
        assert_eq!(l.take_at(Class::Start, k(5), t0 + Duration::from_secs(2)), None);
        assert!(l.tables[&Class::Start].entries.lock().unwrap().len() <= 2);
    }

    #[test]
    fn ipv6_is_counted_by_its_64_and_mapped_ipv4_as_ipv4() {
        assert_eq!(address_key(ip("2001:db8:1:2::1")), address_key(ip("2001:db8:1:2:ffff::9")));
        assert_ne!(address_key(ip("2001:db8:1:2::1")), address_key(ip("2001:db8:1:3::1")));
        assert_eq!(address_key(ip("::ffff:192.0.2.7")), address_key(ip("192.0.2.7")));
        assert_ne!(address_key(ip("192.0.2.7")), address_key(ip("192.0.2.8")));
    }

    #[test]
    fn failed_checks_refuse_an_address_once_its_allowance_is_used() {
        let l = limits(3, 60, 100);
        let t0 = Instant::now();
        let a = address_key(ip("192.0.2.1"));
        let b = address_key(ip("192.0.2.2"));
        // Nothing kept for an address with no failures, and successes take nothing.
        assert_eq!(l.out_of_failures_at(a, t0), None);
        assert!(l.tables[&Class::Failed].entries.lock().unwrap().is_empty());
        for _ in 0..3 {
            assert_eq!(l.out_of_failures_at(a, t0), None);
            l.count_failed_at(a, t0);
        }
        assert_eq!(l.out_of_failures_at(a, t0), Some(1));
        // A neighbour has its own allowance.
        assert_eq!(l.out_of_failures_at(b, t0), None);
        // One a second at 60 a minute.
        assert_eq!(l.out_of_failures_at(a, t0 + Duration::from_millis(1000)), None);
    }

    #[test]
    fn failures_counted_together_past_the_allowance_make_the_address_wait_longer() {
        let l = limits(3, 60, 100);
        let t0 = Instant::now();
        let a = address_key(ip("192.0.2.1"));
        // Ten requests passed the check at once and all failed: seven past
        // the allowance, but never more than the burst below nothing.
        for _ in 0..10 {
            l.count_failed_at(a, t0);
        }
        assert_eq!(l.out_of_failures_at(a, t0), Some(4));
        assert_eq!(l.out_of_failures_at(a, t0 + Duration::from_secs(3)), Some(1));
        assert_eq!(l.out_of_failures_at(a, t0 + Duration::from_secs(4)), None);
    }

    #[test]
    fn failed_checks_are_not_counted_without_trusted_proxies() {
        let r = Rate { burst: 1, per_minute: 1 };
        let l = Limits::new(
            &RateLimits { login: r, keys: r, health: r, session: r, grant: r, failed_credentials: r, max_tracked: 10 },
            false,
        );
        let a = address_key(ip("192.0.2.1"));
        for _ in 0..5 {
            assert_eq!(l.out_of_failures(a), None);
            l.count_failed(a);
        }
        assert!(l.tables[&Class::Failed].entries.lock().unwrap().is_empty());
        assert_eq!(l.refused_by(Class::Failed), 0);
    }

    #[test]
    fn refusals_are_logged_at_powers_of_ten() {
        let logged: Vec<u64> = (1..=20000).filter(|&n| power_of_ten(n)).collect();
        assert_eq!(logged, vec![1, 10, 100, 1000, 10000]);
    }
}
