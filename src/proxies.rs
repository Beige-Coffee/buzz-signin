//! The client address behind a proxy (DESIGN.md section 14).
//!
//! `trusted_proxies` lists the address ranges of the operator's proxies. A
//! request from one of them has its client address read from a configured
//! header: `X-Forwarded-For` by default, taken from the right past any
//! trusted addresses, or a single-value header such as `CF-Connecting-IP`.
//! A request from anywhere else has its forwarded headers ignored, so a
//! caller can never choose the address it is counted under. When a trusted
//! proxy's header is missing, repeated or malformed, the request is counted
//! against the proxy's own address and a counter, shown by `status`, goes
//! up. The list is empty by default, and the server logs a warning when
//! every request arrives from one address it does not trust, the sign of a
//! proxy it has not been told about.
//!
//! Each address also says where it came from (`Origin`), for the count of
//! failed credential checks, which must never put everyone behind one proxy
//! under one address (`limits`).

use crate::limits::normalize;
use anyhow::{bail, Context, Result};
use axum::http::{HeaderMap, HeaderName};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// An address range from `trusted_proxies`: `10.0.0.0/8`, `fd00::/8`, or a
/// single address.
#[derive(Clone, Debug, PartialEq)]
pub struct Net {
    addr: IpAddr,
    prefix: u8,
}

impl Net {
    pub fn parse(s: &str) -> Result<Net> {
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr = normalize(a.trim().parse::<IpAddr>().with_context(|| format!("trusted_proxies: {s}"))?);
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            Some(p) => p.trim().parse::<u8>().with_context(|| format!("trusted_proxies: {s}"))?,
            None => max,
        };
        if prefix > max {
            bail!("trusted_proxies: {s}: the prefix is longer than the address");
        }
        Ok(Net { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, normalize(ip)) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = if self.prefix == 0 { 0 } else { u32::MAX << (32 - self.prefix) };
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = if self.prefix == 0 { 0 } else { u128::MAX << (128 - self.prefix) };
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

/// Requests seen from untrusted, non-loopback peers in the current window,
/// for the warning about a proxy the server has not been told about.
struct Window {
    since: Instant,
    first: Option<IpAddr>,
    others: bool,
    count: u64,
}

/// How long a window lasts, and how many requests it needs before one
/// address alone means something.
/// Where the address a request is counted under came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The peer, which is not a trusted proxy and sent no forwarding header.
    Peer,
    /// The client a trusted proxy named in its header.
    Named,
    /// A trusted proxy that named no usable client: the proxy's own address.
    Proxy,
    /// A peer that is not a trusted proxy but sent a forwarding header: a
    /// proxy missing from `trusted_proxies`, or a caller posing as one.
    Unlisted,
}

impl Origin {
    /// Whether the address is one client's, not a proxy's for everyone behind it.
    pub fn one_client(self) -> bool {
        matches!(self, Origin::Peer | Origin::Named)
    }
}

/// The headers a proxy names its client in.
const FORWARDING: [&str; 3] = ["x-forwarded-for", "forwarded", "x-real-ip"];

const WINDOW: Duration = Duration::from_secs(600);
const WINDOW_MIN_REQUESTS: u64 = 50;

pub struct Proxies {
    nets: Vec<Net>,
    /// The header a trusted proxy names the client in, in lower case.
    header: String,
    /// Requests from a trusted proxy whose header was missing, repeated or
    /// malformed, which were counted against the proxy's own address.
    pub faults: AtomicU64,
    /// Requests with a forwarding header from a peer that is not a trusted
    /// proxy: `Origin::Unlisted`.
    pub unlisted: AtomicU64,
    window: Mutex<Window>,
}

impl Proxies {
    pub fn new(trusted: &[String], header: &str) -> Result<Proxies> {
        let nets = trusted.iter().map(|s| Net::parse(s)).collect::<Result<Vec<_>>>()?;
        let header = header.trim().to_ascii_lowercase();
        if header.is_empty() || HeaderName::from_bytes(header.as_bytes()).is_err() {
            bail!("client_address_header: {header:?} is not a header name");
        }
        Ok(Proxies {
            nets,
            header,
            faults: AtomicU64::new(0),
            unlisted: AtomicU64::new(0),
            window: Mutex::new(Window { since: Instant::now(), first: None, others: false, count: 0 }),
        })
    }

    fn trusts(&self, ip: IpAddr) -> bool {
        self.nets.iter().any(|n| n.contains(ip))
    }

    /// The client address a request is counted under.
    #[cfg(test)]
    pub fn client_address(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        self.resolve(peer, headers).0
    }

    /// The client address a request is counted under, and where it came from.
    pub fn resolve(&self, peer: IpAddr, headers: &HeaderMap) -> (IpAddr, Origin) {
        let peer = normalize(peer);
        if !self.trusts(peer) {
            self.note_untrusted(peer);
            if !self.forwards(headers) {
                return (peer, Origin::Peer);
            }
            let n = self.unlisted.fetch_add(1, Ordering::Relaxed) + 1;
            if n == 1 || n.is_multiple_of(1000) {
                tracing::warn!(%peer, unlisted = n,
                    "a forwarding header from an address not in trusted_proxies; failed credential checks from it are not counted");
            }
            return (peer, Origin::Unlisted);
        }
        let found = if self.header == "x-forwarded-for" { self.forwarded_for(headers) } else { self.single(headers) };
        match found {
            Some(ip) => (ip, Origin::Named),
            None => {
                let n = self.faults.fetch_add(1, Ordering::Relaxed) + 1;
                if n == 1 || n.is_multiple_of(1000) {
                    tracing::warn!(header = self.header, %peer, faults = n,
                        "a trusted proxy sent no usable client address; the request is counted against the proxy");
                }
                (peer, Origin::Proxy)
            }
        }
    }

    fn forwards(&self, headers: &HeaderMap) -> bool {
        headers.contains_key(self.header.as_str()) || FORWARDING.iter().any(|h| headers.contains_key(*h))
    }

    /// `X-Forwarded-For`, all lines read as one list: the rightmost address
    /// that is not a trusted proxy, or the leftmost when all are trusted.
    /// Read from the right, and only as far as that address: what stands
    /// before it came from the caller, and nothing the caller writes there,
    /// text or not, may change whom the request is counted under.
    fn forwarded_for(&self, headers: &HeaderMap) -> Option<IpAddr> {
        let mut entries: Vec<&[u8]> = vec![];
        for v in headers.get_all("x-forwarded-for") {
            entries.extend(v.as_bytes().split(|b| *b == b','));
        }
        if entries.is_empty() {
            return None;
        }
        let mut leftmost = None;
        for e in entries.iter().rev() {
            let ip = normalize(std::str::from_utf8(e).ok()?.trim().parse::<IpAddr>().ok()?);
            if !self.trusts(ip) {
                return Some(ip);
            }
            leftmost = Some(ip);
        }
        leftmost
    }

    /// A single-value header counts only when it appears once and holds one
    /// valid address.
    fn single(&self, headers: &HeaderMap) -> Option<IpAddr> {
        let mut values = headers.get_all(self.header.as_str()).iter();
        let v = values.next()?;
        if values.next().is_some() {
            return None;
        }
        v.to_str().ok()?.trim().parse::<IpAddr>().ok().map(normalize)
    }

    fn note_untrusted(&self, peer: IpAddr) {
        if peer.is_loopback() {
            return; // a health check on the same machine says nothing about proxies
        }
        let mut w = self.window.lock().expect("address window");
        w.count += 1;
        match w.first {
            None => w.first = Some(peer),
            Some(first) if first != peer => w.others = true,
            _ => {}
        }
    }

    /// Ends the window once it has lasted `WINDOW`, and returns the one
    /// address every request in it came from, when there was only one and
    /// enough requests to mean something. Called every few seconds.
    pub fn review(&self) -> Option<IpAddr> {
        self.review_at(Instant::now())
    }

    fn review_at(&self, now: Instant) -> Option<IpAddr> {
        let mut w = self.window.lock().expect("address window");
        if now.saturating_duration_since(w.since) < WINDOW {
            return None;
        }
        let one = if !w.others && w.count >= WINDOW_MIN_REQUESTS { w.first } else { None };
        *w = Window { since: now, first: None, others: false, count: 0 };
        one
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn ranges() {
        let n = Net::parse("10.231.19.0/24").unwrap();
        assert!(n.contains(ip("10.231.19.10")));
        assert!(n.contains(ip("::ffff:10.231.19.10")));
        assert!(!n.contains(ip("10.231.10.1")));
        assert!(Net::parse("10.231.19.10").unwrap().contains(ip("10.231.19.10")));
        assert!(!Net::parse("10.231.19.10").unwrap().contains(ip("10.231.19.11")));
        assert!(Net::parse("fd00::/8").unwrap().contains(ip("fd12::1")));
        assert!(!Net::parse("fd00::/8").unwrap().contains(ip("10.0.0.1")));
        assert!(Net::parse("0.0.0.0/0").unwrap().contains(ip("203.0.113.5")));
        assert!(Net::parse("10.0.0.0/33").is_err());
        assert!(Net::parse("proxy.example").is_err());
    }

    #[test]
    fn forwarded_for_from_a_trusted_proxy_only() {
        let p = Proxies::new(&["10.231.19.10".into(), "172.16.0.0/12".into()], "X-Forwarded-For").unwrap();
        let proxy = ip("10.231.19.10");
        // From anywhere else the header is ignored: a caller cannot choose its address.
        assert_eq!(p.client_address(ip("198.51.100.9"), &headers(&[("x-forwarded-for", "203.0.113.5")])), ip("198.51.100.9"));
        // From the proxy: the rightmost address that is not a trusted proxy.
        assert_eq!(p.client_address(proxy, &headers(&[("x-forwarded-for", "203.0.113.5")])), ip("203.0.113.5"));
        assert_eq!(
            p.client_address(proxy, &headers(&[("x-forwarded-for", "1.1.1.1, 203.0.113.5, 172.16.4.4")])),
            ip("203.0.113.5")
        );
        // Several header lines read as one list.
        assert_eq!(
            p.client_address(proxy, &headers(&[("x-forwarded-for", "1.1.1.1"), ("x-forwarded-for", "203.0.113.6")])),
            ip("203.0.113.6")
        );
        // Every address trusted: the leftmost.
        assert_eq!(p.client_address(proxy, &headers(&[("x-forwarded-for", "172.16.0.1, 172.16.0.2")])), ip("172.16.0.1"));
        // Missing or malformed: the proxy's own address, and the fault is counted.
        assert_eq!(p.faults.load(Ordering::Relaxed), 0);
        assert_eq!(p.client_address(proxy, &headers(&[])), proxy);
        assert_eq!(p.client_address(proxy, &headers(&[("x-forwarded-for", "203.0.113.5, not-an-address")])), proxy);
        assert_eq!(p.client_address(proxy, &headers(&[("x-forwarded-for", "")])), proxy);
        assert_eq!(p.faults.load(Ordering::Relaxed), 3);
    }

    /// What a caller writes in the header stands before the address the
    /// proxy adds, on the same line or on one of its own.
    #[test]
    fn a_caller_cannot_spoil_the_address_the_proxy_adds() {
        let p = Proxies::new(&["10.231.19.10".into()], "X-Forwarded-For").unwrap();
        let proxy = ip("10.231.19.10");
        for theirs in [&b"\xe9"[..], b"\xff\xfe, \x80", b"nonsense", b",,,", b"1.1.1.1", b""] {
            let mut line = theirs.to_vec();
            line.extend_from_slice(b", 203.0.113.5");
            let mut one = HeaderMap::new();
            one.append("x-forwarded-for", HeaderValue::from_bytes(&line).unwrap());
            assert_eq!(p.resolve(proxy, &one), (ip("203.0.113.5"), Origin::Named), "{theirs:?}");
            let mut two = HeaderMap::new();
            two.append("x-forwarded-for", HeaderValue::from_bytes(theirs).unwrap());
            two.append("x-forwarded-for", HeaderValue::from_static("203.0.113.5"));
            assert_eq!(p.resolve(proxy, &two), (ip("203.0.113.5"), Origin::Named), "{theirs:?} on its own line");
        }
        assert_eq!(p.faults.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_single_value_header_counts_once_and_whole() {
        let p = Proxies::new(&["10.231.19.10".into()], "CF-Connecting-IP").unwrap();
        let proxy = ip("10.231.19.10");
        assert_eq!(p.client_address(proxy, &headers(&[("cf-connecting-ip", "203.0.113.5")])), ip("203.0.113.5"));
        assert_eq!(p.client_address(proxy, &headers(&[("cf-connecting-ip", "2001:db8::5")])), ip("2001:db8::5"));
        // X-Forwarded-For is not read when another header is configured.
        assert_eq!(p.client_address(proxy, &headers(&[("x-forwarded-for", "203.0.113.5")])), proxy);
        assert_eq!(
            p.client_address(proxy, &headers(&[("cf-connecting-ip", "203.0.113.5"), ("cf-connecting-ip", "203.0.113.6")])),
            proxy
        );
        assert_eq!(p.client_address(proxy, &headers(&[("cf-connecting-ip", "203.0.113.5, 203.0.113.6")])), proxy);
        assert_eq!(p.faults.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn each_address_says_where_it_came_from() {
        let p = Proxies::new(&["172.16.0.0/12".to_string()], "x-forwarded-for").unwrap();
        let proxy = ip("172.16.4.4");
        let stranger = ip("198.51.100.9");
        assert_eq!(p.resolve(stranger, &headers(&[])), (stranger, Origin::Peer));
        assert_eq!(p.resolve(proxy, &headers(&[("x-forwarded-for", "203.0.113.5")])), (ip("203.0.113.5"), Origin::Named));
        assert_eq!(p.resolve(proxy, &headers(&[])), (proxy, Origin::Proxy));
        // A forwarding header from a peer that is not trusted: a proxy
        // missing from the list, or a caller posing as one.
        for h in ["x-forwarded-for", "forwarded", "x-real-ip"] {
            assert_eq!(p.resolve(stranger, &headers(&[(h, "203.0.113.5")])), (stranger, Origin::Unlisted), "{h}");
        }
        assert_eq!(p.unlisted.load(Ordering::Relaxed), 3);
        let cf = Proxies::new(&["172.16.0.0/12".to_string()], "CF-Connecting-IP").unwrap();
        assert_eq!(cf.resolve(stranger, &headers(&[("cf-connecting-ip", "203.0.113.5")])).1, Origin::Unlisted);
        assert!(Origin::Peer.one_client() && Origin::Named.one_client());
        assert!(!Origin::Proxy.one_client() && !Origin::Unlisted.one_client());
    }

    #[test]
    fn with_no_trusted_proxies_the_peer_is_the_client() {
        let p = Proxies::new(&[], "x-forwarded-for").unwrap();
        assert_eq!(p.client_address(ip("10.231.19.10"), &headers(&[("x-forwarded-for", "203.0.113.5")])), ip("10.231.19.10"));
        assert!(Proxies::new(&["not a range".into()], "x-forwarded-for").is_err());
        assert!(Proxies::new(&[], "bad header").is_err());
        assert!(Proxies::new(&[], "").is_err());
    }

    #[test]
    fn one_untrusted_address_for_a_whole_window_is_reported() {
        let p = Proxies::new(&[], "x-forwarded-for").unwrap();
        let t0 = p.window.lock().unwrap().since;
        for _ in 0..WINDOW_MIN_REQUESTS {
            p.client_address(ip("10.231.19.10"), &HeaderMap::new());
            p.client_address(ip("127.0.0.1"), &HeaderMap::new()); // loopback is left out
        }
        assert_eq!(p.review_at(t0 + Duration::from_secs(10)), None, "the window has not ended");
        assert_eq!(p.review_at(t0 + WINDOW), Some(ip("10.231.19.10")));
        // A new window: two addresses, no report.
        for _ in 0..WINDOW_MIN_REQUESTS {
            p.client_address(ip("10.231.19.10"), &HeaderMap::new());
        }
        p.client_address(ip("198.51.100.9"), &HeaderMap::new());
        assert_eq!(p.review_at(t0 + WINDOW * 2), None);
        // Too few requests to mean anything.
        p.client_address(ip("10.231.19.10"), &HeaderMap::new());
        assert_eq!(p.review_at(t0 + WINDOW * 3), None);
    }

    #[test]
    fn a_named_proxy_is_not_reported() {
        let p = Proxies::new(&["10.231.19.10".into()], "x-forwarded-for").unwrap();
        let t0 = p.window.lock().unwrap().since;
        for _ in 0..WINDOW_MIN_REQUESTS * 2 {
            p.client_address(ip("10.231.19.10"), &headers(&[("x-forwarded-for", "203.0.113.5")]));
        }
        assert_eq!(p.review_at(t0 + WINDOW), None);
    }
}
