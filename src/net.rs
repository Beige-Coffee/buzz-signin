//! Requests the server makes (DESIGN.md section 13): no redirects, no proxy
//! from the environment, short limits, and a resolver that checks every
//! address a name gives before any connection is made.

use anyhow::{bail, Context, Result};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// Ordinary public addresses only.
    Public,
    /// Public, plus loopback, private and shared ranges (`allow_private_provider`).
    PrivateProvider,
    /// A relay's address, which the operator wrote: only link-local and
    /// metadata addresses are refused.
    Relay,
    /// Public, plus loopback: a provider on this machine under `dev_insecure`
    /// (DESIGN.md section 14), which allows nothing on a private network.
    PublicOrLoopback,
}

const METADATA: [IpAddr; 4] = [
    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), // AWS, Azure, Google Cloud, others
    IpAddr::V4(Ipv4Addr::new(169, 254, 170, 2)),   // AWS ECS task metadata
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)), // Alibaba Cloud
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)), // AWS IPv6 IMDS
];

#[derive(Debug, PartialEq, Eq)]
enum Class {
    Public,
    Loopback,
    Private,
    Shared,
    LinkLocal,
    Metadata,
    Other,
}

fn class_v4(a: Ipv4Addr) -> Class {
    let o = a.octets();
    if METADATA.contains(&IpAddr::V4(a)) {
        return Class::Metadata;
    }
    match o {
        [127, ..] => Class::Loopback,
        [10, ..] | [192, 168, ..] => Class::Private,
        [172, b, ..] if (16..=31).contains(&b) => Class::Private,
        [100, b, ..] if (64..=127).contains(&b) => Class::Shared,
        [169, 254, ..] => Class::LinkLocal,
        [0, ..] | [192, 0, 0, _] | [192, 0, 2, _] | [192, 88, 99, _] | [198, 51, 100, _] | [203, 0, 113, _] => Class::Other,
        [198, b, ..] if b == 18 || b == 19 => Class::Other,
        [a0, ..] if a0 >= 224 => Class::Other,
        _ => Class::Public,
    }
}

fn class(ip: IpAddr) -> Class {
    match ip {
        IpAddr::V4(a) => class_v4(a),
        IpAddr::V6(a) => {
            if METADATA.contains(&ip) {
                return Class::Metadata;
            }
            let s = a.segments();
            // An IPv6 address that only wraps an IPv4 one is judged by the
            // address inside it: mapped, compatible and NAT64.
            if s[0..5] == [0, 0, 0, 0, 0] && (s[5] == 0xffff || s[5] == 0) && !(s[6] == 0 && s[7] <= 1) {
                let v4 = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
                return class_v4(v4);
            }
            if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
                let v4 = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
                return class_v4(v4);
            }
            if a == Ipv6Addr::LOCALHOST {
                return Class::Loopback;
            }
            if (s[0] & 0xfe00) == 0xfc00 {
                return Class::Private;
            }
            if (s[0] & 0xffc0) == 0xfe80 {
                return Class::LinkLocal;
            }
            let other = a.is_unspecified()
                || (s[0] & 0xff00) == 0xff00 // multicast
                || (s[0] == 0x0100 && s[1..4] == [0, 0, 0]) // discard
                || (s[0] == 0x2001 && s[1] < 0x0200) // IETF protocol assignments
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                || s[0] == 0x2002 // 6to4
                || (s[0] & 0xfff0) == 0x3ff0 // documentation, 3fff::/20
                || s[0] == 0x5f00
                || (s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1)
                || s[0] == 0; // the rest of ::/8
            if other {
                Class::Other
            } else {
                Class::Public
            }
        }
    }
}

pub fn allowed(ip: IpAddr, policy: Policy) -> bool {
    let c = class(ip);
    match policy {
        Policy::Public => c == Class::Public,
        Policy::PrivateProvider => matches!(c, Class::Public | Class::Loopback | Class::Private | Class::Shared),
        Policy::Relay => !matches!(c, Class::LinkLocal | Class::Metadata),
        Policy::PublicOrLoopback => matches!(c, Class::Public | Class::Loopback),
    }
}

/// Looks the name up and refuses it if any address it gives is not allowed,
/// so a name cannot answer one way for the check and another for the
/// connection: reqwest connects only to the addresses returned here.
struct CheckedResolver {
    policy: Policy,
}

impl Resolve for CheckedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = self.policy;
        Box::pin(async move {
            let host = name.as_str().to_string();
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if addrs.is_empty() {
                return Err(format!("{host} has no address").into());
            }
            if let Some(bad) = addrs.iter().find(|a| !allowed(a.ip(), policy)) {
                return Err(format!("{host} resolves to {} which is not allowed", bad.ip()).into());
            }
            let it: Addrs = Box::new(addrs.into_iter());
            Ok(it)
        })
    }
}

pub fn client(policy: Policy, ca_file: Option<&Path>, total: Duration) -> Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(total)
        .user_agent("buzz-signin")
        .dns_resolver(Arc::new(CheckedResolver { policy }));
    if let Some(path) = ca_file {
        let pem = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        for cert in reqwest::Certificate::from_pem_bundle(&pem).context("ca_file")? {
            b = b.add_root_certificate(cert);
        }
    }
    Ok(b.build()?)
}

/// IP literals never reach the resolver, so they are checked here.
pub fn check_url(url: &str, policy: Policy) -> Result<()> {
    let u = url::Url::parse(url)?;
    match u.host() {
        Some(url::Host::Ipv4(a)) if !allowed(IpAddr::V4(a), policy) => bail!("{url}: address not allowed"),
        Some(url::Host::Ipv6(a)) if !allowed(IpAddr::V6(a), policy) => bail!("{url}: address not allowed"),
        None => bail!("{url}: no host"),
        _ => Ok(()),
    }
}

/// Reads a body up to `limit` bytes.
pub async fn read_limited(mut resp: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len() + chunk.len() > limit {
            bail!("answer larger than {limit} bytes");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes() {
        let p = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(allowed(p("8.8.8.8"), Policy::Public));
        assert!(allowed(p("11.42.0.10"), Policy::Public));
        for s in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.169.254",
            "192.0.2.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "2001:db8::1",
        ] {
            assert!(!allowed(p(s), Policy::Public), "{s}");
        }
        assert!(allowed(p("10.1.2.3"), Policy::PrivateProvider));
        assert!(allowed(p("127.0.0.1"), Policy::PrivateProvider));
        assert!(!allowed(p("169.254.169.254"), Policy::PrivateProvider));
        assert!(!allowed(p("100.100.100.200"), Policy::PrivateProvider));
        assert!(!allowed(p("fd00:ec2::254"), Policy::PrivateProvider));
        assert!(allowed(p("10.1.2.3"), Policy::Relay));
        assert!(!allowed(p("169.254.1.1"), Policy::Relay));
    }
}
