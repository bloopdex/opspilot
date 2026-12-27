//! Network checks must never reach cloud metadata services (threat model T15). The guard runs in the resolver that
//! the HTTP client actually connects through, so a host name that resolves differently on a second lookup (DNS
//! rebinding) cannot slip past a check made earlier.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

fn forbidden_v4(v: Ipv4Addr) -> bool {
    let o = v.octets();
    // link-local (AWS, GCP, Azure, ...), Alibaba Cloud, Oracle Cloud
    (o[0] == 169 && o[1] == 254) || o == [100, 100, 100, 200] || o == [192, 0, 0, 192]
}

/// Addresses a check must never reach: cloud metadata services, also when written as IPv6.
pub fn forbidden_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => forbidden_v4(v),
        IpAddr::V6(v) => {
            let s = v.segments();
            // fd00:ec2::/32 (AWS IPv6 metadata)
            (s[0] == 0xfd00 && s[1] == 0x0ec2)
                // ::a.b.c.d and ::ffff:a.b.c.d
                || v.to_ipv4().is_some_and(forbidden_v4)
                // NAT64 64:ff9b::/96
                || (s[..6] == [0x64, 0xff9b, 0, 0, 0, 0]
                    && forbidden_v4(Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8)))
        }
    }
}

/// The default resolver, refusing a host if any of its addresses is forbidden.
#[derive(Debug, Default)]
struct Guarded(DefaultResolver);

impl Resolver for Guarded {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let addrs = self.0.resolve(uri, config, timeout)?;
        if addrs.iter().any(|a| forbidden_addr(a.ip())) {
            return Err(ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "the host resolves to a cloud metadata address; refused",
            )));
        }
        Ok(addrs)
    }
}

/// An HTTP client for checks: guarded resolver, no redirects, statuses returned as values.
pub fn check_client(timeout: Duration, user_agent: &str) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .max_redirects(0)
        .user_agent(user_agent)
        .build();
    ureq::Agent::with_parts(config, DefaultConnector::default(), Guarded::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_addresses_in_every_spelling() {
        for a in [
            "169.254.169.254",
            "100.100.100.200",
            "192.0.0.192",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "::a9fe:a9fe",
            "64:ff9b::a9fe:a9fe",
        ] {
            assert!(forbidden_addr(a.parse().unwrap()), "{a}");
        }
        for a in [
            "10.0.0.1",
            "127.0.0.1",
            "::1",
            "192.168.1.10",
            "2001:db8::1",
            "64:ff9b::a00:1",
        ] {
            assert!(!forbidden_addr(a.parse().unwrap()), "{a}");
        }
    }

    #[test]
    fn the_client_refuses_a_metadata_host_at_connect_time() {
        let e = check_client(Duration::from_secs(2), "test")
            .get("http://169.254.169.254/latest/meta-data/")
            .call();
        assert!(e.unwrap_err().to_string().contains("metadata"));
    }
}
