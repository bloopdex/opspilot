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

/// True for a URL whose host is this machine (localhost or a loopback address): plain http:// is acceptable only there.
pub fn is_loopback_url(url: &str) -> bool {
    url.parse::<ureq::http::Uri>().is_ok_and(|u| {
        u.host().is_some_and(|h| {
            h.eq_ignore_ascii_case("localhost")
                || h.trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        })
    })
}

/// TLS settings that trust only the certificates in `ca_file` (a private CA), or the built-in web roots without one.
pub fn tls_config(ca_file: Option<&std::path::Path>) -> Result<ureq::tls::TlsConfig, String> {
    let mut tls = ureq::tls::TlsConfig::builder();
    if let Some(ca) = ca_file {
        let pem = std::fs::read(ca).map_err(|e| format!("cannot read {}: {e}", ca.display()))?;
        let certs: Vec<_> = ureq::tls::parse_pem(&pem)
            .filter_map(|i| match i {
                Ok(ureq::tls::PemItem::Certificate(c)) => Some(c),
                _ => None,
            })
            .collect();
        if certs.is_empty() {
            return Err(format!("{} holds no certificate", ca.display()));
        }
        tls = tls.root_certs(ureq::tls::RootCerts::new_with_certs(&certs));
    }
    Ok(tls.build())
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
        // Direct connections only: through a proxy from HTTP(S)_PROXY, the proxy would resolve the host and the
        // guard above would never see the address.
        .proxy(None)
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
    fn checks_ignore_proxy_variables() {
        assert!(
            check_client(Duration::from_secs(2), "test")
                .config()
                .proxy()
                .is_none()
        );
    }

    #[test]
    fn loopback_urls() {
        for ok in [
            "http://127.0.0.1:8080",
            "http://localhost",
            "http://[::1]:9/x",
        ] {
            assert!(is_loopback_url(ok), "{ok}");
        }
        for bad in [
            "http://evil.example/?x=://localhost",
            "http://127.0.0.1.evil.example",
            "http://10.0.0.1",
            "https://ops.example.org",
        ] {
            assert!(!is_loopback_url(bad), "{bad}");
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
