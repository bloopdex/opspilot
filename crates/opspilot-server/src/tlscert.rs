//! The expiry date of an HTTPS check target's certificate (3.0): a TLS handshake, then notAfter read from the leaf
//! certificate's DER. Only the validity field is parsed; rustls has already verified the chain and the name.

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The public roots HTTPS checks trust (the same set as the check's HTTP request).
pub fn webpki() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

/// Connects to `addr` (already checked against the address guard), completes a verified handshake for `host` and
/// returns the leaf certificate's notAfter as Unix seconds.
pub fn leaf_not_after(
    addr: SocketAddr,
    host: &str,
    timeout: Duration,
    roots: RootCertStore,
) -> Result<i64, String> {
    // ring, as everywhere else in OpsPilot (see main.rs tls_config).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string())
        .map_err(|_| format!("{host} is not a TLS server name"))?;
    let mut conn = ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
    let until = Instant::now() + timeout;
    let sock = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connect to {addr}: {e}"))?;
    let mut io = Deadline { sock, until };
    while conn.is_handshaking() {
        conn.complete_io(&mut io)
            .map_err(|e| format!("TLS handshake with {host}: {e}"))?;
    }
    let leaf = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or("the server sent no certificate")?;
    not_after(leaf).ok_or_else(|| "cannot read the certificate's expiry date".into())
}

/// A socket whose every read and write waits at most until one deadline, so a peer that trickles bytes cannot hold
/// the probe (rustls' complete_io reads in its own loop until the handshake ends).
struct Deadline {
    sock: TcpStream,
    until: Instant,
}

impl Deadline {
    fn left(&self) -> std::io::Result<Duration> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "timed out",
            ))
        } else {
            Ok(left)
        }
    }
}

impl std::io::Read for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.sock.set_read_timeout(Some(self.left()?))?;
        self.sock.read(buf)
    }
}

impl std::io::Write for Deadline {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.sock.set_write_timeout(Some(self.left()?))?;
        self.sock.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.sock.flush()
    }
}

/// One DER element: (tag, content, what follows).
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, b) = b.split_first()?;
    let (&l0, mut b) = b.split_first()?;
    let len = if l0 < 0x80 {
        l0 as usize
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 || b.len() < n {
            return None;
        }
        let len = b[..n].iter().fold(0usize, |a, &x| a << 8 | x as usize);
        b = &b[n..];
        len
    };
    (b.len() >= len).then(|| (tag, &b[..len], &b[len..]))
}

/// notAfter of an X.509 certificate (RFC 5280 §4.1): Certificate → tbsCertificate → [version] serial signature
/// issuer validity{notBefore, notAfter}.
pub fn not_after(der: &[u8]) -> Option<i64> {
    let (0x30, cert, _) = tlv(der)? else {
        return None;
    };
    let (0x30, tbs, _) = tlv(cert)? else {
        return None;
    };
    let (tag, _, after_version) = tlv(tbs)?;
    let rest = if tag == 0xa0 { after_version } else { tbs };
    let (_, _, rest) = tlv(rest)?; // serialNumber
    let (_, _, rest) = tlv(rest)?; // signature
    let (_, _, rest) = tlv(rest)?; // issuer
    let (0x30, validity, _) = tlv(rest)? else {
        return None;
    };
    let (_, _, rest) = tlv(validity)?; // notBefore
    let (tag, t, _) = tlv(rest)?;
    asn1_time(tag, t)
}

/// UTCTime (YYMMDDHHMMSSZ, years 1950–2049) or GeneralizedTime (YYYYMMDDHHMMSSZ), as RFC 5280 requires them.
fn asn1_time(tag: u8, t: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(t).ok()?.strip_suffix('Z')?;
    if !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let (y, rest) = match (tag, s.len()) {
        (0x17, 12) => {
            let y: i64 = s[..2].parse().ok()?;
            (if y >= 50 { 1900 + y } else { 2000 + y }, &s[2..])
        }
        (0x18, 14) => (s[..4].parse().ok()?, &s[4..]),
        _ => return None,
    };
    let n = |i: usize| rest[i..i + 2].parse::<i64>().ok();
    let (mo, d, h, mi, se) = (n(0)?, n(2)?, n(4)?, n(6)?, n(8)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se)
}

/// Days since 1970-01-01 of a proleptic Gregorian date (the inverse of `store::civil_from_days`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};

    #[test]
    fn dates_round_trip() {
        for days in [-1, 0, 59, 10_957, 20_000, 29_220, 47_482] {
            let (y, m, d) = crate::store::civil_from_days(days);
            assert_eq!(days_from_civil(y, m as i64, d as i64), days);
        }
        assert_eq!(asn1_time(0x17, b"310517120000Z"), Some(1_936_785_600));
        assert_eq!(asn1_time(0x17, b"500101000000Z"), Some(-631_152_000));
        assert_eq!(asn1_time(0x18, b"20510101000000Z"), Some(2_556_144_000));
        assert_eq!(asn1_time(0x17, b"31051712000Z"), None);
        assert_eq!(asn1_time(0x17, b"311317120000Z"), None);
        assert_eq!(asn1_time(0x17, b"+10517120000Z"), None);
        assert_eq!(not_after(&[0x30, 0x81]), None);
        assert_eq!(not_after(b"not a certificate"), None);
    }

    fn cert_until(
        y: i32,
        m: u8,
        d: u8,
    ) -> (
        rcgen::Certificate,
        KeyPair,
        CertifiedIssuer<'static, KeyPair>,
    ) {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        p.not_after = rcgen::date_time_ymd(y, m, d);
        let cert = p.signed_by(&key, &ca).unwrap();
        (cert, key, ca)
    }

    #[test]
    fn reads_not_after_from_real_certificates() {
        let (c, _, _) = cert_until(2031, 5, 17);
        assert_eq!(
            crate::store::iso(not_after(c.der()).unwrap()),
            "2031-05-17T00:00:00Z"
        );
        // From 2050 on, the date is a GeneralizedTime.
        let (c, _, _) = cert_until(2051, 1, 1);
        assert_eq!(not_after(c.der()), Some(2_556_144_000));
    }

    /// A real handshake over a socket: the expiry comes back for a trusted chain, and an untrusted one is refused.
    #[test]
    fn handshake_reports_the_leaf_expiry() {
        use rustls::pki_types::PrivateKeyDer;
        let (cert, key, ca) = cert_until(2031, 5, 17);
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
                )
                .unwrap(),
        );
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = l.accept().unwrap();
                let mut conn = rustls::ServerConnection::new(server.clone()).unwrap();
                while conn.is_handshaking() {
                    if conn.complete_io(&mut s).is_err() {
                        break;
                    }
                }
            }
        });
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let t5 = Duration::from_secs(5);
        assert_eq!(
            leaf_not_after(addr, "localhost", t5, roots),
            Ok(1_936_742_400)
        );
        let err = leaf_not_after(addr, "localhost", t5, RootCertStore::empty()).unwrap_err();
        assert!(err.contains("TLS handshake"), "{err}");
        t.join().unwrap();
    }

    /// A server that trickles one byte at a time, each within the timeout, is cut off at the overall deadline.
    #[test]
    fn a_trickling_server_cannot_hold_the_probe() {
        use std::io::Write;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            // A TLS handshake record header announcing 16 KiB, then its body one byte every 100 ms.
            let _ = s.write_all(&[0x16, 0x03, 0x03, 0x40, 0x00]);
            for _ in 0..200 {
                std::thread::sleep(Duration::from_millis(100));
                if s.write_all(&[0]).is_err() {
                    break;
                }
            }
        });
        let started = Instant::now();
        let err = leaf_not_after(addr, "localhost", Duration::from_secs(1), webpki()).unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        assert!(err.contains("TLS handshake"), "{err}");
    }
}
