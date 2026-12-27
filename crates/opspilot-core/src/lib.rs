//! OpsPilot's one formal model (SoT §4.6): every component — control plane, agent, CLI — shares these types.
//!
//! - [`actions`]: the typed action catalog and parameter validation (ADR-006).
//! - [`policy`]: the agent's local policy, the second authorization step (threat model B4).
//! - [`protocol`]: the agent protocol v1 wire types.
//! - [`sign`]: Ed25519 request and job signatures (ADR-005).
//! - [`net`]: the address guard for network checks (threat model T15).

pub mod actions;
pub mod net;
pub mod policy;
pub mod protocol;
pub mod sign;

/// The product version, shared by every binary.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Lowercase hex of bytes.
pub fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}

/// Parses lowercase or uppercase hex.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn hex_round_trip() {
        assert_eq!(super::hex(&[0, 15, 255]), "000fff");
        assert_eq!(super::unhex("000fFF").unwrap(), vec![0, 15, 255]);
        assert!(super::unhex("0").is_none() && super::unhex("zz").is_none());
    }
}
