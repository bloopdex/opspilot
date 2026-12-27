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

/// Makes a directory that holds keys accessible to its owner only: mode 0700 on Unix; on Windows an ACL without
/// inheritance granting full control to SYSTEM, Administrators and the current user (files in it inherit it).
/// %ProgramData% is readable by every local user, so a directory created there needs this.
pub fn restrict_dir(dir: &std::path::Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot make {} private (mode 0700): {e}", dir.display()))
    }
    #[cfg(windows)]
    {
        use std::process::Command;
        let sys = std::path::PathBuf::from(
            std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()),
        )
        .join("System32");
        // whoami /user /fo csv /nh: "host\\name","S-1-5-21-…"
        let who = Command::new(sys.join("whoami.exe"))
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .map_err(|e| format!("whoami: {e}"))?;
        let who = String::from_utf8_lossy(&who.stdout);
        let sid = who
            .trim()
            .rsplit(',')
            .next()
            .map(|s| s.trim_matches('"'))
            .filter(|s| s.starts_with("S-1-"))
            .ok_or_else(|| format!("whoami printed no SID: {who:?}"))?;
        let out = Command::new(sys.join("icacls.exe"))
            .arg(dir)
            .args(["/inheritance:r", "/grant:r"])
            .args(["*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"])
            .arg(format!("*{sid}:(OI)(CI)F"))
            .output()
            .map_err(|e| format!("icacls: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "cannot make {} private: icacls: {}",
                dir.display(),
                String::from_utf8_lossy(&out.stdout).trim()
            ))
        }
    }
    #[cfg(not(any(unix, windows)))]
    Ok(())
}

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

    #[test]
    fn a_restricted_directory_is_private_and_still_usable() {
        // On Windows under %ProgramData%, where the agent keeps its state and every local user can read.
        #[cfg(windows)]
        let base = std::path::PathBuf::from(std::env::var_os("ProgramData").unwrap());
        #[cfg(not(windows))]
        let base = std::env::temp_dir();
        let dir = base.join(format!("opspilot-restrict-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("before.key"), b"k").unwrap();
        #[cfg(windows)]
        let acl = |p: &std::path::Path| {
            let out = std::process::Command::new("icacls")
                .arg(p)
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        #[cfg(windows)]
        assert!(
            acl(&dir.join("before.key")).contains("BUILTIN\\Users"),
            "the test needs a readable start"
        );
        super::restrict_dir(&dir).unwrap();
        std::fs::write(dir.join("after.key"), b"k").unwrap();
        assert_eq!(std::fs::read(dir.join("before.key")).unwrap(), b"k");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(m & 0o777, 0o700);
        }
        #[cfg(windows)]
        for p in [dir.clone(), dir.join("before.key"), dir.join("after.key")] {
            let acl = acl(&p);
            // BUILTIN\Users (S-1-5-32-545) and Authenticated Users must be gone; SYSTEM stays.
            assert!(
                !acl.contains("BUILTIN\\Users") && !acl.contains("Authenticated Users"),
                "{acl}"
            );
            assert!(acl.contains("SYSTEM"), "{acl}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
