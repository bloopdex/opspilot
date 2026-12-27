//! Secrets and tokens: account passwords are Argon2id hashes; session and API tokens are stored only as BLAKE3
//! hashes; the job-signing key is a private file in the data directory.

use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use opspilot_core::sign::Signer;
use std::path::Path;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("the operating system's random number generator is unavailable");
    b
}

/// A 256-bit random token, hex encoded.
pub fn token() -> String {
    opspilot_core::hex(&random_bytes::<32>())
}

/// What the database stores for a token: its BLAKE3 hash.
pub fn token_hash(token: &str) -> Vec<u8> {
    blake3::hash(token.as_bytes()).as_bytes().to_vec()
}

/// Constant-time comparison of two strings (via their hashes; blake3::Hash's `==` is constant-time).
pub fn same(a: &str, b: &str) -> bool {
    blake3::hash(a.as_bytes()) == blake3::hash(b.as_bytes())
}

pub fn hash_password(pw: &str) -> String {
    let salt = SaltString::encode_b64(&random_bytes::<16>()).expect("16 bytes is a valid salt");
    // Argon2::default() is Argon2id v19, m = 19 MiB, t = 2, p = 1 (the OWASP minimum).
    Argon2::default()
        .hash_password(pw.as_bytes(), &salt)
        .expect("argon2 accepts any password up to 4 GiB")
        .to_string()
}

pub fn verify_password(pw: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .is_ok_and(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
}

/// The hash checked when a username does not exist, so that answer takes as long as a wrong password.
pub fn dummy_hash() -> &'static str {
    static H: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    H.get_or_init(|| hash_password("opspilot-dummy-password"))
}

/// The account password rules.
pub fn password_policy(username: &str, pw: &str) -> Result<(), &'static str> {
    let n = pw.chars().count();
    if n < 12 {
        return Err("the password must have at least 12 characters");
    }
    if n > 256 {
        return Err("the password must have at most 256 characters");
    }
    if pw.eq_ignore_ascii_case(username) {
        return Err("the password must not be the username");
    }
    Ok(())
}

/// The control plane's job-signing key: `<data>/signing.key` (PKCS#8), created on first start, readable only by
/// the owner. Agents pin its public half at enrollment (ADR-005).
pub fn load_signer(data_dir: &Path) -> Result<Signer, String> {
    let path = data_dir.join("signing.key");
    match std::fs::read(&path) {
        Ok(b) => Signer::from_pkcs8(&b).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let (s, pkcs8) = Signer::generate();
            write_private(&path, &pkcs8)
                .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
            Ok(s)
        }
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

/// Seals small secrets at rest (notification URLs carry their credentials): ChaCha20-Poly1305 with
/// `<data>/secrets.key`, a random nonce per value. A copy of the database alone does not reveal them.
pub struct Sealer(ring::aead::LessSafeKey);

impl Sealer {
    pub fn from_bytes(key: &[u8]) -> Option<Sealer> {
        let k = ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, key).ok()?;
        Some(Sealer(ring::aead::LessSafeKey::new(k)))
    }

    pub fn seal(&self, plain: &str) -> Vec<u8> {
        let nonce = random_bytes::<12>();
        let mut buf = plain.as_bytes().to_vec();
        self.0
            .seal_in_place_append_tag(
                ring::aead::Nonce::assume_unique_for_key(nonce),
                ring::aead::Aad::empty(),
                &mut buf,
            )
            .expect("sealing a short value cannot fail");
        [nonce.as_slice(), &buf].concat()
    }

    /// None when the value was not sealed with this key or was changed.
    pub fn open(&self, sealed: &[u8]) -> Option<String> {
        let (nonce, body) = sealed.split_at_checked(12)?;
        let mut buf = body.to_vec();
        let plain = self
            .0
            .open_in_place(
                ring::aead::Nonce::try_assume_unique_for_key(nonce).ok()?,
                ring::aead::Aad::empty(),
                &mut buf,
            )
            .ok()?;
        String::from_utf8(plain.to_vec()).ok()
    }
}

pub fn load_sealer(data_dir: &Path) -> Result<Sealer, String> {
    let path = data_dir.join("secrets.key");
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let k = random_bytes::<32>();
            write_private(&path, &k)
                .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
            k.to_vec()
        }
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    Sealer::from_bytes(&bytes).ok_or_else(|| format!("{}: not a 32-byte key", path.display()))
}

/// Creates a file readable only by its owner (on Unix; on Windows it inherits the directory's ACL).
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)?.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_hash_and_verify() {
        let h = hash_password("correct horse battery");
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("correct horse batterY", &h));
        assert!(!verify_password("x", "not a hash"));
        assert!(password_policy("admin", "short").is_err());
        assert!(password_policy("administrator", "Administrator").is_err());
        assert!(password_policy("admin", "a long enough one").is_ok());
    }

    #[test]
    fn sealed_secrets_open_only_with_their_key() {
        let dir = tempfile::tempdir().unwrap();
        let a = load_sealer(dir.path()).unwrap();
        let sealed = a.seal("https://hooks.example/T0/secret");
        assert!(!sealed.windows(6).any(|w| w == b"secret"));
        assert_eq!(
            load_sealer(dir.path()).unwrap().open(&sealed).as_deref(),
            Some("https://hooks.example/T0/secret")
        );
        let mut changed = sealed.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(a.open(&changed).is_none());
        assert!(
            Sealer::from_bytes(&[7; 32])
                .unwrap()
                .open(&sealed)
                .is_none()
        );
    }

    #[test]
    fn signing_key_persists() {
        let dir = tempfile::tempdir().unwrap();
        let a = load_signer(dir.path()).unwrap().public_key();
        assert_eq!(load_signer(dir.path()).unwrap().public_key(), a);
        std::fs::write(dir.path().join("signing.key"), b"junk").unwrap();
        assert!(
            load_signer(dir.path()).is_err(),
            "a corrupt key is an error, never silently replaced"
        );
        assert!(same("a", "a") && !same("a", "b"));
        assert_ne!(token(), token());
    }
}
