//! Secret encryption, password hashing and token helpers.

use std::fs;
use std::path::Path;

use argon2::password_hash::rand_core::OsRng as PasswordOsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

const SECRET_PREFIX: &str = "v1:";
const SECRET_AAD: &[u8] = b"ssh-mcp-gateway:secret:v1";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid master key: {0}")]
    InvalidKey(String),
    #[error("failed to encrypt secret")]
    Encrypt,
    #[error("failed to decrypt secret (wrong master key or corrupted data)")]
    Decrypt,
    #[error("secret has an unsupported format")]
    UnsupportedFormat,
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("password hashing error: {0}")]
    Hash(String),
}

/// Symmetric encryption helper backed by XChaCha20-Poly1305.
#[derive(Clone)]
pub struct Crypto {
    key: [u8; 32],
}

impl Crypto {
    pub fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    /// Load the master key from `SSH_MCP_MASTER_KEY` or from `<data_dir>/master.key`.
    /// A fresh key is generated (0600 on Unix) when neither exists.
    pub fn load_or_create(data_dir: &Path) -> Result<(Self, &'static str), CryptoError> {
        if let Ok(raw) = std::env::var("SSH_MCP_MASTER_KEY") {
            if !raw.trim().is_empty() {
                let key = parse_key(raw.trim())?;
                return Ok((Self::new(key), "environment"));
            }
        }
        fs::create_dir_all(data_dir)?;
        restrict_dir_permissions(data_dir);

        let key_path = data_dir.join("master.key");
        if key_path.exists() {
            let raw = fs::read_to_string(&key_path)?;
            let key = parse_key(raw.trim())?;
            restrict_file_permissions(&key_path);
            return Ok((Self::new(key), "file"));
        }

        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        fs::write(&key_path, hex::encode(key))?;
        restrict_file_permissions(&key_path);
        Ok((Self::new(key), "generated"))
    }

    pub fn encrypt(&self, plaintext: &str) -> Result<String, CryptoError> {
        let cipher = XChaCha20Poly1305::new_from_slice(&self.key).map_err(|_| CryptoError::Encrypt)?;
        let mut nonce_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: SECRET_AAD,
                },
            )
            .map_err(|_| CryptoError::Encrypt)?;
        let mut blob = Vec::with_capacity(24 + ciphertext.len());
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ciphertext);
        Ok(format!("{SECRET_PREFIX}{}", STANDARD.encode(blob)))
    }

    pub fn decrypt(&self, token: &str) -> Result<String, CryptoError> {
        let encoded = token
            .strip_prefix(SECRET_PREFIX)
            .ok_or(CryptoError::UnsupportedFormat)?;
        let blob = STANDARD
            .decode(encoded)
            .map_err(|_| CryptoError::UnsupportedFormat)?;
        if blob.len() < 25 {
            return Err(CryptoError::Decrypt);
        }
        let (nonce_bytes, ciphertext) = blob.split_at(24);
        let cipher = XChaCha20Poly1305::new_from_slice(&self.key).map_err(|_| CryptoError::Decrypt)?;
        let nonce = XNonce::from_slice(nonce_bytes);
        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: SECRET_AAD,
                },
            )
            .map_err(|_| CryptoError::Decrypt)?;
        String::from_utf8(plaintext).map_err(|_| CryptoError::Decrypt)
    }
}

fn parse_key(raw: &str) -> Result<[u8; 32], CryptoError> {
    let decoded = if raw.len() == 64 && raw.chars().all(|c| c.is_ascii_hexdigit()) {
        hex::decode(raw).map_err(|e| CryptoError::InvalidKey(e.to_string()))?
    } else {
        STANDARD
            .decode(raw)
            .map_err(|_| CryptoError::InvalidKey("expected 32-byte key as hex or base64".into()))?
    };
    if decoded.len() != 32 {
        return Err(CryptoError::InvalidKey(format!(
            "expected 32 bytes, got {}",
            decoded.len()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&decoded);
    Ok(key)
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    OsRng.fill_bytes(&mut buf);
    buf
}

/// Generate a URL-safe token with an optional prefix (e.g. `smg_`).
pub fn generate_token(prefix: &str, bytes: usize) -> String {
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(random_bytes(bytes)))
}

/// Hex-encoded SHA-256 of arbitrary bytes. Used for token hashes, approval
/// command digests and policy-state fingerprints.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Hex-encoded SHA-256 of a high-entropy token, stored instead of the raw
/// value so tokens can be verified without keeping recoverable plaintext.
pub fn token_hash(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

/// HMAC-style fingerprint for tokens kept in logs (never the raw token).
pub fn token_hint(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    let prefix: String = token.chars().take(8).collect();
    format!("{prefix}…{}", &hex::encode(digest)[..8])
}

pub fn hash_password(password: &str) -> Result<String, CryptoError> {
    let salt = SaltString::generate(&mut PasswordOsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| CryptoError::Hash(e.to_string()))
}

pub fn verify_password(hash: &str, password: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Normalize an OpenSSH SHA256 fingerprint. Accepts a raw fingerprint or a full
/// `ssh-keygen -lf` style line and extracts `SHA256:...`.
pub fn normalize_fingerprint(input: &str) -> String {
    let trimmed = input.trim();
    if let Some(idx) = trimmed.find("SHA256:") {
        let rest = &trimmed[idx..];
        let token = rest
            .split(|c: char| c.is_whitespace() || c == '(' || c == ')')
            .next()
            .unwrap_or(rest);
        return token.to_string();
    }
    let first = trimmed.split_whitespace().next().unwrap_or("");
    format!("SHA256:{first}")
}

#[cfg(unix)]
pub fn restrict_file_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
pub fn restrict_file_permissions(_path: &Path) {}

#[cfg(unix)]
pub fn restrict_dir_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
pub fn restrict_dir_permissions(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_roundtrip_and_nonce_uniqueness() {
        let crypto = Crypto::new([7u8; 32]);
        let a = crypto.encrypt("s3cret-password").unwrap();
        let b = crypto.encrypt("s3cret-password").unwrap();
        assert_ne!(a, b, "nonce must make ciphertext unique");
        assert_eq!(crypto.decrypt(&a).unwrap(), "s3cret-password");
        assert_eq!(crypto.decrypt(&b).unwrap(), "s3cret-password");
    }

    #[test]
    fn wrong_key_cannot_decrypt() {
        let a = Crypto::new([1u8; 32]);
        let b = Crypto::new([2u8; 32]);
        let token = a.encrypt("hello").unwrap();
        assert!(b.decrypt(&token).is_err());
        assert!(b.decrypt("garbage").is_err());
    }

    #[test]
    fn password_hash_roundtrip() {
        let hash = hash_password("correct horse battery staple").unwrap();
        assert!(verify_password(&hash, "correct horse battery staple"));
        assert!(!verify_password(&hash, "wrong"));
    }

    #[test]
    fn fingerprint_normalization() {
        assert_eq!(
            normalize_fingerprint("SHA256:abcDEF123"),
            "SHA256:abcDEF123"
        );
        assert_eq!(
            normalize_fingerprint("256 SHA256:abcDEF123 root@host (ED25519)"),
            "SHA256:abcDEF123"
        );
        assert_eq!(normalize_fingerprint("abcDEF123"), "SHA256:abcDEF123");
    }
}
