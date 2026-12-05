//! Signal protocol & network layer built directly on official `signalapp/libsignal` crates.
//!
//! Phase 0 exercises:
//! - `libsignal-protocol`: Curve25519 identity keypair + post-quantum ML-KEM-1024 (`KyberPreKeyRecord`)
//!   encapsulation/decapsulation and signature verification.
//! - `libsignal-account-keys`: `AccountEntropyPool` -> SVR/master key derivation (zeroized).
//! - `libsignal-net` + `libsignal-net-chat`: production Signal environment & BoringSSL link check.

use libsignal_account_keys::AccountEntropyPool;
use libsignal_protocol::{
    GenericSignedPreKey, IdentityKeyPair, KyberPreKeyId, KyberPreKeyRecord, kem,
};
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum SignalError {
    #[error("libsignal protocol error: {0}")]
    Protocol(#[from] libsignal_protocol::SignalProtocolError),
    #[error("verification failed: {0}")]
    Verification(&'static str),
}

pub type Result<T> = std::result::Result<T, SignalError>;

/// Summary returned by [`verify_crypto_and_net`] proving that `libsignal-protocol`,
/// post-quantum ML-KEM-1024, `libsignal-account-keys`, and `libsignal-net` (BoringSSL)
/// all link and execute cleanly on the target platform.
#[derive(Debug, Clone)]
pub struct SignalSelfCheck {
    pub chat_host: String,
    pub kyber_pub_len: usize,
    pub kyber_shared_secret_len: usize,
    pub svr_key_len: usize,
}

/// Runs an offline cryptographic & link self-check of the Signal Rust stack.
pub fn verify_crypto_and_net() -> Result<SignalSelfCheck> {
    let mut rng = rand::rng();

    // 1. Curve25519 identity keypair + ML-KEM-1024 (Kyber1024) signed prekey.
    let identity = IdentityKeyPair::generate(&mut rng);
    let kyber_prekey = KyberPreKeyRecord::generate(
        kem::KeyType::Kyber1024,
        KyberPreKeyId::from(1u32),
        identity.private_key(),
    )?;
    let kyber_pub = kyber_prekey.public_key()?;
    let kyber_sec = kyber_prekey.secret_key()?;

    // Verify the identity signature over the serialized ML-KEM-1024 public key.
    let pub_bytes = kyber_pub.serialize();
    let sig_valid = identity
        .public_key()
        .verify_signature(&pub_bytes, &kyber_prekey.signature()?);
    if !sig_valid {
        return Err(SignalError::Verification("Kyber1024 prekey signature invalid"));
    }

    // Round-trip ML-KEM-1024 encapsulate -> decapsulate.
    let (sender_secret, ciphertext) = kyber_pub.encapsulate(&mut rng)?;
    let sender_secret = Zeroizing::new(sender_secret.into_vec());
    let receiver_secret = Zeroizing::new(kyber_sec.decapsulate(&ciphertext)?.into_vec());
    if *sender_secret != *receiver_secret {
        return Err(SignalError::Verification("ML-KEM-1024 shared secret mismatch"));
    }

    // 2. AccountEntropyPool -> 32-byte SVR/master key derivation.
    let pool = AccountEntropyPool::generate(&mut rng);
    let svr_key = Zeroizing::new(pool.derive_svr_key());

    // 3. Touch `libsignal_core`, `zkgroup`, `libsignal_net_chat`, and `libsignal_net::env::PROD`
    //    (which references `boring_signal::ssl::SslVersion`) so the full Signal + BoringSSL stack
    //    is actively linked and verified alongside `sqlite3mc`.
    let _ = libsignal_core::Aci::from_uuid_bytes([0u8; 16]);
    let mut group_rand = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rng, &mut group_rand);
    let group_params = zkgroup::groups::GroupSecretParams::generate(group_rand);
    let mut blob_rand = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rng, &mut blob_rand);
    let cipher_blob = group_params.encrypt_blob(blob_rand, b"still-phase0");
    let plain_blob = group_params
        .decrypt_blob(&cipher_blob)
        .map_err(|_| SignalError::Verification("zkgroup decrypt_blob failed"))?;
    if plain_blob.as_slice() != b"still-phase0" {
        return Err(SignalError::Verification("zkgroup blob round-trip mismatch"));
    }
    let _ = std::any::type_name::<libsignal_net_chat::ws::OverWs>();
    let chat_host = libsignal_net::env::PROD.chat_domain_config.connect.hostname.to_string();

    Ok(SignalSelfCheck {
        chat_host,
        kyber_pub_len: pub_bytes.len(),
        kyber_shared_secret_len: sender_secret.len(),
        svr_key_len: svr_key.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_pq_and_net_self_check_passes() {
        let report = verify_crypto_and_net().expect("libsignal self-check");
        assert!(!report.chat_host.is_empty());
        assert!(report.kyber_pub_len > 1500); // ML-KEM-1024 public key is 1568 bytes (+ type tag)
        assert_eq!(report.kyber_shared_secret_len, 32);
        assert_eq!(report.svr_key_len, 32);
    }
}
