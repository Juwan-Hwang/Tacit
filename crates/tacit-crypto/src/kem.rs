//! Post-quantum key encapsulation (ML-KEM-768, FIPS 203) used to make the Noise
//! handshake hybrid.
//!
//! The implementation is AWS-LC's (via `aws-lc-rs`), the same library that backs
//! the TLS provider, so the process carries exactly one ML-KEM implementation.
//!
//! The shared secret is never used directly: [`derive_noise_psk`] hashes it with a
//! domain label and the handshake role-independent context before it is mixed
//! into the Noise handshake as the `psk3` pre-shared key.

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use sha2::{Digest, Sha256};
use tacit_core::{CoreError, CoreResult};
use zeroize::Zeroizing;

/// Encapsulation (public) key length of ML-KEM-768.
pub const MLKEM768_EK_LEN: usize = 1184;
/// Ciphertext length of ML-KEM-768.
pub const MLKEM768_CT_LEN: usize = 1088;
/// Shared secret length of ML-KEM-768.
pub const MLKEM768_SS_LEN: usize = 32;

const PSK_LABEL: &[u8] = b"tacit-noise-hybrid-mlkem768-psk3-v1";

/// An ephemeral ML-KEM-768 decapsulation key (initiator side).
pub struct KemKeypair {
    dk: DecapsulationKey,
    ek: Vec<u8>,
}

impl KemKeypair {
    /// Generates a fresh ephemeral keypair.
    pub fn generate() -> CoreResult<Self> {
        let dk = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| CoreError::Crypto("ML-KEM-768 key generation failed".into()))?;
        let ek = dk
            .encapsulation_key()
            .and_then(|ek| ek.key_bytes().map(|b| b.as_ref().to_vec()))
            .map_err(|_| CoreError::Crypto("ML-KEM-768 public key export failed".into()))?;
        if ek.len() != MLKEM768_EK_LEN {
            return Err(CoreError::Crypto(
                "unexpected ML-KEM-768 public key length".into(),
            ));
        }
        Ok(Self { dk, ek })
    }

    /// The encapsulation key to send to the peer.
    pub fn public_bytes(&self) -> &[u8] {
        &self.ek
    }

    /// Decapsulates the peer's ciphertext into the shared secret.
    pub fn decapsulate(&self, ct: &[u8]) -> CoreResult<Zeroizing<[u8; MLKEM768_SS_LEN]>> {
        if ct.len() != MLKEM768_CT_LEN {
            return Err(CoreError::Crypto(format!(
                "ML-KEM-768 ciphertext must be {MLKEM768_CT_LEN} bytes, got {}",
                ct.len()
            )));
        }
        let ss = self
            .dk
            .decapsulate(Ciphertext::from(ct))
            .map_err(|_| CoreError::Crypto("ML-KEM-768 decapsulation failed".into()))?;
        to_array(ss.as_ref())
    }
}

/// Encapsulates to `ek`, returning `(ciphertext, shared_secret)` (responder side).
pub fn encapsulate(ek: &[u8]) -> CoreResult<(Vec<u8>, Zeroizing<[u8; MLKEM768_SS_LEN]>)> {
    if ek.len() != MLKEM768_EK_LEN {
        return Err(CoreError::Crypto(format!(
            "ML-KEM-768 public key must be {MLKEM768_EK_LEN} bytes, got {}",
            ek.len()
        )));
    }
    let ek = EncapsulationKey::new(&ML_KEM_768, ek)
        .map_err(|_| CoreError::Crypto("invalid ML-KEM-768 public key".into()))?;
    let (ct, ss) = ek
        .encapsulate()
        .map_err(|_| CoreError::Crypto("ML-KEM-768 encapsulation failed".into()))?;
    Ok((ct.as_ref().to_vec(), to_array(ss.as_ref())?))
}

fn to_array(ss: &[u8]) -> CoreResult<Zeroizing<[u8; MLKEM768_SS_LEN]>> {
    if ss.len() != MLKEM768_SS_LEN {
        return Err(CoreError::Crypto(
            "unexpected ML-KEM-768 shared secret length".into(),
        ));
    }
    let mut out = Zeroizing::new([0u8; MLKEM768_SS_LEN]);
    out.copy_from_slice(ss);
    Ok(out)
}

/// Derives the Noise `psk3` value from the ML-KEM shared secret.
///
/// `psk = SHA-256(label || ek || ct || ss)`. Binding `ek` and `ct` is redundant
/// with the Noise transcript (both are hashed into `h`) but makes the derived key
/// self-contained (KEM combiner hygiene, as in X-Wing / draft-ietf-tls-hybrid-design).
pub fn derive_noise_psk(ek: &[u8], ct: &[u8], ss: &[u8; MLKEM768_SS_LEN]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(PSK_LABEL);
    h.update(ek);
    h.update(ct);
    h.update(ss);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&h.finalize());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_agrees() {
        let kp = KemKeypair::generate().unwrap();
        let (ct, ss_r) = encapsulate(kp.public_bytes()).unwrap();
        assert_eq!(ct.len(), MLKEM768_CT_LEN);
        let ss_i = kp.decapsulate(&ct).unwrap();
        assert_eq!(*ss_i, *ss_r);
        assert_eq!(
            *derive_noise_psk(kp.public_bytes(), &ct, &ss_i),
            *derive_noise_psk(kp.public_bytes(), &ct, &ss_r)
        );
    }

    #[test]
    fn tampered_ciphertext_gives_different_secret() {
        let kp = KemKeypair::generate().unwrap();
        let (mut ct, ss_r) = encapsulate(kp.public_bytes()).unwrap();
        ct[10] ^= 1;
        // ML-KEM uses implicit rejection: decapsulation succeeds with a pseudo-random key.
        let ss_i = kp.decapsulate(&ct).unwrap();
        assert_ne!(*ss_i, *ss_r);
    }

    #[test]
    fn wrong_lengths_rejected() {
        assert!(encapsulate(&[0u8; 10]).is_err());
        let kp = KemKeypair::generate().unwrap();
        assert!(kp.decapsulate(&[0u8; 5]).is_err());
    }
}
