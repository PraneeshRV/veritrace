//! ed25519 signing of seal heads — the non-repudiation layer.
//!
//! Keys are stored as raw 32-byte hex. The signature is computed over the raw
//! 32-byte chain head (decoded from `Seal::head` hex), not the hex string.

use crate::chain::SealSignature;
use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;

pub fn generate() -> (SigningKey, VerifyingKey) {
    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();
    (sk, vk)
}

pub fn signing_key_from_hex(s: &str) -> Result<SigningKey> {
    let bytes = hex::decode(s.trim()).context("decoding signing key hex")?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("signing key must be 32 bytes, got {}", bytes.len()))?;
    Ok(SigningKey::from_bytes(&arr))
}

pub fn verifying_key_from_hex(s: &str) -> Result<VerifyingKey> {
    let bytes = hex::decode(s.trim()).context("decoding verifying key hex")?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("verifying key must be 32 bytes, got {}", bytes.len()))?;
    VerifyingKey::from_bytes(&arr).context("invalid ed25519 verifying key")
}

fn head_bytes(head_hex: &str) -> Result<Vec<u8>> {
    hex::decode(head_hex).context("decoding seal head hex")
}

/// Sign a seal head, producing a detached signature record.
pub fn sign_head(sk: &SigningKey, head_hex: &str) -> Result<SealSignature> {
    let msg = head_bytes(head_hex)?;
    let sig = sk.sign(&msg);
    Ok(SealSignature {
        alg: "ed25519".into(),
        pubkey: hex::encode(sk.verifying_key().to_bytes()),
        sig: hex::encode(sig.to_bytes()),
    })
}

/// Verify the embedded signature over `head_hex`. Returns the signer's key on success.
pub fn verify_head(sig: &SealSignature, head_hex: &str) -> Result<VerifyingKey> {
    if sig.alg != "ed25519" {
        bail!("unsupported signature alg: {}", sig.alg);
    }
    let vk = verifying_key_from_hex(&sig.pubkey)?;
    let sig_bytes = hex::decode(&sig.sig).context("decoding signature hex")?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("signature must be 64 bytes, got {}", sig_bytes.len()))?;
    let signature = Signature::from_bytes(&sig_arr);
    let msg = head_bytes(head_hex)?;
    vk.verify(&msg, &signature)
        .context("signature does not verify over the seal head")?;
    Ok(vk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_then_verify_roundtrip() {
        let (sk, vk) = generate();
        let head = hex::encode([7u8; 32]);
        let sig = sign_head(&sk, &head).unwrap();
        let signer = verify_head(&sig, &head).unwrap();
        assert_eq!(signer.to_bytes(), vk.to_bytes());
    }

    #[test]
    fn wrong_head_fails() {
        let (sk, _) = generate();
        let sig = sign_head(&sk, &hex::encode([1u8; 32])).unwrap();
        assert!(verify_head(&sig, &hex::encode([2u8; 32])).is_err());
    }
}
