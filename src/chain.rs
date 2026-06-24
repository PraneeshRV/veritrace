//! Tamper-evident hash chain over a commit's attribution records.
//!
//! ```text
//! head_0 = sha256("veritrace-chain-v1")
//! head_i = sha256(head_{i-1} || record_hash_i)
//! seal.head = head_n
//! ```
//! A bare hash chain (not a full merkle tree) is enough for tamper / strip /
//! reorder detection, and stays a simple mini-transparency-log that can later
//! feed Muginn's merkle store via a sink. An optional ed25519 signature over
//! the head adds non-repudiation (see [`crate::sign`]).

use crate::model::AttributionRecord;
use crate::sign;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const CHAIN_SEED: &[u8] = b"veritrace-chain-v1";

/// Detached ed25519 signature over `Seal::head`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealSignature {
    pub alg: String,
    pub pubkey: String,
    pub sig: String,
}

/// The sealed, tamper-evident summary of one commit's attribution set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Seal {
    pub version: u32,
    pub commit: String,
    pub algo: String,
    /// hex of the final chain head.
    pub head: String,
    pub count: usize,
    /// hex per-record hashes — localizes which record was tampered.
    pub leaves: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<SealSignature>,
}

fn chain_head(leaves: &[[u8; 32]]) -> [u8; 32] {
    let mut head: [u8; 32] = {
        let mut h = Sha256::new();
        h.update(CHAIN_SEED);
        h.finalize().into()
    };
    for leaf in leaves {
        let mut h = Sha256::new();
        h.update(head);
        h.update(leaf);
        head = h.finalize().into();
    }
    head
}

/// Seal a commit's ordered records into an unsigned tamper-evident chain.
/// Sign it afterwards via [`crate::sign::sign_head`] if non-repudiation is wanted.
pub fn seal(commit: &str, records: &[AttributionRecord]) -> Seal {
    let leaves: Vec<[u8; 32]> = records.iter().map(|r| r.record_hash()).collect();
    let head = chain_head(&leaves);
    Seal {
        version: 1,
        commit: commit.to_string(),
        algo: "sha256-chain".into(),
        head: hex::encode(head),
        count: records.len(),
        leaves: leaves.iter().map(hex::encode).collect(),
        signature: None,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    CountMismatch { sealed: usize, found: usize },
    /// indices whose record hash no longer matches the seal (tamper/reorder/forge).
    TamperedRecords(Vec<usize>),
    HeadMismatch,
    /// Signature present but cryptographically invalid over the head.
    BadSignature,
    /// Caller pinned a trusted key but the seal is signed by a different key.
    UntrustedSigner { signer: String },
    /// Caller required a trusted signer (`--pubkey`) but the seal is unsigned.
    MissingSignature,
}

pub struct VerifyReport {
    pub verdict: Verdict,
    pub ok: bool,
    pub warnings: Vec<String>,
}

fn fail(verdict: Verdict) -> VerifyReport {
    VerifyReport { verdict, ok: false, warnings: vec![] }
}

/// Recompute the chain from `records`, compare against `seal`, and (if present)
/// validate the signature. If `trusted` is `Some`, the seal MUST carry a valid
/// signature from that exact key, else verification fails.
pub fn verify(
    records: &[AttributionRecord],
    seal: &Seal,
    trusted: Option<&VerifyingKey>,
) -> VerifyReport {
    let leaves: Vec<[u8; 32]> = records.iter().map(|r| r.record_hash()).collect();

    if leaves.len() != seal.count || leaves.len() != seal.leaves.len() {
        return fail(Verdict::CountMismatch { sealed: seal.count, found: leaves.len() });
    }

    let bad: Vec<usize> = leaves
        .iter()
        .enumerate()
        .filter(|(i, leaf)| hex::encode(leaf) != seal.leaves[*i])
        .map(|(i, _)| i)
        .collect();
    if !bad.is_empty() {
        return fail(Verdict::TamperedRecords(bad));
    }

    if hex::encode(chain_head(&leaves)) != seal.head {
        return fail(Verdict::HeadMismatch);
    }

    // Signature / signer-pinning checks.
    let mut warnings = vec![];
    match (&seal.signature, trusted) {
        (Some(sig), _) => match sign::verify_head(sig, &seal.head) {
            Ok(signer) => {
                if let Some(t) = trusted {
                    if signer.to_bytes() != t.to_bytes() {
                        return fail(Verdict::UntrustedSigner {
                            signer: hex::encode(signer.to_bytes()),
                        });
                    }
                } else {
                    warnings.push(
                        "signature is valid but signer is not pinned; pass --pubkey to enforce non-repudiation"
                            .into(),
                    );
                }
            }
            Err(_) => return fail(Verdict::BadSignature),
        },
        // A trusted key was required, but the seal is unsigned.
        (None, Some(_)) => return fail(Verdict::MissingSignature),
        (None, None) => {}
    }

    VerifyReport { verdict: Verdict::Ok, ok: true, warnings }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign;

    fn rec(line: u32, model: &str) -> AttributionRecord {
        AttributionRecord {
            commit: "abc".into(),
            path: "src/a.rs".into(),
            start_line: line,
            end_line: line + 1,
            model: model.into(),
            agent: "claude-code".into(),
            prompt_hash: "deadbeef".into(),
            author: "praneeshrv404@gmail.com".into(),
            timestamp: "2026-06-24T00:00:00Z".into(),
        }
    }

    fn recs() -> Vec<AttributionRecord> {
        vec![rec(1, "claude-opus-4-8"), rec(10, "claude-sonnet-4-6")]
    }

    #[test]
    fn seal_then_verify_ok() {
        let r = recs();
        let s = seal("abc", &r);
        assert!(verify(&r, &s, None).ok);
    }

    #[test]
    fn tamper_detected_and_localized() {
        let r = recs();
        let s = seal("abc", &r);
        let mut tampered = r.clone();
        tampered[1].model = "gpt-4o".into();
        let report = verify(&tampered, &s, None);
        assert!(!report.ok);
        assert_eq!(report.verdict, Verdict::TamperedRecords(vec![1]));
    }

    #[test]
    fn stripped_record_detected() {
        let r = recs();
        let s = seal("abc", &r);
        assert!(!verify(&[r[0].clone()], &s, None).ok);
    }

    #[test]
    fn reorder_detected() {
        let r = recs();
        let s = seal("abc", &r);
        assert!(!verify(&[r[1].clone(), r[0].clone()], &s, None).ok);
    }

    #[test]
    fn signed_seal_verifies_with_pinned_key() {
        let r = recs();
        let (sk, vk) = sign::generate();
        let mut s = seal("abc", &r);
        s.signature = Some(sign::sign_head(&sk, &s.head).unwrap());
        let report = verify(&r, &s, Some(&vk));
        assert!(report.ok, "{:?}", report.verdict);
        assert!(report.warnings.is_empty());
    }

    #[test]
    fn signed_seal_unpinned_passes_with_warning() {
        let r = recs();
        let (sk, _) = sign::generate();
        let mut s = seal("abc", &r);
        s.signature = Some(sign::sign_head(&sk, &s.head).unwrap());
        let report = verify(&r, &s, None);
        assert!(report.ok);
        assert_eq!(report.warnings.len(), 1);
    }

    #[test]
    fn signed_by_untrusted_key_fails() {
        let r = recs();
        let (sk_a, _) = sign::generate();
        let (_, vk_b) = sign::generate();
        let mut s = seal("abc", &r);
        s.signature = Some(sign::sign_head(&sk_a, &s.head).unwrap());
        let report = verify(&r, &s, Some(&vk_b));
        assert!(!report.ok);
        assert!(matches!(report.verdict, Verdict::UntrustedSigner { .. }));
    }

    #[test]
    fn forged_signature_fails() {
        let r = recs();
        let (sk, vk) = sign::generate();
        let mut s = seal("abc", &r);
        let mut sig = sign::sign_head(&sk, &s.head).unwrap();
        // corrupt the signature hex
        sig.sig.replace_range(0..2, "00");
        s.signature = Some(sig);
        let report = verify(&r, &s, Some(&vk));
        assert!(!report.ok);
        assert_eq!(report.verdict, Verdict::BadSignature);
    }

    #[test]
    fn pinned_key_requires_signature() {
        let r = recs();
        let (_, vk) = sign::generate();
        let s = seal("abc", &r); // unsigned
        let report = verify(&r, &s, Some(&vk));
        assert!(!report.ok);
        assert_eq!(report.verdict, Verdict::MissingSignature);
    }
}
