//! Tamper-evident hash chain over a commit's attribution records.
//!
//! ```text
//! head_0 = sha256("veritrace-chain-v1")
//! head_i = sha256(head_{i-1} || record_hash_i)
//! seal.head = head_n
//! ```
//! A bare hash chain (not a full merkle tree) is enough for tamper / strip /
//! reorder detection, and stays a simple mini-transparency-log that can later
//! feed Muginn's merkle store via a sink.

use crate::model::AttributionRecord;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const CHAIN_SEED: &[u8] = b"veritrace-chain-v1";

/// Detached signature over `Seal::head` (populated in M2).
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
    /// A signature is present but M1 cannot validate it — fail loudly, never pass silently.
    SignaturePresentUnverified,
}

pub struct VerifyReport {
    pub verdict: Verdict,
    pub ok: bool,
}

/// Recompute the chain from `records` and compare against `seal`.
pub fn verify(records: &[AttributionRecord], seal: &Seal) -> VerifyReport {
    // Never silently pass a signed seal we cannot validate yet (M2).
    if seal.signature.is_some() {
        return VerifyReport { verdict: Verdict::SignaturePresentUnverified, ok: false };
    }

    let leaves: Vec<[u8; 32]> = records.iter().map(|r| r.record_hash()).collect();

    if leaves.len() != seal.count || leaves.len() != seal.leaves.len() {
        return VerifyReport {
            verdict: Verdict::CountMismatch { sealed: seal.count, found: leaves.len() },
            ok: false,
        };
    }

    let bad: Vec<usize> = leaves
        .iter()
        .enumerate()
        .filter(|(i, leaf)| hex::encode(leaf) != seal.leaves[*i])
        .map(|(i, _)| i)
        .collect();
    if !bad.is_empty() {
        return VerifyReport { verdict: Verdict::TamperedRecords(bad), ok: false };
    }

    if hex::encode(chain_head(&leaves)) != seal.head {
        return VerifyReport { verdict: Verdict::HeadMismatch, ok: false };
    }

    VerifyReport { verdict: Verdict::Ok, ok: true }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn seal_then_verify_ok() {
        let recs = vec![rec(1, "claude-opus-4-8"), rec(10, "claude-sonnet-4-6")];
        let s = seal("abc", &recs);
        assert!(verify(&recs, &s).ok);
    }

    #[test]
    fn tamper_detected_and_localized() {
        let recs = vec![rec(1, "claude-opus-4-8"), rec(10, "claude-sonnet-4-6")];
        let s = seal("abc", &recs);
        let mut tampered = recs.clone();
        tampered[1].model = "gpt-4o".into(); // forge attribution on record #1
        let r = verify(&tampered, &s);
        assert!(!r.ok);
        assert_eq!(r.verdict, Verdict::TamperedRecords(vec![1]));
    }

    #[test]
    fn stripped_record_detected() {
        let recs = vec![rec(1, "claude-opus-4-8"), rec(10, "claude-sonnet-4-6")];
        let s = seal("abc", &recs);
        let stripped = vec![recs[0].clone()];
        assert!(!verify(&stripped, &s).ok);
    }

    #[test]
    fn reorder_detected() {
        let recs = vec![rec(1, "claude-opus-4-8"), rec(10, "claude-sonnet-4-6")];
        let s = seal("abc", &recs);
        let reordered = vec![recs[1].clone(), recs[0].clone()];
        assert!(!verify(&reordered, &s).ok);
    }

    #[test]
    fn signed_seal_fails_until_m2() {
        let recs = vec![rec(1, "m")];
        let mut s = seal("abc", &recs);
        s.signature = Some(SealSignature {
            alg: "ed25519".into(),
            pubkey: "p".into(),
            sig: "s".into(),
        });
        let r = verify(&recs, &s);
        assert!(!r.ok);
        assert_eq!(r.verdict, Verdict::SignaturePresentUnverified);
    }
}
