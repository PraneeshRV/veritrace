//! Canonical attribution record + deterministic hashing.
//!
//! Fields are aligned to the Agent Trace spec so compliant records round-trip.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A single AI/human attribution claim for a line range in one commit.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttributionRecord {
    pub commit: String,
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub model: String,
    pub agent: String,
    pub prompt_hash: String,
    pub author: String,
    pub timestamp: String,
}

fn put_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn put_u32(buf: &mut Vec<u8>, n: u32) {
    buf.extend_from_slice(&n.to_le_bytes());
}

impl AttributionRecord {
    /// Deterministic, length-prefixed encoding used for hashing.
    ///
    /// Not JSON: serde_json does not guarantee key order, and length-prefixing
    /// prevents field-boundary ambiguity (delimiter injection).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        put_str(&mut b, &self.commit);
        put_str(&mut b, &self.path);
        put_u32(&mut b, self.start_line);
        put_u32(&mut b, self.end_line);
        put_str(&mut b, &self.model);
        put_str(&mut b, &self.agent);
        put_str(&mut b, &self.prompt_hash);
        put_str(&mut b, &self.author);
        put_str(&mut b, &self.timestamp);
        b
    }

    /// SHA-256 over the canonical encoding.
    pub fn record_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.canonical_bytes());
        h.finalize().into()
    }
}
