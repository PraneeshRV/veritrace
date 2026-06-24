//! Readers (interop in) and sinks (seals out).
//!
//! M1 ships an Agent Trace JSON reader, a Co-Authored-By trailer parser, and a
//! file sink. GitNotesSink / MuginnSink and the GitIntelAI/Git AI readers land
//! in M2/M3 (see SPEC.md).

use crate::chain::Seal;
use crate::model::AttributionRecord;
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

/// Read an Agent Trace–shaped JSON array of attribution records.
pub fn read_records(path: &Path) -> Result<Vec<AttributionRecord>> {
    let data = fs::read_to_string(path)
        .with_context(|| format!("reading records {}", path.display()))?;
    serde_json::from_str(&data)
        .context("parsing records JSON (expected an Agent Trace array of records)")
}

/// Read a seal directly from a JSON file.
pub fn read_seal_file(path: &Path) -> Result<Seal> {
    let data = fs::read(path).with_context(|| format!("reading seal {}", path.display()))?;
    serde_json::from_slice(&data).with_context(|| format!("parsing seal {}", path.display()))
}

/// Write a seal directly to a JSON file (creating parent dirs).
pub fn write_seal_file(path: &Path, seal: &Seal) -> Result<()> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)?;
        }
    }
    fs::write(path, serde_json::to_vec_pretty(seal)?)
        .with_context(|| format!("writing seal {}", path.display()))?;
    Ok(())
}

/// Parse `Co-Authored-By:` trailers from a commit message into (name, email) pairs.
///
/// Coarse attribution only — trailers carry no line ranges (M1). Covered by
/// tests; wired into the CLI in M2 alongside the git-notes sink.
#[allow(dead_code)]
pub fn parse_coauthored_by(commit_message: &str) -> Vec<(String, String)> {
    commit_message
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            let rest = l
                .strip_prefix("Co-Authored-By:")
                .or_else(|| l.strip_prefix("Co-authored-by:"))?
                .trim();
            let (name, email) = match rest.split_once('<') {
                Some((n, e)) => (n.trim().to_string(), e.trim_end_matches('>').trim().to_string()),
                None => (rest.to_string(), String::new()),
            };
            Some((name, email))
        })
        .collect()
}

/// Stores seals as `<root>/seals/<commit>.json`.
pub struct FileSink {
    pub root: PathBuf,
}

impl FileSink {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn seal_path(&self, commit: &str) -> PathBuf {
        self.root.join("seals").join(format!("{commit}.json"))
    }

    pub fn write_seal(&self, seal: &Seal) -> Result<()> {
        let p = self.seal_path(&seal.commit);
        if let Some(dir) = p.parent() {
            fs::create_dir_all(dir)?;
        }
        fs::write(&p, serde_json::to_vec_pretty(seal)?)
            .with_context(|| format!("writing seal {}", p.display()))?;
        Ok(())
    }

    pub fn read_seal(&self, commit: &str) -> Result<Option<Seal>> {
        let p = self.seal_path(commit);
        if !p.exists() {
            return Ok(None);
        }
        let seal = serde_json::from_slice(&fs::read(&p)?)
            .with_context(|| format!("parsing seal {}", p.display()))?;
        Ok(Some(seal))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_coauthored_by_trailers() {
        let msg = "feat: thing\n\nbody\n\nCo-Authored-By: Claude <noreply@anthropic.com>\nCo-authored-by: Cursor Agent <agent@cursor.sh>\n";
        let got = parse_coauthored_by(msg);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], ("Claude".into(), "noreply@anthropic.com".into()));
        assert_eq!(got[1].1, "agent@cursor.sh");
    }
}
