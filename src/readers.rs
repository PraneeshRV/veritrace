//! Importers that normalize external attribution formats into our flat
//! `AttributionRecord` rows. `seal`/`verify` then operate on the normalized rows.
//!
//! - `agent_trace`: the Agent Trace open spec (https://agent-trace.dev) — full
//!   nested schema (files → conversations → ranges).
//! - `gitai`: Git AI notes (refs/notes/ai) — the documented text structure.

use crate::model::AttributionRecord;
use anyhow::{Context, Result};
use serde::Deserialize;

pub mod agent_trace {
    use super::*;

    #[derive(Deserialize)]
    struct Trace {
        #[serde(default)]
        timestamp: Option<String>,
        #[serde(default)]
        vcs: Option<Vcs>,
        #[serde(default)]
        tool: Option<Tool>,
        #[serde(default)]
        files: Vec<FileEntry>,
    }
    #[derive(Deserialize)]
    struct Vcs {
        #[serde(default)]
        revision: Option<String>,
    }
    #[derive(Deserialize)]
    struct Tool {
        #[serde(default)]
        name: Option<String>,
    }
    #[derive(Deserialize)]
    struct FileEntry {
        path: String,
        #[serde(default)]
        conversations: Vec<Conversation>,
    }
    #[derive(Deserialize)]
    struct Conversation {
        #[serde(default)]
        contributor: Option<Contributor>,
        #[serde(default)]
        ranges: Vec<Range>,
    }
    #[derive(Deserialize, Clone)]
    struct Contributor {
        #[serde(rename = "type", default)]
        kind: Option<String>,
        #[serde(default)]
        model_id: Option<String>,
    }
    #[derive(Deserialize)]
    struct Range {
        start_line: u32,
        end_line: u32,
        #[serde(default)]
        content_hash: Option<String>,
        #[serde(default)]
        contributor: Option<Contributor>,
    }

    /// Parse an Agent Trace document and flatten it to attribution records.
    /// A range-level contributor overrides the conversation-level one.
    pub fn flatten(json: &str) -> Result<Vec<AttributionRecord>> {
        let trace: Trace = serde_json::from_str(json).context("parsing Agent Trace JSON")?;
        let commit = trace
            .vcs
            .as_ref()
            .and_then(|v| v.revision.clone())
            .unwrap_or_default();
        let tool = trace
            .tool
            .as_ref()
            .and_then(|t| t.name.clone())
            .unwrap_or_else(|| "unknown".into());
        let ts = trace.timestamp.clone().unwrap_or_default();

        let mut out = Vec::new();
        for f in &trace.files {
            for conv in &f.conversations {
                for r in &conv.ranges {
                    let contributor = r.contributor.clone().or_else(|| conv.contributor.clone());
                    let (agent, model) = resolve(&contributor, &tool);
                    out.push(AttributionRecord {
                        commit: commit.clone(),
                        path: f.path.clone(),
                        start_line: r.start_line,
                        end_line: r.end_line,
                        model,
                        agent,
                        // Agent Trace's content_hash ("algo:hash") is the closest
                        // provenance anchor we have for the range.
                        prompt_hash: r.content_hash.clone().unwrap_or_default(),
                        author: String::new(),
                        timestamp: ts.clone(),
                    });
                }
            }
        }
        Ok(out)
    }

    fn resolve(c: &Option<Contributor>, tool: &str) -> (String, String) {
        match c {
            Some(c) if c.kind.as_deref() == Some("human") => ("human".into(), "human".into()),
            Some(c) => (
                tool.to_string(),
                c.model_id.clone().unwrap_or_else(|| "unknown".into()),
            ),
            None => (tool.to_string(), "unknown".into()),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn flattens_files_conversations_ranges() {
            let j = r#"{
              "version":"1.0","id":"x","timestamp":"2026-06-24T00:00:00Z",
              "vcs":{"type":"git","revision":"deadbeef"},
              "tool":{"name":"git-ai","version":"1"},
              "files":[{"path":"src/a.rs","conversations":[
                {"contributor":{"type":"ai","model_id":"claude-opus-4-8"},
                 "ranges":[{"start_line":10,"end_line":20,"content_hash":"sha256:ab"}]},
                {"contributor":{"type":"human"},
                 "ranges":[{"start_line":21,"end_line":25}]}
              ]}]
            }"#;
            let recs = flatten(j).unwrap();
            assert_eq!(recs.len(), 2);
            assert_eq!(recs[0].commit, "deadbeef");
            assert_eq!(recs[0].path, "src/a.rs");
            assert_eq!(recs[0].agent, "git-ai");
            assert_eq!(recs[0].model, "claude-opus-4-8");
            assert_eq!(recs[0].prompt_hash, "sha256:ab");
            assert_eq!(recs[1].agent, "human");
            assert_eq!(recs[1].model, "human");
        }

        #[test]
        fn range_contributor_overrides_conversation() {
            let j = r#"{"vcs":{"revision":"c"},"tool":{"name":"t"},"files":[{"path":"p","conversations":[
              {"contributor":{"type":"ai","model_id":"m1"},"ranges":[
                {"start_line":1,"end_line":2,"contributor":{"type":"human"}}]}]}]}"#;
            let recs = flatten(j).unwrap();
            assert_eq!(recs[0].agent, "human");
        }
    }
}

pub mod gitai {
    use super::*;

    /// Parse a Git AI note (refs/notes/ai) into attribution records.
    ///
    /// Parses the documented text structure:
    /// ```text
    /// src/auth.ts
    ///   session_1 1-8,10-21
    ///   session_2 9,22-30
    /// ```
    /// Per-session model/agent enrichment from the trailing JSON metadata block
    /// is NOT parsed — that block's schema is undocumented. `agent` is set to
    /// "git-ai" and `model` to the session id as a placeholder. Line ranges are
    /// reliable; identity enrichment is future work.
    pub fn parse_notes(text: &str, commit: &str) -> Result<Vec<AttributionRecord>> {
        let mut out = Vec::new();
        let mut current_file: Option<String> = None;

        for raw in text.lines() {
            if raw.trim().is_empty() {
                continue;
            }
            let indented = raw.starts_with(' ') || raw.starts_with('\t');
            let line = raw.trim();

            if !indented {
                // A JSON metadata block (if any) follows the structured text — stop there.
                if line.starts_with('{') || line.starts_with('[') {
                    break;
                }
                current_file = Some(line.to_string());
                continue;
            }

            let Some(file) = current_file.clone() else {
                continue;
            };
            let Some((session, ranges)) = line.split_once(char::is_whitespace) else {
                continue;
            };
            for part in ranges.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                let (start, end) = match part.split_once('-') {
                    Some((a, b)) => (parse_u32(a)?, parse_u32(b)?),
                    None => {
                        let n = parse_u32(part)?;
                        (n, n)
                    }
                };
                out.push(AttributionRecord {
                    commit: commit.to_string(),
                    path: file.clone(),
                    start_line: start,
                    end_line: end,
                    model: session.trim().to_string(),
                    agent: "git-ai".into(),
                    prompt_hash: String::new(),
                    author: String::new(),
                    timestamp: String::new(),
                });
            }
        }
        Ok(out)
    }

    fn parse_u32(s: &str) -> Result<u32> {
        s.trim()
            .parse::<u32>()
            .with_context(|| format!("invalid line number {s:?}"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parses_documented_structure() {
            let note = "src/auth.ts\n  session_1 1-8,10-21\n  session_2 9,22-30\nsrc/db.ts\n  session_1 12-19\n";
            let recs = parse_notes(note, "abc").unwrap();
            assert_eq!(recs.len(), 5);
            assert_eq!(recs[0].path, "src/auth.ts");
            assert_eq!((recs[0].start_line, recs[0].end_line), (1, 8));
            assert_eq!((recs[1].start_line, recs[1].end_line), (10, 21));
            assert_eq!((recs[2].start_line, recs[2].end_line), (9, 9));
            assert_eq!(recs[4].path, "src/db.ts");
            assert!(recs.iter().all(|r| r.agent == "git-ai"));
        }

        #[test]
        fn stops_at_json_metadata_block() {
            let note = "f\n  s 1-2\n{\"s\":{\"model\":\"x\"}}\n";
            let recs = parse_notes(note, "c").unwrap();
            assert_eq!(recs.len(), 1);
        }
    }
}
