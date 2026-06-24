//! `blame` view: per-file AI/human attribution rows.

use crate::model::AttributionRecord;

#[derive(Debug, PartialEq, Eq)]
pub struct BlameRow {
    pub start: u32,
    pub end: u32,
    pub agent: String,
    pub model: String,
}

impl BlameRow {
    pub fn is_human(&self) -> bool {
        self.agent == "human"
    }
    pub fn who(&self) -> String {
        if self.is_human() {
            "human".into()
        } else {
            format!("{} / {}", self.agent, self.model)
        }
    }
}

/// Rows attributing `path`, sorted by line range.
pub fn blame_view(records: &[AttributionRecord], path: &str) -> Vec<BlameRow> {
    let mut rows: Vec<BlameRow> = records
        .iter()
        .filter(|r| r.path == path)
        .map(|r| BlameRow {
            start: r.start_line,
            end: r.end_line,
            agent: r.agent.clone(),
            model: r.model.clone(),
        })
        .collect();
    rows.sort_by_key(|r| (r.start, r.end));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(path: &str, s: u32, e: u32, agent: &str, model: &str) -> AttributionRecord {
        AttributionRecord {
            commit: "c".into(),
            path: path.into(),
            start_line: s,
            end_line: e,
            model: model.into(),
            agent: agent.into(),
            prompt_hash: String::new(),
            author: "a".into(),
            timestamp: "t".into(),
        }
    }

    #[test]
    fn filters_by_path_and_sorts() {
        let recs = vec![
            r("b.rs", 5, 6, "human", "human"),
            r("a.rs", 60, 70, "human", "human"),
            r("a.rs", 10, 20, "claude-code", "claude-opus-4-8"),
        ];
        let v = blame_view(&recs, "a.rs");
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].start, 10);
        assert_eq!(v[0].who(), "claude-code / claude-opus-4-8");
        assert!(v[1].is_human());
    }
}
