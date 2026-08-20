use std::collections::HashSet;
use std::fmt::Write;
use std::path::Path;

use crate::agents::memory::{AgentIoc, AgentMemory};

/// A single historical case recalled as relevant to the current investigation.
#[derive(Debug, Clone)]
pub struct RagHit {
    pub case_id: String,
    pub relevance_score: usize,
    pub matching_techniques: Vec<String>,
    pub matching_iocs: Vec<AgentIoc>,
    pub summary: String,
}

/// Lightweight RAG engine that recalls historical case memories
/// based on exact technique-ID and IOC overlap.
pub struct RagEngine;

impl RagEngine {
    /// Scan `cases_root` for all `agent/memory.json` files and return
    /// historically relevant cases that share techniques or IOCs with
    /// the current investigation.
    pub fn recall(
        cases_root: &Path,
        current_case_id: &str,
        current_memory: &AgentMemory,
        top_k: usize,
    ) -> Vec<RagHit> {
        let mut hits = Vec::new();

        let current_techs: HashSet<_> = current_memory.techniques.iter().cloned().collect();
        let current_iocs: HashSet<_> = current_memory.iocs.iter().map(|i| (&i.ioc_type, &i.value)).collect();

        let Ok(entries) = std::fs::read_dir(cases_root) else {
            return hits;
        };

        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }

            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };

            // Skip current case
            if name == current_case_id {
                continue;
            }

            let Some(mem) = AgentMemory::try_load(&path) else {
                continue;
            };

            let mut score = 0usize;
            let mut matching_techniques = Vec::new();
            let mut matching_iocs = Vec::new();

            for t in &mem.techniques {
                if current_techs.contains(t) {
                    score += 3;
                    matching_techniques.push(t.clone());
                }
            }

            for ioc in &mem.iocs {
                if current_iocs.contains(&(&ioc.ioc_type, &ioc.value)) {
                    score += 5;
                    matching_iocs.push(ioc.clone());
                }
            }

            if score == 0 {
                continue;
            }

            hits.push(RagHit {
                case_id: mem.case_id.clone(),
                relevance_score: score,
                matching_techniques,
                matching_iocs,
                summary: format!("{} finding(s), {} IOC(s)", mem.findings.len(), mem.iocs.len()),
            });
        }

        hits.sort_by(|a, b| b.relevance_score.cmp(&a.relevance_score));
        hits.truncate(top_k);
        hits
    }

    /// Format RAG hits into a short string suitable for injection into an LLM prompt.
    pub fn format_context(hits: &[RagHit]) -> String {
        if hits.is_empty() {
            return String::new();
        }
        let mut out = String::from("\n--- Historical Context ---\n");
        for hit in hits {
            let _ = writeln!(out, "Case {} (score={}): {}", hit.case_id, hit.relevance_score, hit.summary);
            if !hit.matching_techniques.is_empty() {
                let _ = writeln!(out, "  Shared techniques: {}", hit.matching_techniques.join(", "));
            }
            if !hit.matching_iocs.is_empty() {
                let ioc_str: Vec<String> = hit.matching_iocs.iter().map(|i| format!("{}:{}", i.ioc_type, i.value)).collect();
                let _ = writeln!(out, "  Shared IOCs: {}", ioc_str.join(", "));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::memory::{AgentIoc, AgentMemory};

    fn make_memory(case_id: &str, techniques: &[&str], iocs: &[( &str, &str)]) -> AgentMemory {
        let mut mem = AgentMemory::new(case_id, "test goal");
        for t in techniques {
            mem.add_technique(*t);
        }
        for (typ, val) in iocs {
            mem.add_ioc(AgentIoc { ioc_type: (*typ).to_string(), value: (*val).to_string(), context: "test".to_string() });
        }
        mem
    }

    #[test]
    fn test_rag_recall_by_technique() {
        let tmp = std::env::temp_dir().join(format!("aptir-rag-test-{}", crate::util::now_unix_secs()));
        std::fs::create_dir_all(&tmp).unwrap();

        // Historical case
        let hist = make_memory("case-old", &["T1055", "T1547"], &[]);
        let hist_dir = tmp.join("case-old-123");
        std::fs::create_dir_all(hist_dir.join("agent")).unwrap();
        hist.save(&hist_dir).unwrap();

        // Current case
        let current = make_memory("case-new", &["T1055"], &[]);
        let hits = RagEngine::recall(&tmp, "case-new", &current, 5);

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].relevance_score, 3);
        assert!(hits[0].matching_techniques.contains(&"T1055".to_string()));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_rag_recall_by_ioc() {
        let tmp = std::env::temp_dir().join(format!("aptir-rag-test-{}", crate::util::now_unix_secs()));
        std::fs::create_dir_all(&tmp).unwrap();

        let hist = make_memory("case-old", &[], &[("ip", "1.2.3.4")]);
        let hist_dir = tmp.join("case-old-456");
        std::fs::create_dir_all(hist_dir.join("agent")).unwrap();
        hist.save(&hist_dir).unwrap();

        let current = make_memory("case-new", &[], &[("ip", "1.2.3.4")]);
        let hits = RagEngine::recall(&tmp, "case-new", &current, 5);

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].relevance_score, 5);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_rag_format_context() {
        let hit = RagHit {
            case_id: "case-old".to_string(),
            relevance_score: 8,
            matching_techniques: vec!["T1055".to_string()],
            matching_iocs: vec![AgentIoc { ioc_type: "ip".to_string(), value: "1.2.3.4".to_string(), context: "c2".to_string() }],
            summary: "1 finding(s), 1 IOC(s)".to_string(),
        };
        let ctx = RagEngine::format_context(&[hit]);
        assert!(ctx.contains("Historical Context"));
        assert!(ctx.contains("T1055"));
        assert!(ctx.contains("1.2.3.4"));
    }

    #[test]
    fn test_rag_empty_hits_format() {
        let ctx = RagEngine::format_context(&[]);
        assert!(ctx.is_empty());
    }
}
