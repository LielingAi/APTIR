use std::fs;

use serde::{Deserialize, Serialize};

use crate::core::AptirError;

/// A structured finding discovered by the agent during an investigation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentFinding {
    pub category: String,
    pub description: String,
    pub confidence: String,
    pub source_evidence: Option<String>,
    pub source_tool: String,
}

/// An IOC extracted during agent investigation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct AgentIoc {
    pub ioc_type: String,
    pub value: String,
    pub context: String,
}

/// Persistent memory for a single case investigation.
/// Written to `<case>/agent/memory.json` and can be read by RAG engine
/// to enrich future investigations.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgentMemory {
    pub case_id: String,
    pub goal: String,
    pub findings: Vec<AgentFinding>,
    pub iocs: Vec<AgentIoc>,
    pub techniques: Vec<String>,
}

impl AgentMemory {
    pub fn new(case_id: impl Into<String>, goal: impl Into<String>) -> Self {
        Self {
            case_id: case_id.into(),
            goal: goal.into(),
            ..Default::default()
        }
    }

    pub fn add_finding(&mut self, finding: AgentFinding) {
        self.findings.push(finding);
    }

    pub fn add_ioc(&mut self, ioc: AgentIoc) {
        if !self.iocs.iter().any(|existing| existing.value == ioc.value && existing.ioc_type == ioc.ioc_type) {
            self.iocs.push(ioc);
        }
    }

    pub fn add_technique(&mut self, technique: impl Into<String>) {
        let t = technique.into();
        if !self.techniques.contains(&t) {
            self.techniques.push(t);
        }
    }

    pub fn save(&self, vault_root: &std::path::Path) -> Result<(), AptirError> {
        let dir = vault_root.join("agent");
        fs::create_dir_all(&dir)?;
        let path = dir.join("memory.json");
        let json = serde_json::to_string_pretty(self)?;
        fs::write(&path, json)?;
        Ok(())
    }

    pub fn load(vault_root: &std::path::Path) -> Result<Self, AptirError> {
        let path = vault_root.join("agent").join("memory.json");
        let text = fs::read_to_string(&path)?;
        let mem = serde_json::from_str(&text)?;
        Ok(mem)
    }

    pub fn try_load(vault_root: &std::path::Path) -> Option<Self> {
        Self::load(vault_root).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_memory_dedup_iocs() {
        let mut mem = AgentMemory::new("case-1", "investigate sample");
        mem.add_ioc(AgentIoc { ioc_type: "url".to_string(), value: "http://evil.com".to_string(), context: "c2".to_string() });
        mem.add_ioc(AgentIoc { ioc_type: "url".to_string(), value: "http://evil.com".to_string(), context: "c2".to_string() });
        assert_eq!(mem.iocs.len(), 1);
    }

    #[test]
    fn test_memory_dedup_techniques() {
        let mut mem = AgentMemory::new("case-1", "investigate sample");
        mem.add_technique("T1055");
        mem.add_technique("T1055");
        assert_eq!(mem.techniques.len(), 1);
    }

    #[test]
    fn test_memory_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("aptir-mem-test-{}", crate::util::now_unix_secs()));
        fs::create_dir_all(&tmp).unwrap();

        let mut mem = AgentMemory::new("case-1", "investigate sample");
        mem.add_finding(AgentFinding {
            category: "persistence".to_string(),
            description: "registry run key".to_string(),
            confidence: "high".to_string(),
            source_evidence: Some("EVID-1".to_string()),
            source_tool: "evidence_parse_sample".to_string(),
        });
        mem.add_ioc(AgentIoc { ioc_type: "ip".to_string(), value: "1.2.3.4".to_string(), context: "c2".to_string() });
        mem.add_technique("T1547.001");

        mem.save(&tmp).unwrap();
        let loaded = AgentMemory::load(&tmp).unwrap();

        assert_eq!(loaded.case_id, "case-1");
        assert_eq!(loaded.findings.len(), 1);
        assert_eq!(loaded.iocs.len(), 1);
        assert_eq!(loaded.techniques, vec!["T1547.001"]);

        let _ = fs::remove_dir_all(&tmp);
    }
}

