use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::agents::types::ToolResult;
use crate::core::AptirError;
use crate::skills::llm_client::LlmToolCall;
use crate::util::now_unix_secs;

/// A single event in the investigation audit trace.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum TraceEvent {
    #[serde(rename = "step")]
    Step {
        iteration: usize,
        timestamp: u64,
        thought: Option<String>,
        tool: String,
        args: serde_json::Value,
        result: TraceResult,
    },
    #[serde(rename = "conclusion")]
    Conclusion {
        timestamp: u64,
        conclusion: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceResult {
    pub success: bool,
    pub summary: String,
}

impl From<&ToolResult> for TraceResult {
    fn from(r: &ToolResult) -> Self {
        Self {
            success: r.success,
            summary: r.summary.clone(),
        }
    }
}

/// Append-only audit logger for agent investigations.
pub struct InvestigationTrace {
    path: PathBuf,
}

impl InvestigationTrace {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn for_vault(vault_root: &std::path::Path) -> Result<Self, AptirError> {
        let dir = vault_root.join("agent");
        fs::create_dir_all(&dir)?;
        Ok(Self::new(dir.join("trace.jsonl")))
    }

    pub fn log_step(
        &self,
        iteration: usize,
        thought: Option<String>,
        call: &LlmToolCall,
        result: &ToolResult,
    ) -> Result<(), AptirError> {
        let event = TraceEvent::Step {
            iteration,
            timestamp: now_unix_secs(),
            thought,
            tool: call.function.clone(),
            args: call.arguments.clone(),
            result: TraceResult::from(result),
        };
        self.append(&event)
    }

    pub fn log_conclusion(&self, conclusion: &str) -> Result<(), AptirError> {
        let event = TraceEvent::Conclusion {
            timestamp: now_unix_secs(),
            conclusion: conclusion.to_string(),
        };
        self.append(&event)
    }

    fn append(&self, event: &TraceEvent) -> Result<(), AptirError> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let line = serde_json::to_string(event).unwrap_or_else(|_| "{}".to_string());
        writeln!(file, "{line}")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_trace_step_serialization() {
        let event = TraceEvent::Step {
            iteration: 1,
            timestamp: 12345,
            thought: Some("need to parse".to_string()),
            tool: "evidence_parse_sample".to_string(),
            args: serde_json::json!({"evidence_id": "EVID-1"}),
            result: TraceResult {
                success: true,
                summary: "parsed PE".to_string(),
            },
        };
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("\"t\":\"step\""));
        assert!(json.contains("evidence_parse_sample"));
    }

    #[test]
    fn test_trace_conclusion_serialization() {
        let event = TraceEvent::Conclusion {
            timestamp: 12345,
            conclusion: "malware found".to_string(),
        };
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("\"t\":\"conclusion\""));
    }

    #[test]
    fn test_trace_append_and_read() {
        let tmp = std::env::temp_dir().join(format!("aptir-trace-test-{}", now_unix_secs()));
        let trace = InvestigationTrace::new(tmp.clone());

        let call = LlmToolCall {
            id: "call_1".to_string(),
            function: "test".to_string(),
            arguments: serde_json::json!({}),
        };
        let result = ToolResult::new(serde_json::json!({"ok": true}));
        trace.log_step(0, None, &call, &result).unwrap();
        trace.log_conclusion("done").unwrap();

        let content = std::fs::read_to_string(&tmp).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);

        let _ = std::fs::remove_file(&tmp);
    }
}

