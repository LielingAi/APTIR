use serde::{Deserialize, Serialize};

/// Result of executing a single tool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolResult {
    pub success: bool,
    pub data: serde_json::Value,
    pub summary: String,
}

impl ToolResult {
    pub fn new(data: serde_json::Value) -> Self {
        let summary = format!(
            "tool returned {} fields",
            data.as_object().map_or(0, serde_json::Map::len)
        );
        Self {
            success: true,
            data,
            summary,
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self {
            success: false,
            data: serde_json::json!({"error": message.into()}),
            summary: "execution failed".to_string(),
        }
    }
}

impl std::fmt::Display for ToolResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            serde_json::to_string(&self.data).unwrap_or_else(|_| "{}".to_string())
        )
    }
}

/// A single step in an investigation: tool call + result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvestigationStep {
    pub tool: String,
    pub arguments: serde_json::Value,
    pub result: ToolResult,
}

/// A structured section within the final investigation conclusion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvestigationSection {
    pub title: String,
    pub content: String,
    pub evidence_refs: Vec<String>,
}

/// Final output of an agent-led investigation.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InvestigationResult {
    pub conclusion: String,
    pub steps: Vec<InvestigationStep>,
    pub sections: Vec<InvestigationSection>,
}

