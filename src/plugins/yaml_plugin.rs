use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::core::AptirError;
use crate::vault::CaseVault;

/// A YAML-defined workflow plugin that orchestrates existing APTIR tools.
#[derive(Debug, Clone, Deserialize)]
pub struct YamlPlugin {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub steps: Vec<PluginStep>,
    /// Optional: domain knowledge injected into LLM system prompt
    #[serde(default)]
    pub llm_knowledge: String,
    /// Optional: suggested investigation SOP for LLM
    #[serde(default)]
    pub llm_sop: String,
}

/// A single step in the workflow
#[derive(Debug, Clone, Deserialize)]
pub struct PluginStep {
    #[serde(default)]
    pub label: String,
    /// Tool name to invoke (e.g., evidence_parse_sample)
    pub tool: String,
    /// Optional: run this step only if previous step produced findings
    #[serde(default)]
    pub run_if_findings: bool,
    /// Arguments for the tool (supports $ref placeholders)
    #[serde(default)]
    pub args: serde_json::Value,
}

/// Result of executing a plugin
#[derive(Debug, Clone)]
pub struct PluginResult {
    pub plugin_name: String,
    pub steps_executed: usize,
    pub steps_failed: usize,
    pub findings_count: usize,
    pub output: String,
}

impl YamlPlugin {
    pub fn load(path: &Path) -> Result<Self, AptirError> {
        let text = fs::read_to_string(path)?;
        let plugin: Self = serde_yaml::from_str(&text)
            .map_err(|e| AptirError::Parse(format!("invalid plugin: {e}")))?;
        if plugin.steps.is_empty() {
            return Err(AptirError::Parse("plugin has no steps".into()));
        }
        Ok(plugin)
    }

    /// Execute the plugin workflow against a case vault
    pub fn run(&self, vault: &CaseVault) -> Result<PluginResult, AptirError> {
        use crate::agents::tool_registry::ToolRegistry;
        use log::info;

        let registry = ToolRegistry::with_default_tools();
        let mut executed = 0usize;
        let mut failed = 0usize;
        let mut last_evidence: Option<String> = None;

        // Gather initial evidence IDs
        let manifest = vault.read_manifest();
        for record in &manifest {
            last_evidence = Some(record.evidence_id.clone());
        }

        for step in &self.steps {
            let label = if step.label.is_empty() {
                step.tool.clone()
            } else {
                format!("{} ({})", step.label, step.tool)
            };

            // Skip if run_if_findings is true but no findings exist yet
            if step.run_if_findings {
                let findings = vault.read_findings().unwrap_or_default();
                if findings.is_empty() {
                    info!("[plugin] skip step '{}': no findings", label);
                    continue;
                }
            }

            // Resolve arguments: replace $evidence_id placeholder
            let args = resolve_args(&step.args, last_evidence.as_deref());

            // Execute the tool
            match registry.get(&step.tool) {
                Some(tool) => match tool.execute(vault, &args) {
                    Ok(result) => {
                        if result.success {
                            info!("[plugin] step '{}' OK", label);
                            executed += 1;
                        } else {
                            info!("[plugin] step '{}' returned failure: {}", label, result.summary);
                            failed += 1;
                        }
                    }
                    Err(e) => {
                        info!("[plugin] step '{}' error: {e}", label);
                        failed += 1;
                    }
                },
                None => {
                    info!("[plugin] step '{}' unknown tool: {}", label, step.tool);
                    failed += 1;
                }
            }
        }

        let findings = vault.read_findings().unwrap_or_default();
        let findings_count = findings.len();

        let output = if findings_count > 0 {
            let sevs: Vec<String> = findings.iter().map(|f| f.severity.clone()).collect();
            let critical = sevs.iter().filter(|s| *s == "critical").count();
            let high = sevs.iter().filter(|s| *s == "high").count();
            format!("{findings_count} findings ({critical} critical, {high} high)")
        } else {
            "no findings".to_string()
        };

        Ok(PluginResult {
            plugin_name: self.name.clone(),
            steps_executed: executed,
            steps_failed: failed,
            findings_count,
            output,
        })
    }
}

fn resolve_args(args: &serde_json::Value, evidence_id: Option<&str>) -> serde_json::Value {
    let mut resolved = args.clone();
    if let Some(obj) = resolved.as_object_mut() {
        for (_, v) in obj.iter_mut() {
            if let Some(s) = v.as_str() {
                if s.contains("$evidence_id") {
                    if let Some(eid) = evidence_id {
                        *v = serde_json::Value::String(s.replace("$evidence_id", eid));
                    }
                }
            }
        }
    }
    resolved
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_basic_plugin() {
        let yaml = r#"
name: test_plugin
version: "1.0"
description: Test workflow
steps:
  - tool: evidence_parse_sample
    args:
      evidence_id: EVID-000001
"#;
        let plugin: YamlPlugin = serde_yaml::from_str(yaml).expect("parse");
        assert_eq!(plugin.name, "test_plugin");
        assert_eq!(plugin.steps.len(), 1);
        assert_eq!(plugin.steps[0].tool, "evidence_parse_sample");
    }

    #[test]
    fn test_load_plugin_missing_steps() {
        let yaml = "name: bad\nversion: \"1\"\nsteps: []\n";
        let plugin: YamlPlugin = serde_yaml::from_str(yaml).expect("parse");
        assert!(plugin.steps.is_empty());
    }

    #[test]
    fn test_plugin_with_placeholders() {
        let yaml = r#"
name: test_ref
version: "1"
steps:
  - label: "parse"
    tool: evidence_parse_sample
    args:
      evidence_id: "$evidence_id"
  - label: "ioc"
    tool: evidence_extract_iocs
    args:
      evidence_id: "$evidence_id"
"#;
        let plugin: YamlPlugin = serde_yaml::from_str(yaml).expect("parse");
        assert_eq!(plugin.steps.len(), 2);
    }
}
