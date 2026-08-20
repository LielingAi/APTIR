use std::collections::HashMap;

use crate::agents::memory::{AgentIoc, AgentMemory};
use crate::agents::rag::RagEngine;
use crate::agents::types::ToolResult;
use crate::core::{AptirError, CorrelationRecord, EvidenceRecord};
use crate::skills::llm_client::LlmToolDefinition;
use crate::vault::CaseVault;

/// Trait for a tool that an Agent can invoke.
pub trait AgentTool: Send + Sync {
    fn name(&self) -> &str;
    fn description(&self) -> &str;
    fn parameters_schema(&self) -> serde_json::Value;
    fn requires_confirmation(&self) -> bool;
    fn execute(&self, vault: &CaseVault, args: &serde_json::Value) -> Result<ToolResult, AptirError>;
}

/// Registry of all available agent tools.
pub struct ToolRegistry {
    tools: HashMap<String, Box<dyn AgentTool>>,
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self { tools: HashMap::new() }
    }

    pub fn with_default_tools() -> Self {
        let mut reg = Self::new();
        reg.register(Box::new(EvidenceParseTool));
        reg.register(Box::new(EvidenceExtractIocsTool));
        reg.register(Box::new(MemoryListProcessesTool));
        reg.register(Box::new(EvtxQueryEventsTool));
        reg.register(Box::new(CorrelateListRecordsTool));
        reg.register(Box::new(KnowledgeSearchHistoryTool));
        reg.register(Box::new(RulesGenerateYaraTool));
        reg.register(Box::new(crate::agents::layer_tools::MemoryAnalyzeInjectionsTool));
        reg.register(Box::new(crate::agents::layer_tools::NetworkAnalyzePcapTool));
        reg.register(Box::new(crate::agents::layer_tools::BehaviorDetectAnomaliesTool));
        reg.register(Box::new(crate::agents::layer_tools::HiveExtractPersistenceTool));
        reg.register(Box::new(crate::agents::layer_tools::VulnerabilityScanSampleTool));
        reg.register(Box::new(crate::agents::layer_tools::CorrelateBuildGraphTool));
        reg.register(Box::new(crate::agents::layer_tools::HuntRunRulesTool));
        reg.register(Box::new(crate::agents::layer_tools::TimelineQueryTool));
        reg.register(Box::new(crate::agents::layer_tools::SandboxSubmitTool));
        reg
    }

    pub fn register(&mut self, tool: Box<dyn AgentTool>) {
        self.tools.insert(tool.name().to_string(), tool);
    }

    pub fn get(&self, name: &str) -> Option<&dyn AgentTool> {
        self.tools.get(name).map(|b| b.as_ref())
    }

    pub fn to_llm_definitions(&self) -> Vec<LlmToolDefinition> {
        self.tools.values().map(|t| LlmToolDefinition::new(
            t.name(),
            t.description(),
            t.parameters_schema(),
        )).collect()
    }
}

impl Default for ToolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Tool: evidence.parse_sample
// ============================================================================

struct EvidenceParseTool;

impl AgentTool for EvidenceParseTool {
    fn name(&self) -> &'static str { "evidence_parse_sample" }
    fn description(&self) -> &'static str {
        "Parse a forensic sample (PE/PDF/Office/ELF/Mach-O) by evidence ID and return structural analysis."
    }
    fn parameters_schema(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "evidence_id": {"type": "string", "description": "Evidence record ID (e.g., E001)"}
            },
            "required": ["evidence_id"]
        })
    }
    fn requires_confirmation(&self) -> bool { false }

    fn execute(&self, vault: &CaseVault, args: &serde_json::Value) -> Result<ToolResult, AptirError> {
        let evidence_id = args["evidence_id"].as_str()
            .ok_or_else(|| AptirError::usage("evidence_id must be a string"))?;
        let record = find_evidence(vault, evidence_id)?;
        let path = vault.absolute_evidence_path(&record);
        let bytes = std::fs::read(&path)
            .map_err(AptirError::Io)?;
        let parsed = crate::layers::evidence::try_parse_sample(&bytes, &record.title)
            .ok_or_else(|| AptirError::Parse(format!("unable to parse sample: {evidence_id}")))?;
        let data = serde_json::to_value(&parsed)
            .map_err(AptirError::Json)?;
        Ok(ToolResult::new(data))
    }
}

// ============================================================================
// Tool: evidence.extract_iocs
// ============================================================================

struct EvidenceExtractIocsTool;

impl AgentTool for EvidenceExtractIocsTool {
    fn name(&self) -> &'static str { "evidence_extract_iocs" }
    fn description(&self) -> &'static str {
        "Extract IOCs (URLs, hashes, IPs) from a sample by evidence ID."
    }
    fn parameters_schema(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "evidence_id": {"type": "string", "description": "Evidence record ID (e.g., E001)"}
            },
            "required": ["evidence_id"]
        })
    }
    fn requires_confirmation(&self) -> bool { false }

    fn execute(&self, vault: &CaseVault, args: &serde_json::Value) -> Result<ToolResult, AptirError> {
        let evidence_id = args["evidence_id"].as_str()
            .ok_or_else(|| AptirError::usage("evidence_id must be a string"))?;
        let record = find_evidence(vault, evidence_id)?;
        let path = vault.absolute_evidence_path(&record);
        let bytes = std::fs::read(&path)
            .map_err(AptirError::Io)?;

        let urls = crate::layers::evidence::common::extract_urls_from_bytes(&bytes);
        let hash = crate::sha256::sha256_hex(&bytes);

        let data = serde_json::json!({
            "sha256": hash,
            "urls": urls,
            "file_size": bytes.len(),
        });
        Ok(ToolResult::new(data))
    }
}

// ============================================================================
// Tool: memory.list_processes
// ============================================================================

struct MemoryListProcessesTool;

impl AgentTool for MemoryListProcessesTool {
    fn name(&self) -> &'static str { "memory_list_processes" }
    fn description(&self) -> &'static str {
        "List processes found in memory dump evidence (name, PID, injection status)."
    }
    fn parameters_schema(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "description": "Max number of processes to return", "default": 50}
            }
        })
    }
    fn requires_confirmation(&self) -> bool { false }

    fn execute(&self, vault: &CaseVault, args: &serde_json::Value) -> Result<ToolResult, AptirError> {
        let limit = args["limit"].as_u64().unwrap_or(50) as usize;
        let analysis = crate::layers::memory::MemoryLayer::run(vault, None)?;
        let processes: Vec<_> = analysis.processes.iter().take(limit).map(|p| {
            serde_json::json!({
                "pid": p.pid,
                "name": p.name,
                "path": p.path,
                "ppid": p.ppid,
                "is_injected": p.is_injected,
                "has_hollowed_process": p.has_hollowed_process,
            })
        }).collect();
        let data = serde_json::json!({ "count": processes.len(), "processes": processes });
        Ok(ToolResult::new(data))
    }
}

// ============================================================================
// Tool: evtx.query_events
// ============================================================================

struct EvtxQueryEventsTool;

impl AgentTool for EvtxQueryEventsTool {
    fn name(&self) -> &'static str { "evtx_query_events" }
    fn description(&self) -> &'static str {
        "Query Windows EVTX event logs in the case evidence and return security events."
    }
    fn parameters_schema(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "description": "Max events to return", "default": 20}
            }
        })
    }
    fn requires_confirmation(&self) -> bool { false }

    fn execute(&self, vault: &CaseVault, args: &serde_json::Value) -> Result<ToolResult, AptirError> {
        let limit = args["limit"].as_u64().unwrap_or(20) as usize;
        let events = crate::layers::evtx::EvtxLayer::run(vault)?;
        let truncated: Vec<_> = events.into_iter().take(limit).collect();
        let data = serde_json::json!({
            "count": truncated.len(),
            "events": truncated,
        });
        Ok(ToolResult::new(data))
    }
}

// ============================================================================
// Tool: correlate.list_records
// ============================================================================

struct CorrelateListRecordsTool;

impl AgentTool for CorrelateListRecordsTool {
    fn name(&self) -> &'static str { "correlate_list_records" }
    fn description(&self) -> &'static str {
        "List cross-layer correlation records already computed for this case."
    }
    fn parameters_schema(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "description": "Max records to return", "default": 20}
            }
        })
    }
    fn requires_confirmation(&self) -> bool { false }

    fn execute(&self, vault: &CaseVault, _args: &serde_json::Value) -> Result<ToolResult, AptirError> {
        let records = vault.read_correlations().unwrap_or_default();
        let data = serde_json::json!({ "count": records.len(), "records": records });
        Ok(ToolResult::new(data))
    }
}



// ============================================================================
// Tool: knowledge.search_history
// ============================================================================

struct KnowledgeSearchHistoryTool;

impl AgentTool for KnowledgeSearchHistoryTool {
    fn name(&self) -> &'static str {
        "knowledge_search_history"
    }
    fn description(&self) -> &'static str {
        "Search historical cases for similar techniques or IOCs. Returns related cases with relevance scores."
    }
    fn parameters_schema(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "technique": {"type": "string", "description": "MITRE technique ID to search for (e.g., T1055)"},
                "ioc_value": {"type": "string", "description": "IOC value to search for"},
                "ioc_type": {"type": "string", "description": "IOC type: url, ip, domain, hash, email"}
            }
        })
    }
    fn requires_confirmation(&self) -> bool {
        false
    }

    fn execute(&self, vault: &CaseVault, args: &serde_json::Value) -> Result<ToolResult, AptirError> {
        let cases_root = vault
            .root
            .parent()
            .ok_or_else(|| AptirError::usage("vault has no parent directory"))?;

        let mut query_mem = AgentMemory::new(&vault.case_id, "query");
        if let Some(t) = args.get("technique").and_then(|v| v.as_str()) {
            query_mem.add_technique(t);
        }
        if let Some(val) = args.get("ioc_value").and_then(|v| v.as_str()) {
            let typ = args.get("ioc_type").and_then(|v| v.as_str()).unwrap_or("unknown");
            query_mem.add_ioc(AgentIoc {
                ioc_type: typ.to_string(),
                value: val.to_string(),
                context: "search query".to_string(),
            });
        }

        let hits = RagEngine::recall(cases_root, &vault.case_id, &query_mem, 5);

        // Persist high-confidence hits as correlation records
        for hit in &hits {
            if hit.relevance_score >= 5 {
                let record = CorrelationRecord {
                    correlation_id: format!("corr-hist-{}-{}", vault.case_id, hit.case_id),
                    correlation_type: "historical_similarity".to_string(),
                    key: hit
                        .matching_iocs
                        .first()
                        .map(|i| i.value.clone())
                        .or_else(|| hit.matching_techniques.first().cloned())
                        .unwrap_or_default(),
                    linked_evidence: Vec::new(),
                    linked_findings: Vec::new(),
                    linked_behavior_events: Vec::new(),
                    linked_samples: vec![hit.case_id.clone()],
                    linked_traffic: Vec::new(),
                    confidence: if hit.relevance_score >= 8 {
                        "high".to_string()
                    } else {
                        "medium".to_string()
                    },
                    description: format!(
                        "Shared indicators with historical case {}",
                        hit.case_id
                    ),
                    chain_stage_link: None,
                };
                if let Err(e) = vault.append_correlation(&record) {
                    log::warn!("failed to append historical correlation: {e}");
                }
            }
        }

        let data = serde_json::json!({
            "hits": hits.len(),
            "cases": hits.iter().map(|h| serde_json::json!({
                "case_id": h.case_id,
                "score": h.relevance_score,
                "shared_techniques": h.matching_techniques,
                "shared_iocs": h.matching_iocs.iter().map(|i| &i.value).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        });
        Ok(ToolResult::new(data))
    }
}

// ============================================================================
// Tool: rules.generate_yara
// ============================================================================

struct RulesGenerateYaraTool;

impl AgentTool for RulesGenerateYaraTool {
    fn name(&self) -> &'static str {
        "rules_generate_yara"
    }
    fn description(&self) -> &'static str {
        "Generate YARA detection rules based on IOCs and findings from this case."
    }
    fn parameters_schema(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Rule target: network, memory, or all", "enum": ["network", "memory", "all"]}
            }
        })
    }
    fn requires_confirmation(&self) -> bool {
        false
    }

    fn execute(&self, vault: &CaseVault, args: &serde_json::Value) -> Result<ToolResult, AptirError> {
        let target = args.get("target").and_then(|v| v.as_str()).unwrap_or("all");
        let mem = AgentMemory::try_load(&vault.root)
            .unwrap_or_else(|| AgentMemory::new(&vault.case_id, "yara-gen"));

        let mut strings = Vec::new();
        let mut idx = 1usize;
        let mut seen = std::collections::HashSet::new();

        if target == "all" || target == "network" || target == "memory" {
            for ioc in &mem.iocs {
                if !ioc.value.is_empty() && seen.insert(ioc.value.clone()) {
                    strings.push(format!(
                        "$s{idx} = {} ascii wide nocase",
                        yara_quote(&ioc.value)
                    ));
                    idx += 1;
                }
            }
        }

        if strings.is_empty() {
            return Ok(ToolResult::new(serde_json::json!({
                "rule": null,
                "message": "No IOCs available to generate YARA rule. Run evidence extraction first."
            })));
        }

        let rule = format!(
            "rule APTIR_Agent_IOC {{
    meta:
        description = \"Auto-generated IOC rule from agent investigation\"
        author = \"APTIR\"
        case = \"{}\"
    strings:
        {}
    condition:
        any of them
}}",
            vault.case_id,
            strings.join("\n        ")
        );

        let path = vault.normalized_dir().join("agent_yara.yar");
        std::fs::write(&path, &rule).map_err(AptirError::Io)?;

        Ok(ToolResult::new(serde_json::json!({
            "rule": rule,
            "saved_to": path.to_string_lossy(),
        })))
    }
}

// ============================================================================
// Helpers
// ============================================================================

pub(crate) fn find_evidence(vault: &CaseVault, evidence_id: &str) -> Result<EvidenceRecord, AptirError> {
    vault
        .read_manifest()
        .into_iter()
        .find(|r| r.evidence_id == evidence_id)
        .ok_or_else(|| AptirError::usage(format!("evidence not found: {evidence_id}")))
}

fn yara_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
