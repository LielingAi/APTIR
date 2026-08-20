use crate::agents::types::ToolResult;
use crate::core::AptirError;
use crate::layers;
use crate::vault::CaseVault;

// ============================================================================
// Tool: memory.analyze_injections
// ============================================================================

pub struct MemoryAnalyzeInjectionsTool;

impl super::tool_registry::AgentTool for MemoryAnalyzeInjectionsTool {
    fn name(&self) -> &'static str {
        "memory_analyze_injections"
    }
    fn description(&self) -> &'static str {
        "Deep memory analysis: detect injected processes, hollowed processes, suspicious VAD regions, and kernel modules from memory dump evidence."
    }
    fn parameters_schema(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {}
        })
    }
    fn requires_confirmation(&self) -> bool {
        false
    }
    fn execute(&self, vault: &CaseVault, _args: &serde_json::Value) -> Result<ToolResult, AptirError> {
        let analysis = layers::memory::MemoryLayer::run(vault, None)?;
        let data = serde_json::json!({
            "process_count": analysis.processes.len(),
            "injected_modules": analysis.injected_modules,
            "network_indicators": analysis.network_indicators.iter().map(|i| &i.value).collect::<Vec<_>>(),
            "suspicious_regions": analysis.suspicious_regions.iter().map(|r| {
                serde_json::json!({
                    "base_addr": r.base_addr,
                    "size": r.size,
                    "protection": r.protection,
                    "state": r.state,
                    "entropy": r.entropy,
                    "has_pe_header": r.has_pe_header,
                    "has_shellcode_pattern": r.has_shellcode_pattern,
                })
            }).collect::<Vec<_>>(),
            "kernel_modules": analysis.kernel_modules.iter().map(|m| &m.name).collect::<Vec<_>>(),
        });
        Ok(ToolResult::new(data))
    }
}

// ============================================================================
// Tool: network.analyze_pcap
// ============================================================================

pub struct NetworkAnalyzePcapTool;

impl super::tool_registry::AgentTool for NetworkAnalyzePcapTool {
    fn name(&self) -> &'static str {
        "network_analyze_pcap"
    }
    fn description(&self) -> &'static str {
        "Analyze network traffic evidence (PCAP) for DNS queries, HTTP requests, TLS handshakes, DGA domains, and C2 indicators."
    }
    fn parameters_schema(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {}
        })
    }
    fn requires_confirmation(&self) -> bool {
        false
    }
    fn execute(&self, vault: &CaseVault, _args: &serde_json::Value) -> Result<ToolResult, AptirError> {
        let analysis = layers::network::NetworkLayer::run(vault, None)?;
        let data = serde_json::json!({
            "dns_queries": analysis.dns_queries.iter().map(|d| {
                serde_json::json!({
                    "query": d.query_name,
                    "ips": d.response_ips,
                    "is_dga": d.is_dga,
                })
            }).collect::<Vec<_>>(),
            "http_requests": analysis.http_requests.iter().map(|h| {
                serde_json::json!({
                    "host": h.host,
                    "uri": h.uri,
                    "method": h.method,
                })
            }).collect::<Vec<_>>(),
            "tls_handshakes": analysis.tls_handshakes.len(),
            "suspicious_features": analysis.suspicious_features,
            "iocs": analysis.iocs.iter().map(|i| &i.value).collect::<Vec<_>>(),
        });
        Ok(ToolResult::new(data))
    }
}

// ============================================================================
// Tool: behavior.detect_anomalies
// ============================================================================

pub struct BehaviorDetectAnomaliesTool;

impl super::tool_registry::AgentTool for BehaviorDetectAnomaliesTool {
    fn name(&self) -> &'static str {
        "behavior_detect_anomalies"
    }
    fn description(&self) -> &'static str {
        "Detect behavioral anomalies from procmon logs, sandbox events, and behavior JSONL. Maps events to MITRE ATT&CK techniques."
    }
    fn parameters_schema(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {}
        })
    }
    fn requires_confirmation(&self) -> bool {
        false
    }
    fn execute(&self, vault: &CaseVault, _args: &serde_json::Value) -> Result<ToolResult, AptirError> {
        let output = layers::behavior::BehaviorLayer::run(vault, None, &[])?;
        let data = serde_json::json!({
            "event_count": output.events.len(),
            "finding_count": output.findings.len(),
            "events": output.events.iter().take(20).map(|e| {
                serde_json::json!({
                    "event_id": e.event_id,
                    "event_type": format!("{:?}", e.event_type),
                    "timestamp_ms": e.timestamp_ms,
                    "process": e.process.image,
                    "detail": e.details,
                    "ttp": e.llm_technique,
                })
            }).collect::<Vec<_>>(),
            "findings": output.findings.iter().map(|f| {
                serde_json::json!({
                    "finding_id": f.finding_id,
                    "severity": f.severity,
                    "title": f.title,
                    "description": f.description,
                })
            }).collect::<Vec<_>>(),
        });
        Ok(ToolResult::new(data))
    }
}

// ============================================================================
// Tool: hive.extract_persistence
// ============================================================================

pub struct HiveExtractPersistenceTool;

impl super::tool_registry::AgentTool for HiveExtractPersistenceTool {
    fn name(&self) -> &'static str {
        "hive_extract_persistence"
    }
    fn description(&self) -> &'static str {
        "Parse Windows registry hive files (SOFTWARE, SYSTEM, NTUSER) and extract persistence mechanisms (Run keys, services, etc.)."
    }
    fn parameters_schema(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {}
        })
    }
    fn requires_confirmation(&self) -> bool {
        false
    }
    fn execute(&self, vault: &CaseVault, _args: &serde_json::Value) -> Result<ToolResult, AptirError> {
        let entries = layers::hive::HiveLayer::run(vault);
        // Filter to persistence-relevant keys
        let persistence_keywords = ["run", "shell", "service", "start", "logon", "boot", "winlogon"];
        let filtered: Vec<_> = entries.into_iter().filter(|e| {
            let lower = e.key_path.to_ascii_lowercase();
            persistence_keywords.iter().any(|kw| lower.contains(kw))
        }).collect();
        let data = serde_json::json!({
            "total_entries": filtered.len(),
            "entries": filtered.iter().take(50).map(|e| {
                serde_json::json!({
                    "hive": e.hive_file,
                    "key": e.key_path,
                    "value": e.value_name,
                    "data": e.value_data,
                    "type": e.value_type,
                })
            }).collect::<Vec<_>>(),
        });
        Ok(ToolResult::new(data))
    }
}

// ============================================================================
// Tool: vulnerability.scan_sample
// ============================================================================

pub struct VulnerabilityScanSampleTool;

impl super::tool_registry::AgentTool for VulnerabilityScanSampleTool {
    fn name(&self) -> &'static str {
        "vulnerability_scan_sample"
    }
    fn description(&self) -> &'static str {
        "Scan a sample by evidence ID for vulnerabilities: stack overflow, ROP gadgets, shellcode indicators, and CVE-matched weaknesses."
    }
    fn parameters_schema(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "evidence_id": {"type": "string", "description": "Evidence record ID of the sample to scan"}
            },
            "required": ["evidence_id"]
        })
    }
    fn requires_confirmation(&self) -> bool {
        false
    }
    fn execute(&self, vault: &CaseVault, args: &serde_json::Value) -> Result<ToolResult, AptirError> {
        let evidence_id = args["evidence_id"].as_str()
            .ok_or_else(|| AptirError::usage("evidence_id must be a string"))?;
        let record = super::tool_registry::find_evidence(vault, evidence_id)?;
        let path = vault.absolute_evidence_path(&record);
        let bytes = std::fs::read(&path).map_err(AptirError::Io)?;
        let parsed = crate::layers::evidence::try_parse_sample(&bytes, &record.title)
            .ok_or_else(|| AptirError::Parse(format!("unable to parse sample: {evidence_id}")))?;
        let output = layers::vulnerability::VulnerabilityLayer::run(vault, None, &[(evidence_id.to_string(), parsed)]);
        let data = serde_json::json!({
            "vulnerability_count": output.vulnerabilities.len(),
            "finding_count": output.findings.len(),
            "vulnerabilities": output.vulnerabilities.iter().map(|v| {
                serde_json::json!({
                    "type": v.vulnerability_type,
                    "component": v.affected_component,
                    "trigger": v.trigger_condition,
                    "cve": v.suspected_cve,
                    "root_cause": v.root_cause,
                })
            }).collect::<Vec<_>>(),
            "findings": output.findings.iter().map(|f| {
                serde_json::json!({
                    "finding_id": f.finding_id,
                    "severity": f.severity,
                    "title": f.title,
                    "description": f.description,
                })
            }).collect::<Vec<_>>(),
        });
        Ok(ToolResult::new(data))
    }
}

// ============================================================================
// Tool: correlate.build_graph
// ============================================================================

pub struct CorrelateBuildGraphTool;

impl super::tool_registry::AgentTool for CorrelateBuildGraphTool {
    fn name(&self) -> &'static str {
        "correlate_build_graph"
    }
    fn description(&self) -> &'static str {
        "Build a correlation graph for the current case: link findings, evidence, techniques, and behavior events into a unified attack chain."
    }
    fn parameters_schema(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {}
        })
    }
    fn requires_confirmation(&self) -> bool {
        false
    }
    fn execute(&self, vault: &CaseVault, _args: &serde_json::Value) -> Result<ToolResult, AptirError> {
        let count = crate::correlate::run(vault)?;
        let records = vault.read_correlations().unwrap_or_default();
        let data = serde_json::json!({
            "new_correlations": count,
            "total_correlations": records.len(),
            "records": records.iter().take(30).map(|r| {
                serde_json::json!({
                    "id": r.correlation_id,
                    "type": r.correlation_type,
                    "key": r.key,
                    "confidence": r.confidence,
                    "description": r.description,
                    "linked_evidence": r.linked_evidence,
                    "linked_findings": r.linked_findings,
                    "linked_samples": r.linked_samples,
                })
            }).collect::<Vec<_>>(),
        });
        Ok(ToolResult::new(data))
    }
}

// ============================================================================
// Tool: hunt.run_rules
// ============================================================================

pub struct HuntRunRulesTool;

impl super::tool_registry::AgentTool for HuntRunRulesTool {
    fn name(&self) -> &'static str {
        "hunt_run_rules"
    }
    fn description(&self) -> &'static str {
        "Run embedded hunt rules (IOC matching, behavior signatures, exploit chain detection) against all evidence in the case."
    }
    fn parameters_schema(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {}
        })
    }
    fn requires_confirmation(&self) -> bool {
        false
    }
    fn execute(&self, vault: &CaseVault, _args: &serde_json::Value) -> Result<ToolResult, AptirError> {
        let count = crate::hunt::run(vault)?;
        let findings = vault.read_findings().unwrap_or_default();
        let data = serde_json::json!({
            "new_findings": count,
            "total_findings": findings.len(),
            "findings": findings.iter().take(30).map(|f| {
                serde_json::json!({
                    "finding_id": f.finding_id,
                    "severity": f.severity,
                    "title": f.title,
                    "description": f.description,
                    "technique": f.technique,
                    "evidence_refs": f.evidence_refs,
                })
            }).collect::<Vec<_>>(),
        });
        Ok(ToolResult::new(data))
    }
}

// ============================================================================
// Tool: timeline.query
// ============================================================================

pub struct TimelineQueryTool;

impl super::tool_registry::AgentTool for TimelineQueryTool {
    fn name(&self) -> &'static str {
        "timeline_query"
    }
    fn description(&self) -> &'static str {
        "Query the case timeline by time range or keyword. Returns events sorted chronologically."
    }
    fn parameters_schema(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "start": {"type": "integer", "description": "Start timestamp (Unix seconds, inclusive)"},
                "end": {"type": "integer", "description": "End timestamp (Unix seconds, inclusive)"},
                "keyword": {"type": "string", "description": "Filter events containing this keyword in title or type"},
                "limit": {"type": "integer", "description": "Max events to return", "default": 50}
            }
        })
    }
    fn requires_confirmation(&self) -> bool {
        false
    }
    fn execute(&self, vault: &CaseVault, args: &serde_json::Value) -> Result<ToolResult, AptirError> {
        crate::timeline::build(vault)?;
        let path = vault.normalized_dir().join("timeline.jsonl");
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let start = args.get("start").and_then(|v| v.as_u64()).unwrap_or(0);
        let end = args.get("end").and_then(|v| v.as_u64()).unwrap_or(u64::MAX);
        let keyword = args.get("keyword").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
        let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;

        let mut events: Vec<crate::core::TimelineEvent> = text.lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .filter(|e: &crate::core::TimelineEvent| {
                let ts_match = if start == 0 && end == u64::MAX {
                    true
                } else {
                    e.timestamp == 0 || (e.timestamp >= start && e.timestamp <= end)
                };
                let kw_match = keyword.is_empty()
                    || e.title.to_ascii_lowercase().contains(&keyword)
                    || e.event_type.to_ascii_lowercase().contains(&keyword);
                ts_match && kw_match
            })
            .collect();

        events.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
        events.truncate(limit);

        let data = serde_json::json!({
            "count": events.len(),
            "events": events.iter().map(|e| {
                serde_json::json!({
                    "event_id": e.event_id,
                    "timestamp": e.timestamp,
                    "event_type": e.event_type,
                    "title": e.title,
                    "evidence_refs": e.evidence_refs,
                    "confidence": e.confidence,
                })
            }).collect::<Vec<_>>(),
        });
        Ok(ToolResult::new(data))
    }
}

// ============================================================================
// Tool: sandbox.submit_sample — 16th tool
// ============================================================================

pub struct SandboxSubmitTool;

impl crate::agents::tool_registry::AgentTool for SandboxSubmitTool {
    fn name(&self) -> &str { "sandbox_submit_sample" }
    fn description(&self) -> &str {
        "Submit a sample to a sandbox (CAPE or Hybrid Analysis) for dynamic behavioral analysis. Returns process tree, API calls, network connections, and DNS queries observed during execution."
    }
    fn parameters_schema(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "evidence_id": {"type": "string", "description": "Evidence record ID to submit (e.g., EVID-000001)"}
            },
            "required": ["evidence_id"]
        })
    }
    fn requires_confirmation(&self) -> bool { true } // Requires confirmation — runs sample

    fn execute(&self, vault: &crate::vault::CaseVault, args: &serde_json::Value) -> Result<crate::agents::types::ToolResult, crate::core::AptirError> {
        let evidence_id = args["evidence_id"].as_str()
            .ok_or_else(|| crate::core::AptirError::usage("evidence_id required"))?;
        let manifest = vault.read_manifest();
        let record = manifest.iter().find(|r| r.evidence_id == evidence_id)
            .ok_or_else(|| crate::core::AptirError::usage(format!("evidence {evidence_id} not found")))?;
        let sample_path = vault.absolute_evidence_path(record);
        let bytes = std::fs::read(&sample_path)?;

        let config = crate::skills::sandbox::SandboxConfig::from_env();
        if !config.any_enabled() {
            return Err(crate::core::AptirError::usage(
                "No sandbox configured. Set APTIR_CAPE_URL/CAPE_API_KEY or APTIR_HA_API_KEY"
            ));
        }

        let file_name = &record.title;
        let events = if config.cape_api_key.is_some() {
            let client = crate::skills::sandbox::CapeClient::new(config.clone());
            client.submit_and_wait(file_name, &bytes)?
        } else {
            let client = crate::skills::sandbox::HybridAnalysisClient::new(config.clone());
            client.submit_and_wait(file_name, &bytes)?
        };

        let data = serde_json::json!({
            "sandbox": if config.cape_api_key.is_some() { "cape" } else { "ha" },
            "events_count": events.len(),
            "events": events.iter().map(|e| serde_json::json!({
                "type": e.event_type,
                "process": e.process.image,
                "pid": e.process.pid,
                "details": e.details,
            })).collect::<Vec<_>>(),
        });
        Ok(crate::agents::types::ToolResult::new(data))
    }
}
