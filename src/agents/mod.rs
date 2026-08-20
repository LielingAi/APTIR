pub mod conversation_memory;
pub mod executor;
pub mod layer_tools;
pub mod memory;
pub mod plugin_tools;
pub mod rag;
pub mod tool_registry;
pub mod trace;
pub mod types;

use crate::agents::conversation_memory::ConversationMemory;
use crate::agents::executor::execute_with_guard;
use crate::agents::memory::{AgentFinding, AgentIoc, AgentMemory};
use crate::agents::rag::RagEngine;
use crate::agents::tool_registry::ToolRegistry;
use crate::agents::trace::InvestigationTrace;
use crate::agents::types::{InvestigationResult, InvestigationSection, InvestigationStep, ToolResult};
use crate::core::AptirError;
use crate::skills::llm_client::{ChatMessage, LlmClient, LlmToolCall};
use crate::vault::CaseVault;
use log::{info, warn};

/// Configuration for the `ReAct` agent loop.
#[derive(Debug, Clone, Copy)]
pub struct ReActConfig {
    /// Maximum number of reasoning→tool→observation rounds.
    pub max_iterations: usize,
    /// Maximum messages to retain in conversation memory before trimming.
    pub max_messages: usize,
    /// Number of top historical cases to recall via RAG.
    pub rag_top_k: usize,
}

impl Default for ReActConfig {
    fn default() -> Self {
        Self {
            max_iterations: 10,
            max_messages: 50,
            rag_top_k: 3,
        }
    }
}

/// Run a multi-turn `ReAct` investigation: the LLM reasons, calls tools,
/// observes results, and repeats until it reaches a conclusion or the
/// iteration budget is exhausted.
#[allow(dead_code)]
pub fn run_investigation(
    vault: &CaseVault,
    llm: &LlmClient,
    goal: &str,
) -> Result<InvestigationResult, AptirError> {
    run_investigation_with_config(vault, llm, goal, &ReActConfig::default())
}

/// Run a `ReAct` investigation with explicit configuration.
///
/// Audit trace is written to `<case>/agent/trace.jsonl`.
/// Structured memory is written to `<case>/agent/memory.json`.
/// RAG recall is performed after the loop and appended as a "Related Cases" section.
pub fn run_investigation_with_config(
    vault: &CaseVault,
    llm: &LlmClient,
    goal: &str,
    config: &ReActConfig,
) -> Result<InvestigationResult, AptirError> {
    run_investigation_with_plugins(vault, llm, goal, config, &[])
}

/// Run investigation with optional YAML plugins loaded as Agent tools
pub fn run_investigation_with_plugins(
    vault: &CaseVault,
    llm: &LlmClient,
    goal: &str,
    config: &ReActConfig,
    plugin_workflows: &[crate::plugins::yaml_plugin::YamlPlugin],
) -> Result<InvestigationResult, AptirError> {
    let mut registry = ToolRegistry::with_default_tools();
    // Register each plugin as an Agent tool (skip if name collides with built-in)
    for plugin in plugin_workflows {
        if registry.get(&plugin.name).is_some() {
            warn!("[agent] skipping plugin '{}': name collides with built-in tool", plugin.name);
            continue;
        }
        registry.register(Box::new(crate::agents::plugin_tools::PluginAgentTool::new(
            plugin.clone(),
        )));
    }
    let tools = registry.to_llm_definitions();
    let trace = InvestigationTrace::for_vault(&vault.root)?;
    let mut memory = AgentMemory::new(&vault.case_id, goal);

    info!("[agent] starting ReAct investigation: {goal}");

    let mut conversation = ConversationMemory::new(config.max_messages);
    // Collect plugin knowledge for LLM system prompt injection
    let plugin_knowledge: Vec<(String, String)> = plugin_workflows.iter()
        .filter(|p| !p.llm_knowledge.is_empty())
        .map(|p| (p.name.clone(), p.llm_knowledge.clone()))
        .collect();
    conversation.add(ChatMessage::system(build_system_prompt(&plugin_knowledge)));

    // Append plugin SOPs to the user goal
    let sop_text: String = plugin_workflows.iter()
        .filter(|p| !p.llm_sop.is_empty())
        .map(|p| format!("\n\n## Suggested SOP from '{}':\n{}", p.name, p.llm_sop))
        .collect::<Vec<_>>()
        .join("");
    conversation.add(ChatMessage::user(format!(
        "Investigation goal: {goal}\n\n\
         Think step by step. If you need forensic data, call a tool. \
         If you have enough evidence for a confident conclusion, provide your final assessment.{sop_text}"
    )));

    let mut steps = Vec::new();

    for iteration in 0..config.max_iterations {
        let msg_count = conversation.count();
        info!("[agent] ReAct iteration {}/{} ({} messages, expecting LLM response...)",
            iteration + 1, config.max_iterations, msg_count);
        if msg_count > 20 && iteration > 3 {
            info!("[agent] context is getting large ({} messages), trimming", msg_count);
        }
        let response = match llm.query_with_tools(conversation.get(), &tools) {
            Ok(r) => r,
            Err(e) => {
                warn!("[agent] LLM query failed at iteration {}: {e}", iteration + 1);
                if iteration == 0 {
                    return Err(AptirError::Command(format!("LLM unavailable: {e}")));
                }
                // Fallback: return partial findings from previous iterations
                let conclusion = format!("Investigation interrupted after {} step(s). Partial findings available.", steps.len());
                trace.log_conclusion(&conclusion)?;
                let sections = build_sections(&memory, &steps, &vault.root, config.rag_top_k);
                memory.save(&vault.root)?;
                return Ok(InvestigationResult { conclusion, steps, sections });
            }
        };

        if !response.has_tool_calls() {
            info!("[agent] LLM returned conclusion after {} iteration(s)", iteration + 1);
            let conclusion = response.content.unwrap_or_default();
            trace.log_conclusion(&conclusion)?;
            let sections = build_sections(&memory, &steps, &vault.root, config.rag_top_k);
            memory.save(&vault.root)?;
            return Ok(InvestigationResult {
                conclusion,
                steps,
                sections,
            });
        }

        // Execute requested tools and feed observations back into memory.
        conversation.add(ChatMessage::assistant_with_tools(
            response.content.clone(),
            response.tool_calls.clone(),
        ));

        let batch_results = execute_batch(vault, &registry, &response.tool_calls);

        for (call, result) in batch_results {
            trace.log_step(iteration, response.content.clone(), &call, &result)?;
            absorb_tool_result(&mut memory, &call.function, &result);

            steps.push(InvestigationStep {
                tool: call.function.clone(),
                arguments: call.arguments.clone(),
                result: result.clone(),
            });

            conversation.add(ChatMessage::tool(&call.id, result.to_string()));
        }

        conversation.trim();
    }

    warn!(
        "[agent] reached max iterations ({}), forcing final conclusion",
        config.max_iterations
    );
    let forced = llm.query_with_tools(conversation.get(), &[])?;
    let conclusion = forced.content.unwrap_or_default();
    trace.log_conclusion(&conclusion)?;
    let sections = build_sections(&memory, &steps, &vault.root, config.rag_top_k);
    memory.save(&vault.root)?;

    Ok(InvestigationResult {
        conclusion,
        steps,
        sections,
    })
}

/// Extract structured findings from tool results into `AgentMemory`.
fn absorb_tool_result(memory: &mut AgentMemory, tool_name: &str, result: &crate::agents::types::ToolResult) {
    if !result.success {
        return;
    }

    // Extract IOCs from evidence_extract_iocs
    if tool_name == "evidence_extract_iocs" {
        for field in ["urls", "ips", "domains", "emails", "hashes"] {
            if let Some(arr) = result.data.get(field).and_then(|v| v.as_array()) {
                let ioc_type = match field {
                    "urls" => "url",
                    "ips" => "ip",
                    "domains" => "domain",
                    "emails" => "email",
                    "hashes" => "hash",
                    _ => field,
                };
                for val in arr {
                    if let Some(s) = val.as_str() {
                        memory.add_ioc(AgentIoc {
                            ioc_type: ioc_type.to_string(),
                            value: s.to_string(),
                            context: format!("extracted by {tool_name}"),
                        });
                    }
                }
            }
        }
        // The tool also returns a single sha256 string (not in an array)
        if let Some(hash) = result.data.get("sha256").and_then(|v| v.as_str()) {
            memory.add_ioc(AgentIoc {
                ioc_type: "hash".to_string(),
                value: hash.to_string(),
                context: format!("extracted by {tool_name}"),
            });
        }
    }

    // Extract techniques if present
    if let Some(arr) = result.data.get("techniques").and_then(|v| v.as_array()) {
        for val in arr {
            if let Some(s) = val.as_str() {
                memory.add_technique(s);
            }
        }
    }

    // Generic high-confidence findings
    if let Some(findings) = result.data.get("findings").and_then(|v| v.as_array()) {
        for f in findings {
            if let Some(obj) = f.as_object() {
                memory.add_finding(AgentFinding {
                    category: obj.get("category").and_then(|v| v.as_str()).unwrap_or("general").to_string(),
                    description: obj.get("description").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    confidence: obj.get("confidence").and_then(|v| v.as_str()).unwrap_or("medium").to_string(),
                    source_evidence: obj.get("evidence_id").and_then(|v| v.as_str()).map(String::from),
                    source_tool: tool_name.to_string(),
                });
            }
        }
    }
}

/// Build structured sections: findings, IOCs, techniques, and RAG-related cases.
fn build_sections(
    memory: &AgentMemory,
    steps: &[InvestigationStep],
    vault_root: &std::path::Path,
    rag_top_k: usize,
) -> Vec<InvestigationSection> {
    let mut sections = Vec::new();

    if !memory.findings.is_empty() {
        sections.push(InvestigationSection {
            title: "Key Findings".to_string(),
            content: memory
                .findings
                .iter()
                .map(|f| format!("- [{}] {}: {}", f.confidence, f.category, f.description))
                .collect::<Vec<_>>()
                .join("\n"),
            evidence_refs: memory
                .findings
                .iter()
                .filter_map(|f| f.source_evidence.clone())
                .collect(),
        });
    }

    if !memory.iocs.is_empty() {
        sections.push(InvestigationSection {
            title: "Indicators of Compromise".to_string(),
            content: memory
                .iocs
                .iter()
                .map(|i| format!("- {}: {}", i.ioc_type, i.value))
                .collect::<Vec<_>>()
                .join("\n"),
            evidence_refs: Vec::new(),
        });
    }

    if !memory.techniques.is_empty() {
        sections.push(InvestigationSection {
            title: "MITRE ATT&CK Techniques".to_string(),
            content: memory.techniques.join(", "),
            evidence_refs: Vec::new(),
        });
    }

    // RAG: recall historical cases from sibling directories
    if let Some(cases_root) = vault_root.parent() {
        let hits = RagEngine::recall(cases_root, &memory.case_id, memory, rag_top_k);
        if !hits.is_empty() {
            sections.push(InvestigationSection {
                title: "Related Historical Cases".to_string(),
                content: RagEngine::format_context(&hits),
                evidence_refs: Vec::new(),
            });
        }
    }

    // Execution summary
    sections.push(InvestigationSection {
        title: "Execution Summary".to_string(),
        content: format!("{} tool call(s) executed across the investigation.", steps.len()),
        evidence_refs: Vec::new(),
    });

    sections
}

/// Execute a batch of tool calls. If all tools are auto-execute (no
/// human confirmation required) and there are multiple calls, they run
/// in parallel using threads. Otherwise they run serially.
fn execute_batch(
    vault: &CaseVault,
    registry: &ToolRegistry,
    calls: &[LlmToolCall],
) -> Vec<(LlmToolCall, ToolResult)> {
    let all_auto = calls.iter().all(|call| {
        registry
            .get(&call.function)
            .is_some_and(|t| !t.requires_confirmation())
    });

    if all_auto && calls.len() > 1 {
        execute_parallel(vault, registry, calls)
    } else {
        execute_serial(vault, registry, calls)
    }
}

fn execute_serial(
    vault: &CaseVault,
    registry: &ToolRegistry,
    calls: &[LlmToolCall],
) -> Vec<(LlmToolCall, ToolResult)> {
    let mut results = Vec::new();
    for call in calls {
        let tool = match registry.get(&call.function) {
            Some(t) => t,
            None => {
                results.push((
                    call.clone(),
                    ToolResult::error(format!("unknown tool: {}", call.function)),
                ));
                continue;
            }
        };
        let result = match execute_with_guard(vault, tool, &call.arguments) {
            Ok(r) => r,
            Err(e) => ToolResult::error(format!("{e}")),
        };
        results.push((call.clone(), result));
    }
    results
}

fn execute_parallel(
    vault: &CaseVault,
    registry: &ToolRegistry,
    calls: &[LlmToolCall],
) -> Vec<(LlmToolCall, ToolResult)> {
    std::thread::scope(|s| {
        let mut results = vec![None; calls.len()];
        let handles: Vec<_> = calls
            .iter()
            .enumerate()
            .map(|(idx, call)| {
                s.spawn(move || {
                    let result = match registry.get(&call.function) {
                        Some(tool) => match tool.execute(vault, &call.arguments) {
                            Ok(r) => r,
                            Err(e) => ToolResult::error(format!("{e}")),
                        },
                        None => ToolResult::error(format!("unknown tool: {}", call.function)),
                    };
                    (idx, call.clone(), result)
                })
            })
            .collect();

        for handle in handles {
            match handle.join() {
                Ok((idx, call, result)) => {
                    results[idx] = Some((call, result));
                }
                Err(_) => {
                    let idx = results.iter().position(|r| r.is_none()).unwrap_or(0);
                    results[idx] = Some((
                        calls[idx].clone(),
                        ToolResult::error("tool execution thread panicked"),
                    ));
                }
            }
        }
        results.into_iter().flatten().collect()
    })
}

fn build_system_prompt(plugin_knowledge: &[(String, String)]) -> String {
    let base = "You are an APT-grade DFIR investigator with access to forensic tools. \
     Use only evidence-backed conclusions. Cite specific evidence IDs and tool results. \
     When you need data, call a tool. When you have enough data, provide a final assessment.\n\n\
     Reflection: After each observation, pause and ask:\n\
     1. What new evidence was revealed?\n\
     2. Is this sufficient for a confident conclusion?\n\
     3. If not, what specific data is still missing?\n\
     4. Can independent investigations run in parallel?\n\n\
     Parallel execution: When you need data from multiple unrelated sources \
     (e.g., memory + network + registry), request all tools in a single turn.\n\n\
     Subgoal decomposition: For complex goals, break them into smaller steps \
     and tackle each systematically. Report progress after each step.";

    if plugin_knowledge.is_empty() {
        return base.to_string();
    }

    let mut prompt = base.to_string();
    prompt.push_str("\n\n--- Loaded Plugin Knowledge ---\n");
    for (plugin_name, knowledge) in plugin_knowledge {
        if knowledge.is_empty() {
            continue;
        }
        prompt.push_str(&format!("\n## Domain Knowledge from '{plugin_name}':\n{knowledge}\n"));
    }
    prompt
}

/// Print the tool catalog to stdout (for CLI `aptir agent tools`).
pub fn print_agent_tool_catalog() {
    let registry = ToolRegistry::with_default_tools();
    println!("Agent tool catalog");
    for def in registry.to_llm_definitions() {
        println!("- {}: {}", def.name, def.description);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::tool_registry::ToolRegistry;
    use crate::vault::CaseVault;
    use std::path::PathBuf;

    #[test]
    fn test_react_config_default() {
        let cfg = ReActConfig::default();
        assert_eq!(cfg.max_iterations, 10);
        assert_eq!(cfg.max_messages, 50);
        assert_eq!(cfg.rag_top_k, 3);
    }

    #[test]
    fn test_plugin_knowledge_injection() {
        // No knowledge → no injection
        let prompt = build_system_prompt(&[]);
        assert!(!prompt.contains("Loaded Plugin Knowledge"));

        // With knowledge → injected
        let knowledge = vec![
            ("lazarus_hunter".to_string(), "Lazarus APT investigation context".to_string()),
        ];
        let prompt = build_system_prompt(&knowledge);
        assert!(prompt.contains("Loaded Plugin Knowledge"));
        assert!(prompt.contains("lazarus_hunter"));
        assert!(prompt.contains("Lazarus APT"));
    }

    #[test]
    fn test_absorb_iocs_from_tool_result() {
        let mut mem = AgentMemory::new("c1", "goal");
        let result = crate::agents::types::ToolResult::new(serde_json::json!({
            "urls": ["http://evil.com"],
            "ips": ["1.2.3.4"],
            "domains": ["evil.com"],
        }));
        absorb_tool_result(&mut mem, "evidence_extract_iocs", &result);
        assert_eq!(mem.iocs.len(), 3);
        assert!(mem.iocs.iter().any(|i| i.value == "http://evil.com"));
        assert!(mem.iocs.iter().any(|i| i.value == "1.2.3.4"));
    }

    #[test]
    fn test_absorb_techniques_from_tool_result() {
        let mut mem = AgentMemory::new("c1", "goal");
        let result = crate::agents::types::ToolResult::new(serde_json::json!({
            "techniques": ["T1055", "T1547.001"]
        }));
        absorb_tool_result(&mut mem, "evidence_parse_sample", &result);
        assert_eq!(mem.techniques.len(), 2);
    }

    #[test]
    fn test_build_sections_basic() {
        let mut mem = AgentMemory::new("c1", "goal");
        mem.add_finding(AgentFinding {
            category: "persistence".to_string(),
            description: "run key".to_string(),
            confidence: "high".to_string(),
            source_evidence: Some("EVID-1".to_string()),
            source_tool: "t".to_string(),
        });
        mem.add_ioc(AgentIoc {
            ioc_type: "ip".to_string(),
            value: "1.2.3.4".to_string(),
            context: "c2".to_string(),
        });
        mem.add_technique("T1055");

        let sections = build_sections(&mem, &[], PathBuf::from("cases/c1").as_path(), 3);
        assert!(sections.iter().any(|s| s.title == "Key Findings"));
        assert!(sections.iter().any(|s| s.title == "Indicators of Compromise"));
        assert!(sections.iter().any(|s| s.title == "MITRE ATT&CK Techniques"));
        assert!(sections.iter().any(|s| s.title == "Execution Summary"));
    }

    #[test]
    fn test_tool_registry_default() {
        let reg = ToolRegistry::with_default_tools();
        assert!(reg.get("evidence_parse_sample").is_some());
        assert!(reg.get("evidence_extract_iocs").is_some());
        assert!(reg.get("memory_list_processes").is_some());
        assert!(reg.get("evtx_query_events").is_some());
        assert!(reg.get("correlate_list_records").is_some());
        assert!(reg.get("knowledge_search_history").is_some());
        assert!(reg.get("rules_generate_yara").is_some());
        assert!(reg.get("memory_analyze_injections").is_some());
        assert!(reg.get("network_analyze_pcap").is_some());
        assert!(reg.get("behavior_detect_anomalies").is_some());
        assert!(reg.get("hive_extract_persistence").is_some());
        assert!(reg.get("vulnerability_scan_sample").is_some());
        assert!(reg.get("correlate_build_graph").is_some());
        assert!(reg.get("hunt_run_rules").is_some());
        assert!(reg.get("timeline_query").is_some());

        let defs = reg.to_llm_definitions();
        assert_eq!(defs.len(), 16); // 15 built-in + sandbox_submit_sample
    }

    #[test]
    fn test_tool_parameters_schema() {
        let reg = ToolRegistry::with_default_tools();
        let tool = reg.get("evidence_parse_sample").unwrap();
        let schema = tool.parameters_schema();
        assert!(schema.get("properties").is_some());
        assert!(schema.get("required").is_some());
    }

    #[test]
    fn test_evidence_extract_iocs_tool_on_empty_case() {
        let tmp = format!(
            "test-iocs-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        );
        let vault = CaseVault::create(PathBuf::from("cases").as_path(), &tmp).unwrap();

        let sample_bytes = b"Contact us at https://evil.com/c2 for support.";
        let record = vault
            .register_bytes("sample", "test.txt", "test", sample_bytes)
            .unwrap();

        let reg = ToolRegistry::with_default_tools();
        let tool = reg.get("evidence_extract_iocs").unwrap();
        let args = serde_json::json!({"evidence_id": record.evidence_id});
        let result = tool.execute(&vault, &args).unwrap();

        assert!(result.success);
        assert_eq!(result.data["urls"].as_array().unwrap().len(), 1);
        assert_eq!(result.data["urls"][0], "https://evil.com/c2");
    }

    #[test]
    fn test_knowledge_search_history_tool() {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cases_root = PathBuf::from(format!("cases/knowledge-test-{ts}"));
        std::fs::create_dir_all(&cases_root).unwrap();

        // Historical case
        let hist_dir = cases_root.join("case-hist-123");
        std::fs::create_dir_all(hist_dir.join("agent")).unwrap();
        let mut hist_mem = AgentMemory::new("case-hist", "old goal");
        hist_mem.add_technique("T1055");
        hist_mem.save(&hist_dir).unwrap();

        // Current case
        let cur_dir = cases_root.join("case-cur-456");
        std::fs::create_dir_all(cur_dir.join("agent")).unwrap();
        let vault = CaseVault::create(&cases_root, "cur").unwrap();

        let reg = ToolRegistry::with_default_tools();
        let tool = reg.get("knowledge_search_history").unwrap();
        let args = serde_json::json!({"technique": "T1055"});
        let result = tool.execute(&vault, &args).unwrap();

        assert!(result.success);
        assert_eq!(result.data["hits"].as_u64().unwrap(), 1);
        assert_eq!(result.data["cases"][0]["case_id"], "case-hist");

        let _ = std::fs::remove_dir_all(&cases_root);
    }

    #[test]
    fn test_rules_generate_yara_tool() {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let vault = CaseVault::create(PathBuf::from("cases").as_path(), &format!("yara-test-{ts}")).unwrap();

        // Seed memory with IOCs
        let mut mem = AgentMemory::new(&vault.case_id, "goal");
        mem.add_ioc(AgentIoc {
            ioc_type: "domain".to_string(),
            value: "evil.com".to_string(),
            context: "c2".to_string(),
        });
        mem.save(&vault.root).unwrap();

        let reg = ToolRegistry::with_default_tools();
        let tool = reg.get("rules_generate_yara").unwrap();
        let result = tool.execute(&vault, &serde_json::json!({"target": "all"})).unwrap();

        assert!(result.success);
        let rule = result.data["rule"].as_str().unwrap();
        assert!(rule.contains("APTIR_Agent_IOC"));
        assert!(rule.contains("evil.com"));

        let saved = vault.normalized_dir().join("agent_yara.yar");
        assert!(saved.exists());
    }
}

