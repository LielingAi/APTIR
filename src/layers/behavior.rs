use std::collections::{HashMap, HashSet};

use crate::core::{
    AptirError, BehaviorEvent, BehaviorType, Finding, ProcessInfo, StaticTtp,
};
use crate::rules::behavior_chain;
use crate::skills::llm_client::LlmClient;
use crate::vault::CaseVault;
use log::{error, info, warn};
use std::fmt::Write;
use sysinfo::{ProcessRefreshKind, RefreshKind, System};

pub struct BehaviorLayer;

pub struct BehaviorLayerOutput {
    pub events: Vec<BehaviorEvent>,
    pub findings: Vec<Finding>,
}

impl BehaviorLayer {
    pub fn run(
        vault: &CaseVault,
        llm: Option<&LlmClient>,
        samples: &[(String, crate::core::ParsedSample)],
    ) -> Result<BehaviorLayerOutput, AptirError> {
        let mut events = Vec::new();

        // Try to import external behavior logs
        let behavior_dir = vault.root.join("behavior");
        let procmon_csv = behavior_dir.join("procmon.csv");
        if procmon_csv.exists() {
            info!("    behavior: importing procmon.csv ...");
            match import_procmon_csv(&procmon_csv) {
                Ok(imported) => {
                    info!("    behavior: {} process event(s) imported", imported.len());
                    events.extend(imported);
                }
                Err(e) => {
                    error!("    behavior: procmon import failed: {e}");
                }
            }
        }

        // Also try JSONL behavior events
        let behavior_jsonl = behavior_dir.join("events.jsonl");
        if behavior_jsonl.exists() {
            info!("    behavior: importing events.jsonl ...");
            match import_behavior_jsonl(&behavior_jsonl) {
                Ok(imported) => {
                    info!("    behavior: {} event(s) imported", imported.len());
                    events.extend(imported);
                }
                Err(e) => {
                    error!("    behavior: jsonl import failed: {e}");
                }
            }
        }

        // Lightweight automatic sandbox execution for suspicious samples
        if !samples.is_empty() {
            for (evidence_id, _parsed) in samples {
                let sample_path = vault.root.join("evidence").join(evidence_id);
                if sample_path.exists() {
                    let exec_events = execute_sample_and_monitor(&sample_path, evidence_id);
                    events.extend(exec_events);
                }
            }
        }

        // Try cloud sandbox if no behavior events yet and auto-submit is enabled
        if events.is_empty() && !samples.is_empty() {
            let sandbox_config = crate::skills::sandbox::SandboxConfig::from_env();
            if sandbox_config.any_enabled() {
                info!("[behavior] No local behavior logs found, attempting cloud sandbox submission...");
                let manifest = vault.read_manifest();
                for (evidence_id, _parsed) in samples {
                    if let Some(record) = manifest.iter().find(|r| r.evidence_id == *evidence_id) {
                        let sample_path = vault.absolute_evidence_path(record);
                        if let Ok(bytes) = std::fs::read(&sample_path) {
                            // Try Cape first
                            if sandbox_config.cape_api_key.is_some() {
                                let client = crate::skills::sandbox::CapeClient::new(sandbox_config.clone());
                                match client.submit_and_wait("sample", &bytes) {
                                    Ok(sandbox_events) => {
                                        info!("    cape: {} behavior events from sandbox", sandbox_events.len());
                                        events.extend(sandbox_events);
                                    }
                                    Err(e) => warn!("    cape submission failed: {e}"),
                                }
                            }
                            // Then Hybrid Analysis if Cape produced nothing
                            if events.is_empty() && sandbox_config.ha_api_key.is_some() {
                                let client = crate::skills::sandbox::HybridAnalysisClient::new(sandbox_config.clone());
                                match client.submit_and_wait("sample", &bytes) {
                                    Ok(sandbox_events) => {
                                        info!("    ha: {} behavior events from sandbox", sandbox_events.len());
                                        events.extend(sandbox_events);
                                    }
                                    Err(e) => warn!("    ha submission failed: {e}"),
                                }
                            }
                        }
                    }
                }
            }
        }

        // Run behavior chain rule matching
        let rules = behavior_chain::resolve_rules();
        info!("    behavior chain rules: {} loaded", rules.len());

        let mut findings = Vec::new();
        if !events.is_empty() {
            let matches = behavior_chain::match_behavior_chains(&events, &rules);
            if !matches.is_empty() {
                info!(
                    "    behavior: {} exploit chain match(es)",
                    matches.len()
                );
                let new_findings = behavior_chain::matches_to_findings(&matches, 0);
                findings.extend(new_findings);
            }
        }

        // Deterministic TTP mapping before LLM
        for event in &mut events {
            if let Some(ttp) = map_behavior_to_ttp_deterministic(event) {
                event.static_ttps.push(ttp.clone());
                event.llm_technique = Some(format!("{} | {}", ttp.technique_id, ttp.technique_name));
            }
        }

        // LLM enhancement: map behavior events to MITRE ATT&CK techniques
        if let Some(client) = llm {
            let prompt = build_behavior_llm_prompt(&events);
            match client.query(&prompt) {
                Ok(response) => {
                    apply_llm_techniques(&mut events, &response);
                }
                Err(e) => {
                    warn!("    [behavior] LLM warning: {e}");
                }
            }
        }

        // Persist behavior events
        if !events.is_empty() {
            persist_behavior_events(vault, &events)?;
        }

        Ok(BehaviorLayerOutput { events, findings })
    }
}

fn map_behavior_to_ttp_deterministic(event: &BehaviorEvent) -> Option<StaticTtp> {
    match event.event_type {
        BehaviorType::ProcessCreated if event.process.image.to_ascii_lowercase().contains("powershell") =>
            Some(StaticTtp { technique_id: "T1059.001".to_string(), technique_name: "PowerShell".to_string(), tactic: "execution".to_string(), source: "behavior".to_string() }),
        BehaviorType::ProcessCreated if event.process.image.to_ascii_lowercase().contains("cmd") =>
            Some(StaticTtp { technique_id: "T1059.003".to_string(), technique_name: "Windows Command Shell".to_string(), tactic: "execution".to_string(), source: "behavior".to_string() }),
        BehaviorType::ProcessCreated if event.process.image.to_ascii_lowercase().contains("wscript") || event.process.image.to_ascii_lowercase().contains("cscript") =>
            Some(StaticTtp { technique_id: "T1059.005".to_string(), technique_name: "Visual Basic".to_string(), tactic: "execution".to_string(), source: "behavior".to_string() }),
        BehaviorType::RegistrySet if event.details.to_string().to_ascii_lowercase().contains("run") =>
            Some(StaticTtp { technique_id: "T1547.001".to_string(), technique_name: "Registry Run Keys".to_string(), tactic: "persistence".to_string(), source: "behavior".to_string() }),
        BehaviorType::NetworkConnect =>
            Some(StaticTtp { technique_id: "T1071".to_string(), technique_name: "Application Layer Protocol".to_string(), tactic: "command-and-control".to_string(), source: "behavior".to_string() }),
        BehaviorType::DnsQuery =>
            Some(StaticTtp { technique_id: "T1071.004".to_string(), technique_name: "DNS".to_string(), tactic: "command-and-control".to_string(), source: "behavior".to_string() }),
        BehaviorType::DllLoaded if event.details.to_string().to_ascii_lowercase().contains("suspicious") =>
            Some(StaticTtp { technique_id: "T1574.001".to_string(), technique_name: "DLL Search Order Hijacking".to_string(), tactic: "persistence".to_string(), source: "behavior".to_string() }),
        _ => None,
    }
}

fn build_behavior_llm_prompt(events: &[BehaviorEvent]) -> String {
    let mut prompt = String::new();
    prompt.push_str("You are a senior threat analyst. Map the following behavior events to MITRE ATT&CK techniques.\n\n");
    prompt.push_str("Return JSON in this exact format:\n");
    prompt.push_str("{\"mappings\": [{\"event_id\": \"...\", \"technique_id\": \"Txxxx\", \"technique_name\": \"...\"}]}\n\n");
    prompt.push_str("Behavior events (top 30):\n");
    for event in events.iter().take(30) {
        writeln!(prompt, "- {} | pid={} ppid={} image={} type={:?}",
            event.event_id, event.process.pid, event.process.ppid, event.process.image, event.event_type
        ).ok();
    }
    prompt.push_str("\nReturn only valid JSON in the specified format.\n");
    prompt
}

fn apply_llm_techniques(events: &mut [BehaviorEvent], response: &str) {
    // 1. Primary: JSON parsing
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(response) {
        if let Some(arr) = val.get("mappings").and_then(|v| v.as_array()) {
            for mapping in arr {
                if let (Some(event_id), Some(technique_id), Some(technique_name)) = (
                    mapping.get("event_id").and_then(|v| v.as_str()),
                    mapping.get("technique_id").and_then(|v| v.as_str()),
                    mapping.get("technique_name").and_then(|v| v.as_str()),
                ) {
                    let technique_id = technique_id.trim();
                    if !is_valid_technique_id(technique_id) {
                        continue;
                    }
                    if let Some(event) = events.iter_mut().find(|e| e.event_id == event_id) {
                        event.llm_technique = Some(format!("{} | {}", technique_id, technique_name.trim()));
                    }
                }
            }
            return;
        }
    }

    // 2. Fallback: regex extraction
    let re = regex::Regex::new(r"Event ID:\s*(\S+)[\n\r]+Technique ID:\s*(T\d+(?:\.\d+)?)[\n\r]+Technique Name:\s*(.+?)(?:\n|$)").expect("valid regex");
    for cap in re.captures_iter(response) {
        let event_id = cap[1].trim();
        let technique_id = cap[2].trim();
        let technique_name = cap[3].trim();
        if !is_valid_technique_id(technique_id) {
            continue;
        }
        if let Some(event) = events.iter_mut().find(|e| e.event_id == event_id) {
            event.llm_technique = Some(format!("{technique_id} | {technique_name}"));
        }
    }

    // 3. Last resort: split('|') with validation
    for line in response.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() < 3 {
            continue;
        }
        let event_id = parts[0].trim();
        let technique_id = parts[1].trim();
        let technique_name = parts[2].trim();
        if event_id.is_empty() || technique_name.is_empty() || !is_valid_technique_id(technique_id) {
            continue;
        }
        if events.iter().any(|e| e.event_id == event_id) {
            if let Some(event) = events.iter_mut().find(|e| e.event_id == event_id) {
                event.llm_technique = Some(format!("{technique_id} | {technique_name}"));
            }
        }
    }
}

fn is_valid_technique_id(id: &str) -> bool {
    regex::Regex::new(r"^T\d{4}(?:\.\d{3})?$").expect("valid regex").is_match(id)
}

// ============================================================================
// Lightweight Sandbox Execution
// ============================================================================

fn execute_sample_and_monitor(path: &std::path::Path, evidence_id: &str) -> Vec<BehaviorEvent> {
    let mut events = Vec::new();

    // Safety check: only run if APTIR_AUTO_EXEC is set
    if std::env::var("APTIR_AUTO_EXEC").is_err() {
        info!("    sandbox: auto-execution skipped (set APTIR_AUTO_EXEC=1 to enable)");
        return events;
    }

    // Snapshot before execution
    let sys_before = System::new_with_specifics(
        RefreshKind::nothing().with_processes(ProcessRefreshKind::everything()),
    );
    let pids_before: HashSet<u32> = sys_before.processes().keys().map(|p| p.as_u32()).collect();

    // Execute sample based on extension
    let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    let child = match extension.as_str() {
        "exe" | "dll" | "scr" => {
            std::process::Command::new(path).spawn().ok()
        }
        "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "pdf" => {
            std::process::Command::new("cmd")
                .args(["/C", "start", "", path.to_str().unwrap_or("")])
                .spawn().ok()
        }
        _ => None
    };

    if child.is_none() {
        return events;
    }

    info!("    sandbox: sample executed, monitoring for 5 seconds...");
    std::thread::sleep(std::time::Duration::from_secs(5));

    // Snapshot after execution
    let sys_after = System::new_with_specifics(
        RefreshKind::nothing().with_processes(ProcessRefreshKind::everything()),
    );
    for (pid, process) in sys_after.processes() {
        if !pids_before.contains(&pid.as_u32()) {
            let ppid = process.parent().map_or(0, sysinfo::Pid::as_u32);
            events.push(BehaviorEvent {
                event_id: format!("BEH-EXEC-{:06}", events.len() + 1),
                timestamp_ms: events.len() as u64 * 1000,
                event_type: BehaviorType::ProcessCreated,
                process: ProcessInfo {
                    pid: pid.as_u32(),
                    ppid,
                    image: process.name().to_string_lossy().into_owned(),
                    cmdline: process
                        .cmd()
                        .join(std::ffi::OsStr::new(" "))
                        .to_string_lossy()
                        .into_owned(),
                    integrity: String::new(),
                    user: String::new(),
                },
                details: serde_json::json!({"source": "sandbox", "sample": evidence_id}),
                llm_technique: None,
                static_ttps: Vec::new(),
            });
        }
    }

    info!("    sandbox: {} new process(es) observed", events.len());
    events
}

// ============================================================================
// Procmon CSV Import
// ============================================================================

fn import_procmon_csv(path: &std::path::Path) -> Result<Vec<BehaviorEvent>, AptirError> {
    let text = std::fs::read_to_string(path)?;
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return Ok(Vec::new());
    }

    // Parse header
    let header = parse_csv_line(lines[0]);
    let op_idx = header.iter().position(|h| h == "Operation").unwrap_or(3);
    let proc_idx = header
        .iter()
        .position(|h| h == "Process Name")
        .unwrap_or(1);
    let pid_idx = header.iter().position(|h| h == "PID").unwrap_or(2);
    let path_idx = header.iter().position(|h| h == "Path").unwrap_or(4);
    let detail_idx = header.iter().position(|h| h == "Detail").unwrap_or(6);

    let mut events = Vec::new();
    let mut pid_counter: HashMap<u32, u32> = HashMap::new();

    for line in &lines[1..] {
        let cols = parse_csv_line(line);
        if cols.len() <= op_idx {
            continue;
        }

        let op = &cols[op_idx];
        if op != "Process Create" && op != "Process Start" {
            continue;
        }

        let _parent_image = extract_filename(
            cols.get(proc_idx).map_or("", std::string::String::as_str),
        );
        let parent_pid = cols
            .get(pid_idx)
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let child_path = cols.get(path_idx).cloned().unwrap_or_default();
        let child_image = extract_filename(&child_path);
        let detail = cols.get(detail_idx).cloned().unwrap_or_default();

        // Try to extract child PID from detail
        let child_pid = extract_pid_from_detail(&detail).unwrap_or_else(|| {
            // Generate a synthetic PID if not found
            let entry = pid_counter.entry(parent_pid).or_insert(100_000);
            *entry += 1;
            *entry
        });

        events.push(BehaviorEvent {
            event_id: format!("BEH-{:06}", events.len() + 1),
            timestamp_ms: events.len() as u64 * 1000,
            event_type: BehaviorType::ProcessCreated,
            process: ProcessInfo {
                pid: child_pid,
                ppid: parent_pid,
                image: child_image,
                cmdline: child_path,
                integrity: String::new(),
                user: String::new(),
            },
            details: serde_json::json!({ "detail": detail, "source": "procmon" }),
            llm_technique: None,
            static_ttps: Vec::new(),
        });
    }

    Ok(events)
}

fn parse_csv_line(line: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '"' {
            if in_quotes && i + 1 < chars.len() && chars[i + 1] == '"' {
                current.push('"');
                i += 1;
            } else {
                in_quotes = !in_quotes;
            }
        } else if ch == ',' && !in_quotes {
            result.push(current.trim().trim_matches('"').to_string());
            current.clear();
        } else {
            current.push(ch);
        }
        i += 1;
    }
    result.push(current.trim().trim_matches('"').to_string());
    result
}

fn extract_filename(path: &str) -> String {
    std::path::Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path)
        .to_string()
}

fn extract_pid_from_detail(detail: &str) -> Option<u32> {
    // Look for "PID: 1234" or "PID: 1234," in detail
    let lower = detail.to_ascii_lowercase();
    if let Some(pos) = lower.find("pid: ") {
        let rest = &detail[pos + 5..];
        let num_str: String = rest.chars().take_while(char::is_ascii_digit).collect();
        num_str.parse().ok()
    } else if let Some(pos) = lower.find("process id: ") {
        let rest = &detail[pos + 12..];
        let num_str: String = rest.chars().take_while(char::is_ascii_digit).collect();
        num_str.parse().ok()
    } else {
        None
    }
}

// ============================================================================
// JSONL Import
// ============================================================================

fn import_behavior_jsonl(path: &std::path::Path) -> Result<Vec<BehaviorEvent>, AptirError> {
    let text = std::fs::read_to_string(path)?;
    let mut events = Vec::new();
    for line in text.lines() {
        if let Ok(event) = serde_json::from_str::<BehaviorEvent>(line) {
            events.push(event);
        }
    }
    Ok(events)
}

// ============================================================================
// Persistence
// ============================================================================

fn persist_behavior_events(
    vault: &CaseVault,
    events: &[BehaviorEvent],
) -> Result<(), AptirError> {
    // JSON Lines for incremental append
    let mut text = String::new();
    for event in events {
        text.push_str(&serde_json::to_string(event)?);
        text.push('\n');
    }
    std::fs::create_dir_all(vault.root.join("behavior"))?;
    std::fs::write(vault.root.join("behavior").join("imported_events.jsonl"), text)?;

    // JSON array for report consumption
    std::fs::create_dir_all(vault.normalized_dir())?;
    std::fs::write(
        vault.normalized_dir().join("behavior_events.json"),
        serde_json::to_string_pretty(events)?,
    )?;
    Ok(())
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{BehaviorEvent, BehaviorType, ProcessInfo};

    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_ID: AtomicU64 = AtomicU64::new(0);

    fn next_test_id() -> u64 {
        TEST_ID.fetch_add(1, Ordering::SeqCst)
    }

    fn make_event(event_type: BehaviorType, image: &str, details: serde_json::Value) -> BehaviorEvent {
        BehaviorEvent {
            event_id: "evt-001".to_string(),
            timestamp_ms: 1_700_000_000,
            event_type,
            process: ProcessInfo {
                pid: 1234,
                ppid: 4,
                image: image.to_string(),
                cmdline: "test.exe".to_string(),
                integrity: String::new(),
                user: "testuser".to_string(),
            },
            details,
            llm_technique: None,
            static_ttps: Vec::new(),
        }
    }

    #[test]
    fn test_behavior_event_creation() {
        let event = make_event(BehaviorType::ProcessCreated, "cmd.exe", serde_json::json!({"pid": 1234}));
        assert_eq!(event.process.pid, 1234);
        assert_eq!(event.event_type, BehaviorType::ProcessCreated);
    }

    #[test]
    fn test_parse_csv_line() {
        let line = r#"Time of Day,"Process Name",PID,Operation,Path,Result,Detail"#;
        let cols = parse_csv_line(line);
        assert_eq!(cols.len(), 7);
        assert_eq!(cols[3], "Operation");
    }

    #[test]
    fn test_parse_csv_line_with_quotes() {
        let line = r#"a,"b,c",d"#;
        let cols = parse_csv_line(line);
        assert_eq!(cols, vec!["a", "b,c", "d"]);
    }

    #[test]
    fn test_extract_filename() {
        assert_eq!(extract_filename("C:\\Windows\\System32\\cmd.exe"), "cmd.exe");
        assert_eq!(extract_filename("cmd.exe"), "cmd.exe");
    }

    #[test]
    fn test_extract_pid_from_detail() {
        assert_eq!(extract_pid_from_detail("PID: 1234"), Some(1234));
        assert_eq!(extract_pid_from_detail("Process ID: 5678"), Some(5678));
        assert_eq!(extract_pid_from_detail("No PID here"), None);
    }

    #[test]
    fn test_is_valid_technique_id() {
        assert!(is_valid_technique_id("T1059.001"));
        assert!(is_valid_technique_id("T1234"));
        assert!(!is_valid_technique_id("T123"));
        assert!(!is_valid_technique_id("T12345"));
        assert!(!is_valid_technique_id("invalid"));
    }

    #[test]
    fn test_map_behavior_to_ttp_powershell() {
        let event = make_event(BehaviorType::ProcessCreated, "powershell.exe", serde_json::json!({}));
        let ttp = map_behavior_to_ttp_deterministic(&event);
        assert!(ttp.is_some());
        assert_eq!(ttp.unwrap().technique_id, "T1059.001");
    }

    #[test]
    fn test_map_behavior_to_ttp_cmd() {
        let event = make_event(BehaviorType::ProcessCreated, "cmd.exe", serde_json::json!({}));
        let ttp = map_behavior_to_ttp_deterministic(&event);
        assert!(ttp.is_some());
        assert_eq!(ttp.unwrap().technique_id, "T1059.003");
    }

    #[test]
    fn test_map_behavior_to_ttp_network() {
        let event = make_event(BehaviorType::NetworkConnect, "test.exe", serde_json::json!({}));
        let ttp = map_behavior_to_ttp_deterministic(&event);
        assert!(ttp.is_some());
        assert_eq!(ttp.unwrap().technique_id, "T1071");
    }

    #[test]
    fn test_build_behavior_llm_prompt() {
        let events = vec![make_event(BehaviorType::ProcessCreated, "test.exe", serde_json::json!({}))];
        let prompt = build_behavior_llm_prompt(&events);
        assert!(prompt.contains("MITRE ATT&CK"));
        assert!(prompt.contains("evt-001"));
    }

    #[test]
    fn test_apply_llm_techniques_json() {
        let mut events = vec![make_event(BehaviorType::ProcessCreated, "test.exe", serde_json::json!({}))];
        let response = r#"{"mappings": [{"event_id": "evt-001", "technique_id": "T1059.001", "technique_name": "PowerShell"}]}"#;
        apply_llm_techniques(&mut events, response);
        assert_eq!(events[0].llm_technique, Some("T1059.001 | PowerShell".to_string()));
    }

    #[test]
    fn test_apply_llm_techniques_regex() {
        let mut events = vec![make_event(BehaviorType::ProcessCreated, "test.exe", serde_json::json!({}))];
        let response = "Event ID: evt-001\nTechnique ID: T1059.003\nTechnique Name: Windows Command Shell";
        apply_llm_techniques(&mut events, response);
        assert_eq!(events[0].llm_technique, Some("T1059.003 | Windows Command Shell".to_string()));
    }

    #[test]
    fn test_apply_llm_techniques_pipe() {
        let mut events = vec![make_event(BehaviorType::ProcessCreated, "test.exe", serde_json::json!({}))];
        let response = "evt-001 | T1071 | Application Layer Protocol";
        apply_llm_techniques(&mut events, response);
        assert_eq!(events[0].llm_technique, Some("T1071 | Application Layer Protocol".to_string()));
    }

    #[test]
    fn test_import_procmon_csv() {
        let temp = std::env::temp_dir().join(format!("aptir_test_procmon_{}.csv", next_test_id()));
        {
            let mut file = std::fs::File::create(&temp).unwrap();
            std::io::Write::write_all(&mut file, b"Time of Day,\"Process Name\",PID,Operation,Path,Result,Detail\n").unwrap();
            std::io::Write::write_all(&mut file, b"1.00,explorer.exe,1000,Process Create,C:\\Windows\\System32\\cmd.exe,SUCCESS,PID: 1234\n").unwrap();
        }
        let events = import_procmon_csv(&temp).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].process.image, "cmd.exe");
        assert_eq!(events[0].process.pid, 1234);
        std::fs::remove_file(&temp).unwrap();
    }
}
