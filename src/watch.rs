use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};

use crate::core::{AptirError, TimelineEvent};
use crate::layers::evidence;
use crate::pipeline;
use crate::rules::exploit_chain;
use crate::util::now_unix_secs;
use crate::vault::CaseVault;
use crate::yara;
use log::{error, info};

pub fn watch_dirs(
    vault: &CaseVault,
    paths: Option<Vec<String>>,
    duration_secs: Option<u64>,
) -> Result<usize, AptirError> {
    let target_paths = resolve_watch_paths(paths);
    if target_paths.is_empty() {
        return Err(AptirError::usage("no valid directories to watch".to_string()));
    }

    info!("    watching: {:?} for {:?}", target_paths, duration_secs.map_or_else(|| "until Ctrl+C".to_string(), |s| format!("{s}s")));

    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    let _ = ctrlc::set_handler(move || {
        r.store(false, Ordering::SeqCst);
        info!("\n    stopping watch...");
    });

    let (tx, rx) = std::sync::mpsc::channel();
    let mut watcher: RecommendedWatcher = Watcher::new(
        tx,
        Config::default().with_poll_interval(Duration::from_secs(1)),
    )
    .map_err(|e| AptirError::usage(format!("watch init failed: {e}")))?;

    for path in &target_paths {
        if Path::new(path).exists() {
            watcher
                .watch(Path::new(path), RecursiveMode::Recursive)
                .map_err(|e| AptirError::usage(format!("watch {path} failed: {e}")))?;
        }
    }

    let start = Instant::now();
    let mut events: Vec<TimelineEvent> = Vec::new();
    let mut event_count = 0usize;
    let mut new_evidence_registered = false;

    while running.load(Ordering::SeqCst) {
        if let Some(dur) = duration_secs {
            if start.elapsed().as_secs() >= dur {
                break;
            }
        }

        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(Ok(event)) => {
                let event_str = format_kind(&event);
                for path in &event.paths {
                    let path_str = path.display().to_string();
                    event_count += 1;

                    // Register as evidence if it's a file and create/modify event
                    let evidence_id = if path.is_file() && is_significant_event(event.kind) {
                        handle_file_event(vault, path, &event_str).unwrap_or_default()
                    } else {
                        String::new()
                    };

                    let mut evidence_refs = Vec::new();
                    if !evidence_id.is_empty() {
                        evidence_refs.push(evidence_id);
                        new_evidence_registered = true;
                    }

                    events.push(TimelineEvent {
                        event_id: format!("EVT-WATCH-{:06}", events.len() + 1),
                        timestamp: now_unix_secs(),
                        event_type: "watch_event".to_string(),
                        title: format!("{event_str}: {path_str}"),
                        evidence_refs,
                        confidence: "medium".to_string(),
                    });
                }
            }
            Ok(Err(e)) => {
                error!("    watch error: {e}");
            }
            Err(_) => {
                // timeout, continue loop
            }
        }
    }

    // Append timeline events
    append_timeline(vault, &events)?;

    if new_evidence_registered {
        info!("    [watch] new evidence registered — triggering unified analysis...");
        let llm = crate::skills::llm_client::LlmClient::from_env();
        match pipeline::run_unified(vault, llm.is_available().then_some(&llm)) {
            Ok(output) => {
                info!("    [watch] unified analysis complete:");
                info!("      findings: {}", output.findings.len());
                info!("      exploit chains: {}", output.exploit_chains.len());
                info!("      behavior events: {}", output.behavior_events.len());
                if let Some(ref ttp) = output.ttp_report {
                    info!("      sophistication: {} | threat: {}", ttp.sophistication, ttp.threat_level);
                }
            }
            Err(e) => {
                error!("    [watch] unified analysis failed: {e}");
            }
        }
    }

    info!("    watch events: {event_count} captured");
    info!("    timeline entries: {} added", events.len());

    Ok(event_count)
}

fn resolve_watch_paths(paths: Option<Vec<String>>) -> Vec<String> {
    if let Some(p) = paths {
        return p.into_iter().filter(|path| Path::new(path).exists()).collect();
    }

    let mut defaults = Vec::new();
    if let Ok(home) = std::env::var("USERPROFILE") {
        let downloads = PathBuf::from(&home).join("Downloads");
        if downloads.exists() {
            defaults.push(downloads.display().to_string());
        }
        let startup = PathBuf::from(&home)
            .join("AppData")
            .join("Roaming")
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        if startup.exists() {
            defaults.push(startup.display().to_string());
        }
        let temp = PathBuf::from(&home).join("AppData").join("Local").join("Temp");
        if temp.exists() {
            defaults.push(temp.display().to_string());
        }
    }
    if let Ok(tmp) = std::env::var("TEMP") {
        if Path::new(&tmp).exists() && !defaults.contains(&tmp) {
            defaults.push(tmp);
        }
    }
    defaults
}

fn handle_file_event(vault: &CaseVault, path: &Path, event_type: &str) -> Result<String, AptirError> {
    // Read file content
    let Ok(bytes) = std::fs::read(path) else { return Ok(String::new()) };

    // Skip very large files
    if bytes.len() > 50 * 1024 * 1024 {
        return Ok(String::new());
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");

    // Register as evidence
    let record = vault.register_bytes(
        "watch_file",
        &format!("watch-{event_type}-{file_name}"),
        &path.display().to_string(),
        &bytes,
    )?;

    // YARA scan if file is reasonable size
    if bytes.len() <= 10 * 1024 * 1024 {
        let case_yara = vault.root.join("yara");
        let project_yara = PathBuf::from("rules/yara");
        let rules_dir = if case_yara.exists() {
            Some(case_yara)
        } else if project_yara.exists() {
            Some(project_yara)
        } else {
            None
        };

        if let Some(dir) = rules_dir {
            if let Ok(matches) = yara::scan_file(&dir, path) {
                if !matches.is_empty() {
                    let mut findings = vault.read_findings().unwrap_or_default();
                    for m in &matches {
                        findings.push(crate::core::Finding {
                            finding_id: format!("FIND-WATCH-{:06}", findings.len() + 1),
                            severity: "high".to_string(),
                            title: format!("YARA hit on watched file: {}", m.rule_name),
                            description: format!(
                                "File: {}\nRule: {}\nNamespace: {}\nStrings: {:?}",
                                path.display(),
                                m.rule_name,
                                m.namespace,
                                m.strings
                            ),
                            evidence_refs: vec![record.evidence_id.clone()],
                            attack_stage: "execution".to_string(),
                            technique: "T1059".to_string(),
                            confidence: "high".to_string(),
                            chain_stage: None,
                            suspected_cves: Vec::new(),
                            procedure: String::new(),
                            iocs_extracted: Vec::new(),
                        });
                    }
                    let _ = vault.write_findings(&findings);
                }
            }
        }

        // Exploit chain analysis: parse sample and match against known CVE rules
        let exp_rules = exploit_chain::resolve_rules();
        if let Some(parsed) = evidence::try_parse_sample(&bytes, file_name) {
            let matches = exploit_chain::match_sample(
                &record.evidence_id,
                file_name,
                &parsed,
                &exp_rules,
            );
            if !matches.is_empty() {
                info!(
                    "    [watch] {}: {} exploit chain match(es) — {}",
                    record.evidence_id,
                    matches.len(),
                    matches.iter().map(|m| m.rule.name.clone()).collect::<Vec<_>>().join(", ")
                );
                let mut findings = vault.read_findings().unwrap_or_default();
                let new_findings = exploit_chain::matches_to_findings(
                    &record.evidence_id,
                    &matches,
                    findings.len(),
                );
                findings.extend(new_findings);
                let _ = vault.write_findings(&findings);
            }
        }
    }

    Ok(record.evidence_id)
}

fn format_kind(event: &Event) -> String {
    use notify::event::{AccessKind, CreateKind, ModifyKind, RemoveKind};
    match &event.kind {
        notify::EventKind::Create(CreateKind::File) => "file_created".to_string(),
        notify::EventKind::Create(CreateKind::Folder) => "dir_created".to_string(),
        notify::EventKind::Create(_) => "created".to_string(),
        notify::EventKind::Modify(ModifyKind::Data(_)) => "file_modified".to_string(),
        notify::EventKind::Modify(ModifyKind::Name(_)) => "renamed".to_string(),
        notify::EventKind::Modify(_) => "modified".to_string(),
        notify::EventKind::Remove(RemoveKind::File) => "file_deleted".to_string(),
        notify::EventKind::Remove(RemoveKind::Folder) => "dir_deleted".to_string(),
        notify::EventKind::Remove(_) => "deleted".to_string(),
        notify::EventKind::Access(AccessKind::Close(_)) => "file_closed".to_string(),
        notify::EventKind::Access(_) => "accessed".to_string(),
        _ => "unknown".to_string(),
    }
}

fn is_significant_event(kind: notify::EventKind) -> bool {
    use notify::event::ModifyKind;
    matches!(
        kind,
        notify::EventKind::Create(_)
            | notify::EventKind::Modify(ModifyKind::Data(_) | ModifyKind::Name(_))
            | notify::EventKind::Remove(_)
    )
}

fn append_timeline(vault: &CaseVault, events: &[TimelineEvent]) -> Result<(), AptirError> {
    let mut existing = read_timeline(vault).unwrap_or_default();
    existing.extend_from_slice(events);
    let mut text = String::new();
    for e in &existing {
        text.push_str(&e.to_json_line());
        text.push('\n');
    }
    std::fs::write(vault.normalized_dir().join("timeline.jsonl"), text)?;
    Ok(())
}

fn read_timeline(vault: &CaseVault) -> Result<Vec<TimelineEvent>, AptirError> {
    let path = vault.normalized_dir().join("timeline.jsonl");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(path)?;
    Ok(text
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect())
}
