use crate::core::{
    AnalysisOutput, AptirError, Finding, TimelineEvent,
};
use crate::layers::{
    BehaviorLayer, CorrelateLayer, EvidenceLayer, HiveLayer, HuntLayer, ReasoningLayer, VulnerabilityLayer,
};
use crate::layers::memory::MemoryLayer;
use crate::layers::network::NetworkLayer;
use crate::skills::llm_client::LlmClient;
use crate::vault::CaseVault;
use log::info;

/// Unified analysis pipeline.
/// Goal: reconstruct exploit chains and capture attacker TTPs.
pub fn run_unified(vault: &CaseVault, llm: Option<&LlmClient>) -> Result<AnalysisOutput, AptirError> {
    info!("[pipeline] starting unified analysis for case: {}", vault.case_id);

    let mut output = AnalysisOutput::default();

    // --- L1: Evidence Layer (always runs) ---
    info!("[pipeline] L1 Evidence: collecting & parsing...");
    let evidence_result = EvidenceLayer::run(vault, llm);
    output.evidence = evidence_result.records;
    output.parsed_samples = evidence_result.parsed_samples;

    // --- L2: Hunt Layer (always runs) ---
    info!("[pipeline] L2 Hunt: scanning for IOCs and known TTPs...");
    let hunt_result = HuntLayer::run(vault, llm, &output.evidence, &output.parsed_samples)?;
    output.findings = hunt_result.findings;

    // --- L2.5: Vulnerability Layer (always runs) ---
    info!("[pipeline] L2.5 Vulnerability: scanning for known CVEs and exploitation artifacts...");
    let vuln_result = VulnerabilityLayer::run(vault, llm, &output.parsed_samples);
    if !vuln_result.findings.is_empty() {
        info!("    vulnerability: {} finding(s)", vuln_result.findings.len());
        output.findings.extend(vuln_result.findings);
    }
    output.vulnerabilities = vuln_result.vulnerabilities;

    // --- L3: Behavior Layer (conditional: if suspicious samples or external logs exist) ---
    if should_run_behavior(vault, &output) {
        info!("[pipeline] L3 Behavior: importing behavior logs & chain matching...");
        let behavior_result = BehaviorLayer::run(vault, llm, &output.parsed_samples)?;
        output.behavior_events = behavior_result.events;
        if !behavior_result.findings.is_empty() {
            info!("    behavior: {} new finding(s)", behavior_result.findings.len());
            output.findings.extend(behavior_result.findings);
        }
    } else {
        info!("[pipeline] L3 Behavior: skipped (no suspicious samples or behavior logs)");
    }

    // --- EVTX parsing ---
    if let Ok(evtx_events) = crate::layers::evtx::EvtxLayer::run(vault) {
        output.behavior_events.extend(evtx_events);
    }

    // --- L2.5: Network Layer (if PCAP / traffic evidence exists) ---
    if has_network_evidence(vault) {
        info!("[pipeline] L2.5 Network: parsing PCAP / traffic logs...");
        let net_result = NetworkLayer::run(vault, llm)?;
        if !net_result.flows.is_empty() {
            info!("    network: {} flows, {} DNS, {} HTTP", net_result.flows.len(), net_result.dns_queries.len(), net_result.http_requests.len());
        }
        output.network_analysis = Some(net_result);
    } else {
        info!("[pipeline] L2.5 Network: skipped (no network evidence)");
    }

    // --- L2.5: Memory Layer (if memory dump evidence exists) ---
    if has_memory_evidence(vault) {
        info!("[pipeline] L2.5 Memory: parsing memory dumps...");
        let mem_result = MemoryLayer::run(vault, llm)?;
        if !mem_result.processes.is_empty() {
            info!("    memory: {} processes, {} suspicious regions", mem_result.processes.len(), mem_result.suspicious_regions.len());
        }
        output.memory_analysis = Some(mem_result);
    } else {
        info!("[pipeline] L2.5 Memory: skipped (no memory evidence)");
    }

    // --- Registry Hive parsing ---
    let hive_entries = HiveLayer::extract_forensic_paths(vault);
    if !hive_entries.is_empty() {
        info!("    pipeline: {} registry forensic entries", hive_entries.len());
        let mut hive_idx = 1usize;
        for entry in &hive_entries {
            let technique = if entry.key_path.to_ascii_lowercase().contains("run")
                || entry.key_path.to_ascii_lowercase().contains("runonce")
            {
                "T1547.001"
            } else if entry.key_path.to_ascii_lowercase().contains("services") {
                "T1543.003"
            } else {
                "T1547"
            };
            output.findings.push(Finding {
                finding_id: format!("FIND-HIVE-{hive_idx:06}"),
                severity: "medium".to_string(),
                title: format!("Registry persistence: {}\\{}", entry.key_path, entry.value_name),
                description: format!("Registry: {}\\{} = {}", entry.key_path, entry.value_name, entry.value_data),
                evidence_refs: vec![entry.hive_file.clone()],
                attack_stage: "persistence".to_string(),
                technique: technique.to_string(),
                confidence: "medium".to_string(),
                chain_stage: None,
                suspected_cves: Vec::new(),
                procedure: String::new(),
                iocs_extracted: Vec::new(),
            });
            hive_idx += 1;
        }
    }

    // --- L4: Correlate Layer (always runs) ---
    info!("[pipeline] L4 Correlate: linking evidence into exploit chains...");
    let corr_result = CorrelateLayer::run(
        vault,
        llm,
        &output.evidence,
        &output.findings,
        &output.behavior_events,
        &output.parsed_samples,
        output.network_analysis.as_ref(),
        output.memory_analysis.as_ref(),
        &vuln_result.evidence_vulnerabilities,
    )?;
    output.correlations = corr_result.records;
    output.exploit_chains = corr_result.chains;

    // --- L5: Reasoning Layer (conditional: if anomalies/unknown patterns found) ---
    if should_reason(&output) {
        info!("[pipeline] L5 Reasoning: LLM synthesis & TTP report generation...");
        let reasoning_result = ReasoningLayer::run(
            vault,
            llm,
            &output.evidence,
            &output.findings,
            &output.behavior_events,
            &output.correlations,
            &output.exploit_chains,
            output.network_analysis.as_ref(),
            output.memory_analysis.as_ref(),
            &output.parsed_samples,
        );
        output.ttp_report = Some(reasoning_result.report);
    } else {
        info!("[pipeline] L5 Reasoning: skipped (no anomalies requiring deep reasoning)");
    }

    // --- Build unified timeline from all layers ---
    output.timeline = build_unified_timeline(&output);

    // --- Persist outputs ---
    persist_output(vault, &output)?;

    info!("[pipeline] unified analysis complete");
    info!("  evidence: {}", output.evidence.len());
    info!("  findings: {}", output.findings.len());
    info!("  behavior events: {}", output.behavior_events.len());
    info!("  network flows: {}", output.network_analysis.as_ref().map_or(0, |n| n.flows.len()));
    info!("  memory processes: {}", output.memory_analysis.as_ref().map_or(0, |m| m.processes.len()));
    info!("  correlations: {}", output.correlations.len());
    info!("  exploit chains: {}", output.exploit_chains.len());
    info!("  vulnerabilities: {}", output.vulnerabilities.len());
    info!("  TTP report: {}", output.ttp_report.is_some());
    info!("  YARA rules generated: {}", output.parsed_samples.len() + output.network_analysis.as_ref().map_or(0, |_| 1));

    Ok(output)
}

fn should_run_behavior(vault: &CaseVault, output: &AnalysisOutput) -> bool {
    // Trigger behavior analysis if we have suspicious samples
    let has_suspicious_samples = output.parsed_samples.iter().any(|(_, sample)| {
        matches!(
            sample,
            crate::core::ParsedSample::Pdf(_)
                | crate::core::ParsedSample::Office(_)
                | crate::core::ParsedSample::Pe(_)
                | crate::core::ParsedSample::Elf(_)
                | crate::core::ParsedSample::Macho(_)
        )
    });
    let has_high_findings = output
        .findings
        .iter()
        .any(|f| f.severity == "critical" || f.severity == "high");

    // Or if external behavior logs were provided in the case
    let behavior_dir = vault.root.join("behavior");
    let has_external_logs = behavior_dir.exists()
        && std::fs::read_dir(&behavior_dir)
            .map(|mut rd| rd.any(|e| e.map(|e| e.file_type().map(|ft| ft.is_file()).unwrap_or(false)).unwrap_or(false)))
            .unwrap_or(false);

    has_suspicious_samples || has_high_findings || has_external_logs
}

fn should_reason(output: &AnalysisOutput) -> bool {
    // Trigger deep reasoning if:
    // - we have exploit chains with unknown CVEs (potential 0-day)
    // - behavior anomalies were detected
    // - correlations indicate static/dynamic mismatch
    // - network anomalies detected
    // - memory injection / hollowed process detected
    !output.exploit_chains.is_empty()
        || output.correlations.iter().any(|c| {
            c.correlation_type == "static_dynamic_mismatch"
                || c.correlation_type == "behavior_anomaly"
                || c.correlation_type == "exploit_chain_unknown"
        })
        || output.network_analysis.as_ref().is_some_and(|n| !n.suspicious_features.is_empty())
        || output.memory_analysis.as_ref().is_some_and(|m| m.processes.iter().any(|p| p.is_injected || p.has_hollowed_process))
}

fn has_network_evidence(vault: &CaseVault) -> bool {
    let net_dir = vault.root.join("network");
    net_dir.exists()
        && std::fs::read_dir(&net_dir)
            .map(|mut rd| rd.any(|e| e.map(|e| e.file_type().map(|ft| ft.is_file()).unwrap_or(false)).unwrap_or(false)))
            .unwrap_or(false)
}

fn has_memory_evidence(vault: &CaseVault) -> bool {
    let mem_dir = vault.root.join("memory");
    mem_dir.exists()
        && std::fs::read_dir(&mem_dir)
            .map(|mut rd| rd.any(|e| e.map(|e| e.file_type().map(|ft| ft.is_file()).unwrap_or(false)).unwrap_or(false)))
            .unwrap_or(false)
}

fn build_unified_timeline(output: &AnalysisOutput) -> Vec<TimelineEvent> {
    let mut events = Vec::new();
    let mut next_id = 1usize;

    // Evidence collection events
    for record in &output.evidence {
        events.push(TimelineEvent {
            event_id: format!("EVT-{next_id:06}"),
            timestamp: record.collected_at,
            event_type: "evidence_collected".to_string(),
            title: format!("Collected {}", record.title),
            evidence_refs: vec![record.evidence_id.clone()],
            confidence: "high".to_string(),
        });
        next_id += 1;
    }

    // Finding events
    for finding in &output.findings {
        events.push(TimelineEvent {
            event_id: format!("EVT-{next_id:06}"),
            timestamp: 0,
            event_type: "finding".to_string(),
            title: finding.title.clone(),
            evidence_refs: finding.evidence_refs.clone(),
            confidence: finding.confidence.clone(),
        });
        next_id += 1;
    }

    // Behavior events (relative timestamps -> 0-based)
    for be in &output.behavior_events {
        events.push(TimelineEvent {
            event_id: format!("EVT-{next_id:06}"),
            timestamp: be.timestamp_ms / 1000, // ms -> s
            event_type: format!("behavior_{:?}", be.event_type).to_lowercase(),
            title: format!("{}: {:?}", be.process.image, be.event_type),
            evidence_refs: Vec::new(),
            confidence: "high".to_string(),
        });
        next_id += 1;
    }

    // Exploit chain stages
    for chain in &output.exploit_chains {
        for stage in &chain.stages {
            if let Some(ts) = stage.timestamp {
                events.push(TimelineEvent {
                    event_id: format!("EVT-{next_id:06}"),
                    timestamp: ts,
                    event_type: "exploit_stage".to_string(),
                    title: format!("Stage {}: {}", stage.stage_number, stage.stage_name),
                    evidence_refs: stage.evidence_ids.clone(),
                    confidence: chain.confidence.clone(),
                });
                next_id += 1;
            }
        }
    }

    // Sort by timestamp (0 = unknown, sort to end)
    events.sort_by(|a, b| {
        match (a.timestamp, b.timestamp) {
            (0, 0) => std::cmp::Ordering::Equal,
            (0, _) => std::cmp::Ordering::Greater,
            (_, 0) => std::cmp::Ordering::Less,
            (ta, tb) => ta.cmp(&tb),
        }
    });

    events
}

fn persist_output(vault: &CaseVault, output: &AnalysisOutput) -> Result<(), AptirError> {
    // Persist findings (append mode to preserve existing)
    vault.write_findings(&output.findings)?;

    // Persist correlations
    vault.write_correlations(&output.correlations)?;

    // Persist exploit chains
    if !output.exploit_chains.is_empty() {
        let chains_json = serde_json::to_string_pretty(&output.exploit_chains)?;
        std::fs::write(vault.normalized_dir().join("exploit_chains.json"), chains_json)?;
    }

    // Persist TTP report
    if let Some(ref report) = output.ttp_report {
        let report_json = serde_json::to_string_pretty(report)?;
        std::fs::write(vault.normalized_dir().join("ttp_report.json"), report_json)?;
    }

    // Persist unified timeline
    let mut timeline_text = String::new();
    for event in &output.timeline {
        timeline_text.push_str(&event.to_json_line());
        timeline_text.push('\n');
    }
    std::fs::write(vault.normalized_dir().join("timeline.jsonl"), timeline_text)?;

    // Persist behavior events if any
    if !output.behavior_events.is_empty() {
        let behavior_json = serde_json::to_string_pretty(&output.behavior_events)?;
        std::fs::write(vault.normalized_dir().join("behavior_events.json"), behavior_json)?;
    }

    // Persist network analysis if any
    if let Some(ref net) = output.network_analysis {
        let net_json = serde_json::to_string_pretty(net)?;
        std::fs::write(vault.normalized_dir().join("network_analysis.json"), net_json)?;
    }

    // Persist memory analysis if any
    if let Some(ref mem) = output.memory_analysis {
        let mem_json = serde_json::to_string_pretty(mem)?;
        std::fs::write(vault.normalized_dir().join("memory_analysis.json"), mem_json)?;
    }

    // Persist vulnerabilities
    if !output.vulnerabilities.is_empty() {
        let vuln_json = serde_json::to_string_pretty(&output.vulnerabilities)?;
        std::fs::write(vault.normalized_dir().join("vulnerabilities.json"), vuln_json)?;
    }

    // Persist auto-generated YARA rules
    let yara_rules = crate::rules::yara_gen::generate_yara_rules(output);
    if !yara_rules.trim().is_empty() {
        std::fs::write(vault.normalized_dir().join("generated_rules.yar"), yara_rules)?;
        info!("[pipeline] auto-generated YARA rules written");
    }

    // Persist STIX bundle and TAXII collection info
    let stix_path = crate::report::generate_stix_bundle(vault, output)?;
    info!("[pipeline] STIX bundle -> {}", stix_path.display());

    Ok(())
}
