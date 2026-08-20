use std::fs;
use std::path::PathBuf;

use regex::Regex;
use serde::Serialize;
use std::fmt::Write;

use crate::core::{
    AnalysisOutput, AptirError, CaseInfo, CorrelationRecord, EvidenceRecord, ExploitChain, Finding,
    IndicatorOfCompromise, MappedTechnique, MemoryAnalysis, NetworkAnalysis, TimelineEvent, ToolCall, TtpReport, VulnerabilityInfo,
};
use crate::util::{html_escape, now_unix_secs};
use crate::vault::CaseVault;

pub struct ReportPaths {
    pub markdown: PathBuf,
    pub html: PathBuf,
    pub attack_navigator: PathBuf,
}

pub fn generate(vault: &CaseVault) -> Result<ReportPaths, AptirError> {
    fs::create_dir_all(vault.reports_dir())?;

    let evidence = vault.read_manifest();
    let findings = vault.read_findings().unwrap_or_default();
    let tool_calls = vault.read_tool_calls().unwrap_or_default();
    let correlations = vault.read_correlations().unwrap_or_default();
    let timeline = read_timeline(vault).unwrap_or_default();
    let investigation = fs::read_to_string(vault.normalized_dir().join("investigation.md"))
        .unwrap_or_else(|_| "Investigation has not been run yet.\n".to_string());
    let case_info = read_case_info(vault)?;

    // Read new TTP-oriented artifacts
    let exploit_chains = read_exploit_chains(vault);
    let ttp_report = read_ttp_report(vault);
    let behavior_events = read_behavior_events(vault);
    let network_analysis = read_network_analysis(vault);
    let memory_analysis = read_memory_analysis(vault);
    let vulnerabilities = read_vulnerabilities(vault);

    let md = generate_markdown(
        vault, &case_info, &evidence, &findings, &exploit_chains,
        ttp_report.as_ref(), &behavior_events, &investigation,
    );
    let markdown = vault.reports_dir().join("report.md");
    fs::write(&markdown, &md)?;

    let html = generate_enhanced_html(
        vault, &case_info, &evidence, &findings,
        &tool_calls, &correlations, &timeline, &investigation,
        &exploit_chains, ttp_report.as_ref(), &behavior_events,
        network_analysis.as_ref(), memory_analysis.as_ref(), &vulnerabilities,
    );
    let html_path = vault.reports_dir().join("report.html");
    fs::write(&html_path, &html)?;

    // Generate ATT&CK Navigator layer
    let layer_output = crate::core::AnalysisOutput {
        findings: findings.clone(),
        behavior_events: behavior_events.clone(),
        exploit_chains: exploit_chains.clone(),
        ttp_report: ttp_report.clone(),
        network_analysis: network_analysis.clone(),
        memory_analysis: memory_analysis.clone(),
        ..Default::default()
    };
    let attack_nav_json = build_attack_navigator_layer(&layer_output)?;
    let attack_nav_path = vault.reports_dir().join("attack_navigator_layer.json");
    fs::write(&attack_nav_path, attack_nav_json)?;

    // Generate Sigma rules
    let sigma_rules = crate::skills::sigma_export::findings_to_sigma(&findings, &vault.case_id);
    let sigma_path = vault.reports_dir().join("sigma_rules.yml");
    fs::write(&sigma_path, &sigma_rules)?;

    Ok(ReportPaths { markdown, html: html_path, attack_navigator: attack_nav_path })
}

pub fn generate_stix_bundle(vault: &CaseVault, output: &AnalysisOutput) -> Result<PathBuf, AptirError> {
    let bundle = crate::skills::stix_export::export_to_stix(output);
    let path = vault.reports_dir().join("stix_bundle.json");
    let json = serde_json::to_string_pretty(&bundle.bundle)?;
    std::fs::write(&path, json)?;

    let taxii_path = vault.reports_dir().join("taxii_collection_info.json");
    let taxii_info = crate::skills::stix_export::generate_taxii_collection_info();
    std::fs::write(&taxii_path, serde_json::to_string_pretty(&taxii_info)?)?;

    Ok(path)
}

fn read_timeline(vault: &CaseVault) -> Result<Vec<TimelineEvent>, AptirError> {
    let path = vault.normalized_dir().join("timeline.jsonl");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path)?;
    Ok(text.lines().filter_map(|line| serde_json::from_str(line).ok()).collect())
}

fn read_case_info(vault: &CaseVault) -> Result<CaseInfo, AptirError> {
    let text = fs::read_to_string(vault.root.join("case.json"))?;
    CaseInfo::from_json(&text, vault.root.clone())
}

fn read_exploit_chains(vault: &CaseVault) -> Vec<ExploitChain> {
    let path = vault.normalized_dir().join("exploit_chains.json");
    if !path.exists() {
        return Vec::new();
    }
    fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn read_ttp_report(vault: &CaseVault) -> Option<TtpReport> {
    let path = vault.normalized_dir().join("ttp_report.json");
    if !path.exists() {
        return None;
    }
    fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
}

fn read_behavior_events(vault: &CaseVault) -> Vec<crate::core::BehaviorEvent> {
    let path = vault.normalized_dir().join("behavior_events.json");
    if !path.exists() {
        return Vec::new();
    }
    fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn read_network_analysis(vault: &CaseVault) -> Option<NetworkAnalysis> {
    let path = vault.normalized_dir().join("network_analysis.json");
    if !path.exists() {
        return None;
    }
    fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
}

fn read_memory_analysis(vault: &CaseVault) -> Option<MemoryAnalysis> {
    let path = vault.normalized_dir().join("memory_analysis.json");
    if !path.exists() {
        return None;
    }
    fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
}

fn read_vulnerabilities(vault: &CaseVault) -> Vec<VulnerabilityInfo> {
    let path = vault.normalized_dir().join("vulnerabilities.json");
    if !path.exists() {
        return Vec::new();
    }
    fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
fn generate_markdown(
    vault: &CaseVault,
    case_info: &CaseInfo,
    evidence: &[EvidenceRecord],
    findings: &[Finding],
    exploit_chains: &[ExploitChain],
    ttp_report: Option<&TtpReport>,
    behavior_events: &[crate::core::BehaviorEvent],
    investigation: &str,
) -> String {
    let mut md = String::new();

    // --- Executive Summary ---
    md.push_str("# APTIR Attack TTP & Exploit Chain Report\n\n");
    md.push_str("## Executive Summary\n\n");
    writeln!(md, "- **Case ID**: {}", vault.case_id).ok();
    writeln!(md, "- **Case Name**: {}", case_info.name).ok();
    writeln!(md, "- **Evidence Records**: {}", evidence.len()).ok();
    writeln!(md, "- **Findings**: {}", findings.len()).ok();
    writeln!(md, "- **Exploit Chains Reconstructed**: {}", exploit_chains.len()).ok();
    if let Some(ttp) = ttp_report {
        writeln!(md, "- **Sophistication**: {}", ttp.sophistication).ok();
        writeln!(md, "- **Threat Level**: {}", ttp.threat_level).ok();
        writeln!(md, "- **Confidence**: {}", ttp.confidence_summary).ok();
    }
    md.push('\n');

    // --- Exploit Chains (CORE) ---
    md.push_str("---\n\n");
    md.push_str("## 1. Vulnerability Exploit Chains\n\n");
    if exploit_chains.is_empty() {
        md.push_str("_No exploit chains were reconstructed. Run the unified analysis pipeline with suspicious samples._\n\n");
    } else {
        for chain in exploit_chains {
            write!(md, "### Chain: {} (confidence: {})\n\n",
                chain.chain_id, chain.confidence
            ).ok();

            // Entry point
            write!(md, "**Entry Point**: {}\n\n",
                format_entry_point(&chain.entry_point)
            ).ok();

            // Vulnerability
            if let Some(ref vuln) = chain.vulnerability {
                md.push_str("**Suspected Vulnerability**:\n");
                writeln!(md, "- CVE: {}",
                    vuln.suspected_cve.as_deref().unwrap_or("Unknown / 0-day")
                ).ok();
                writeln!(md, "- Type: {}", vuln.vulnerability_type).ok();
                writeln!(md, "- Component: {}", vuln.affected_component).ok();
                write!(md, "- Trigger: {}\n\n", vuln.trigger_condition).ok();
            }

            // Stages
            md.push_str("**Attack Stages**:\n\n");
            md.push_str("```\n");
            for stage in &chain.stages {
                writeln!(md, "[Stage {}] {} -> {} ({} - {})",
                    stage.stage_number,
                    stage.stage_name,
                    stage.technique_id,
                    stage.tactic,
                    stage.description
                ).ok();
            }
            md.push_str("```\n\n");

            // Persistence
            if !chain.persistence.is_empty() {
                md.push_str("**Persistence**:\n");
                for p in &chain.persistence {
                    writeln!(md, "- {}: `{}`",
                        p.technique_id, p.location
                    ).ok();
                }
                md.push('\n');
            }

            // C2
            if !chain.c2_channels.is_empty() {
                md.push_str("**C2 Channels**:\n");
                for c2 in &chain.c2_channels {
                    writeln!(md, "- Protocol: {}, Destinations: {}",
                        c2.protocol,
                        c2.destinations.join(", ")
                    ).ok();
                }
                md.push('\n');
            }

            // Narrative
            if !chain.narrative.is_empty() {
                write!(md, "**Narrative**: {}\n\n",
                    chain.narrative
                ).ok();
            }
        }
    }

    // --- MITRE ATT&CK Mapping ---
    md.push_str("---\n\n");
    md.push_str("## 2. MITRE ATT&CK TTP Mapping\n\n");
    let techniques: Vec<&MappedTechnique> = if let Some(ttp) = ttp_report {
        ttp.mitre_attack_mapping.iter().collect()
    } else {
        Vec::new()
    };
    if techniques.is_empty() {
        md.push_str("_No ATT&CK techniques mapped. Run the reasoning layer for TTP extraction._\n\n");
    } else {
        md.push_str("| Tactic | Technique | Procedures | Detection Logic |\n");
        md.push_str("|--------|-----------|------------|-----------------|\n");
        for t in techniques {
            writeln!(md, "| {} | {} ({}) | {} | {} |",
                t.tactic,
                t.technique_id,
                t.technique_name,
                t.procedures.join(", "),
                t.detection_logic
            ).ok();
        }
        md.push('\n');
    }

    // --- IoC List ---
    md.push_str("---\n\n");
    md.push_str("## 3. Indicators of Compromise (IoCs)\n\n");
    let iocs: Vec<&IndicatorOfCompromise> = if let Some(ttp) = ttp_report {
        ttp.iocs.iter().collect()
    } else {
        Vec::new()
    };
    if iocs.is_empty() {
        md.push_str("_No IoCs extracted._\n\n");
    } else {
        md.push_str("| Type | Value | Context | Confidence |\n");
        md.push_str("|------|-------|---------|------------|\n");
        for ioc in iocs {
            writeln!(md, "| {} | `{}` | {} | {} |",
                ioc.ioc_type, ioc.value, ioc.context, ioc.confidence
            ).ok();
        }
        md.push('\n');
    }

    // --- Detection Recommendations ---
    md.push_str("---\n\n");
    md.push_str("## 4. Detection & Mitigation Recommendations\n\n");
    if let Some(ttp) = ttp_report {
        if !ttp.recommended_detections.is_empty() {
            md.push_str("### Detection Rules\n");
            for d in &ttp.recommended_detections {
                writeln!(md, "- {d}").ok();
            }
            md.push('\n');
        }
        if !ttp.recommended_mitigations.is_empty() {
            md.push_str("### Mitigations\n");
            for m in &ttp.recommended_mitigations {
                writeln!(md, "- {m}").ok();
            }
            md.push('\n');
        }
    } else {
        md.push_str("_No recommendations generated._\n\n");
    }

    // --- Investigation Narrative (legacy, preserved) ---
    md.push_str("---\n\n");
    md.push_str("## 5. Investigation Narrative\n\n");
    md.push_str(investigation);
    md.push('\n');

    // --- Key Findings (legacy, preserved) ---
    md.push_str("---\n\n");
    md.push_str("## 6. Key Findings\n\n");
    if findings.is_empty() {
        md.push_str("- No findings have been generated.\n");
    } else {
        for finding in findings {
            writeln!(md, "- **[{}]** `{}` — {} (technique: `{}`, stage: `{}`, confidence: `{}`)",
                finding.severity,
                finding.finding_id,
                finding.title,
                finding.technique,
                finding.attack_stage,
                finding.confidence,
            ).ok();
            if !finding.suspected_cves.is_empty() {
                writeln!(md, "  - Suspected CVEs: {}",
                    finding.suspected_cves.join(", ")
                ).ok();
            }
        }
    }
    md.push('\n');

    // --- Behavior Timeline ---
    md.push_str("---\n\n");
    md.push_str("## 7. Behavior Timeline\n\n");
    if behavior_events.is_empty() {
        md.push_str("_No behavior events recorded. Run the behavior layer or sandbox execution to generate events._\n\n");
    } else {
        md.push_str("| Time | Event Type | Process | PID | PPID | Details |\n");
        md.push_str("|------|------------|---------|-----|------|---------|\n");
        for event in behavior_events {
            writeln!(md, "| {} | {:?} | {} | {} | {} | {} |",
                event.timestamp_ms,
                event.event_type,
                event.process.image,
                event.process.pid,
                event.process.ppid,
                event.details.to_string().chars().take(60).collect::<String>()
            ).ok();
        }
        md.push('\n');

        // Process tree summary
        md.push_str("**Process Tree**:\n\n");
        let parents: std::collections::HashMap<u32, Vec<&crate::core::BehaviorEvent>> = behavior_events.iter().fold(std::collections::HashMap::new(), |mut acc, e| {
            acc.entry(e.process.ppid).or_default().push(e);
            acc
        });
        for (ppid, children) in &parents {
            if *ppid == 0 { continue; }
            writeln!(md, "- PPID {ppid} spawned:").ok();
            for child in children {
                writeln!(md, "  - {} (PID {})", child.process.image, child.process.pid).ok();
            }
        }
        md.push('\n');
    }

    // --- Evidence Register (Appendix) ---
    md.push_str("---\n\n");
    md.push_str("## Appendix: Evidence Register\n\n");
    for record in evidence {
        writeln!(md, "- `{}` [{}] `{}` | sha256=`{}` | source=`{}`",
            record.evidence_id, record.evidence_type, record.title,
            record.sha256, record.source,
        ).ok();
    }
    md.push('\n');

    md.push_str("## Confidence Note\n\n");
    md.push_str("All deterministic findings cite evidence IDs. LLM-generated conclusions must be reviewed for evidence references before operational action.\n");

    md
}

fn format_entry_point(ep: &crate::core::EntryPoint) -> String {
    match ep {
        crate::core::EntryPoint::PhishingAttachment { file_type, lure } => {
            format!("Phishing Attachment ({file_type}: {lure})")
        }
        crate::core::EntryPoint::WebExploit { url, vector } => {
            format!("Web Exploit ({url} via {vector})")
        }
        crate::core::EntryPoint::USBRemovableMedia { device_id } => {
            format!("USB Removable Media (device: {device_id})")
        }
        crate::core::EntryPoint::SupplyChain { compromised_component } => {
            format!("Supply Chain ({compromised_component})")
        }
        crate::core::EntryPoint::PhysicalAccess => "Physical Access".to_string(),
        crate::core::EntryPoint::Unknown => "Unknown".to_string(),
    }
}

#[derive(Serialize)]
struct ReportHtmlData<'a> {
    case_id: &'a str,
    case_name: &'a str,
    created_at: u64,
    generated_at: u64,
    evidence_count: usize,
    findings_count: usize,
    correlations_count: usize,
    timeline_count: usize,
    exploit_chains_count: usize,
    vulnerabilities_count: usize,
    ttp_mapped: bool,
    findings: &'a [Finding],
    evidence: &'a [EvidenceRecord],
    correlations: &'a [CorrelationRecord],
    timeline: &'a [TimelineEvent],
    tool_calls: &'a [ToolCall],
    investigation: &'a str,
    exploit_chains: &'a [ExploitChain],
    ttp_report: Option<&'a TtpReport>,
    behavior_events: &'a [crate::core::BehaviorEvent],
    network_analysis: Option<&'a NetworkAnalysis>,
    memory_analysis: Option<&'a MemoryAnalysis>,
    vulnerabilities: &'a [VulnerabilityInfo],
}

#[allow(clippy::too_many_arguments)]
fn generate_enhanced_html(
    vault: &CaseVault,
    case_info: &CaseInfo,
    evidence: &[EvidenceRecord],
    findings: &[Finding],
    tool_calls: &[ToolCall],
    correlations: &[CorrelationRecord],
    timeline: &[TimelineEvent],
    investigation: &str,
    exploit_chains: &[ExploitChain],
    ttp_report: Option<&TtpReport>,
    behavior_events: &[crate::core::BehaviorEvent],
    network_analysis: Option<&NetworkAnalysis>,
    memory_analysis: Option<&MemoryAnalysis>,
    vulnerabilities: &[VulnerabilityInfo],
) -> String {
    let data = ReportHtmlData {
        case_id: &vault.case_id,
        case_name: &case_info.name,
        created_at: case_info.created_at,
        generated_at: now_unix_secs(),
        evidence_count: evidence.len(),
        findings_count: findings.len(),
        correlations_count: correlations.len(),
        timeline_count: timeline.len(),
        exploit_chains_count: exploit_chains.len(),
        vulnerabilities_count: vulnerabilities.len(),
        ttp_mapped: ttp_report.is_some(),
        findings,
        evidence,
        correlations,
        timeline,
        tool_calls,
        investigation,
        exploit_chains,
        ttp_report,
        behavior_events,
        network_analysis,
        memory_analysis,
        vulnerabilities,
    };
    let data_json = serde_json::to_string(&data).unwrap_or_else(|_| "{}".to_string());
    let safe_json = data_json
        .replace('<', r"\u003c")
        .replace('>', r"\u003e");

    let process_graph = build_process_mermaid(behavior_events, memory_analysis, exploit_chains, correlations);
    let network_graph = build_network_mermaid(network_analysis);

    let mut html = String::new();
    html.push_str(r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">"#);
    write!(html, "<title>APTIR Report - {}</title>", html_escape(&vault.case_id)).ok();
    html.push_str(r#"<script src="https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.min.js"></script>"#);
    html.push_str(r"<script>mermaid.initialize({startOnLoad:true});</script>");
    html.push_str(r"<style>");
    html.push_str(REPORT_CSS);
    html.push_str(r"</style></head><body>");

    html.push_str(r#"<div class="container"><header><h1>APTIR Incident Report</h1><div class="meta">"#);
    write!(html, 
        "Case: {} ({}) &middot; Generated: {} &middot; Evidence: {} &middot; Findings: {}",
        html_escape(&case_info.name),
        html_escape(&vault.case_id),
        format_timestamp(now_unix_secs()),
        evidence.len(),
        findings.len()
    ).ok();
    html.push_str(r#"</div><a href="attack_navigator_layer.json" download class="btn">Download ATT&CK Navigator Layer</a></header>"#);

    html.push_str(r#"<div class="stats-grid">"#);
    html.push_str(&stat_card(evidence.len(), "Evidence"));
    html.push_str(&stat_card(findings.len(), "Findings"));
    html.push_str(&stat_card(correlations.len(), "Correlations"));
    html.push_str(&stat_card(timeline.len(), "Timeline"));
    html.push_str(r"</div>");

    html.push_str(TAB_BAR_HTML);
    html.push_str(&build_tab_panels(&process_graph, &network_graph));

    let watermark_id = format!("wm-{}-{}", vault.case_id, now_unix_secs());
    write!(html, 
        r#"<div class="watermark-bg"></div><div class="watermark-text" id="{}">APTIR &middot; {} &middot; {} &middot; CONFIDENTIAL</div>"#,
        watermark_id,
        html_escape(&vault.case_id),
        format_timestamp(now_unix_secs())
    ).ok();

    write!(html, r#"<script type="application/json" id="report-data">{safe_json}</script>"#
    ).ok();
    html.push_str(r"<script>");
    html.push_str(REPORT_JS);
    html.push_str(r"</script></body></html>");
    html
}

fn build_tab_panels(process_graph: &str, network_graph: &str) -> String {
    let mut s = String::new();
    s.push_str(r#"<section id="tab-overview" class="tab-panel active">"#);
    s.push_str(r#"<h2>Case Overview</h2><div class="stats-grid">"#);
    s.push_str(r#"<div class="stat-card"><div class="stat-value" id="stat-evidence"></div><div class="stat-label">Evidence</div></div>"#);
    s.push_str(r#"<div class="stat-card"><div class="stat-value" id="stat-findings"></div><div class="stat-label">Findings</div></div>"#);
    s.push_str(r#"<div class="stat-card"><div class="stat-value" id="stat-chains"></div><div class="stat-label">Exploit Chains</div></div>"#);
    s.push_str(r#"<div class="stat-card"><div class="stat-value" id="stat-ttp"></div><div class="stat-label">TTP Mapped</div></div>"#);
    s.push_str(r#"</div><h2>ATT&amp;CK Matrix Coverage</h2><div id="overview-matrix"></div></section>"#);

    s.push_str(r#"<section id="tab-exploit-chains" class="tab-panel"><h2>Exploit Chains</h2><div id="exploit-chains-content"></div></section>"#);
    s.push_str(r#"<section id="tab-ttp-mapping" class="tab-panel"><h2>MITRE ATT&amp;CK TTP Mapping</h2><div id="ttp-mapping-content"></div></section>"#);
    s.push_str(r#"<section id="tab-iocs" class="tab-panel"><h2>Indicators of Compromise</h2><div id="iocs-content"></div></section>"#);
    s.push_str(r#"<section id="tab-findings" class="tab-panel"><div class="filter-bar"><select id="filter-severity" onchange="renderFindings()"><option value="">All Severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select><select id="filter-stage" onchange="renderFindings()"><option value="">All Stages</option></select><input type="text" id="filter-search" placeholder="Search findings..." oninput="renderFindings()"><span id="findings-count" style="margin-left:auto;color:var(--text-secondary);font-size:0.875rem;"></span></div><div id="findings-table" class="table-wrap"></div></section>"#);
    s.push_str(r#"<section id="tab-evidence" class="tab-panel"><h2>Evidence Register</h2><div id="evidence-table" class="table-wrap"></div></section>"#);
    s.push_str(r#"<section id="tab-correlations" class="tab-panel"><h2>Correlation Graph</h2><canvas id="correlation-graph"></canvas><h2>Correlation Records</h2><div id="correlations-table" class="table-wrap"></div></section>"#);
    s.push_str(r#"<section id="tab-timeline" class="tab-panel"><h2>Investigation Timeline</h2><div id="timeline-content"></div></section>"#);
    s.push_str(r#"<section id="tab-behavior" class="tab-panel"><h2>Behavior Timeline</h2><div id="behavior-content"></div><h2>Process Tree</h2><div id="process-tree-content"></div></section>"#);

    s.push_str(r#"<section id="tab-vulnerabilities" class="tab-panel"><h2>Vulnerabilities</h2><div id="vulnerabilities-content"></div></section>"#);

    s.push_str(r#"<section id="tab-process-graph" class="tab-panel"><h2>Process Graph</h2><pre class="mermaid">"#);
    s.push_str(&html_escape(process_graph));
    s.push_str(r"</pre></section>");

    s.push_str(r#"<section id="tab-network-graph" class="tab-panel"><h2>Network Graph</h2><pre class="mermaid">"#);
    s.push_str(&html_escape(network_graph));
    s.push_str(r"</pre></section>");

    s.push_str(r#"<section id="tab-investigation" class="tab-panel"><h2>Investigation Narrative</h2><div id="investigation-content"></div></section></div>"#);
    s
}

fn stat_card(value: usize, label: &str) -> String {
    format!(
        r#"<div class="stat-card"><div class="stat-value">{}</div><div class="stat-label">{}</div></div>"#,
        value,
        html_escape(label)
    )
}

fn format_timestamp(ts: u64) -> String {
    const DAYS_IN_MONTH: [u64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut days = ts / 86400;
    let mut year = 1970u64;
    loop {
        let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
        let year_days = if leap { 366 } else { 365 };
        if days >= year_days {
            days -= year_days;
            year += 1;
        } else {
            break;
        }
    }
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let mut month = 0usize;
    while month < 12 {
        let dim = if month == 1 && leap { 29 } else { DAYS_IN_MONTH[month] };
        if days >= dim {
            days -= dim;
            month += 1;
        } else {
            break;
        }
    }
    let day = days + 1;
    let rem = ts % 86400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC", year, month + 1, day, hour, min, sec)
}

const TAB_BAR_HTML: &str = r#"
<nav class="tab-bar">
  <button class="tab-btn active" data-tab="overview" onclick="showTab('overview')">Overview</button>
  <button class="tab-btn" data-tab="exploit-chains" onclick="showTab('exploit-chains')">Exploit Chains</button>
  <button class="tab-btn" data-tab="ttp-mapping" onclick="showTab('ttp-mapping')">TTP Mapping</button>
  <button class="tab-btn" data-tab="iocs" onclick="showTab('iocs')">IoCs</button>
  <button class="tab-btn" data-tab="findings" onclick="showTab('findings')">Findings</button>
  <button class="tab-btn" data-tab="evidence" onclick="showTab('evidence')">Evidence</button>
  <button class="tab-btn" data-tab="correlations" onclick="showTab('correlations')">Correlations</button>
  <button class="tab-btn" data-tab="timeline" onclick="showTab('timeline')">Timeline</button>
  <button class="tab-btn" data-tab="behavior" onclick="showTab('behavior')">Behavior</button>
  <button class="tab-btn" data-tab="vulnerabilities" onclick="showTab('vulnerabilities')">Vulnerabilities</button>
  <button class="tab-btn" data-tab="process-graph" onclick="showTab('process-graph')">Process Graph</button>
  <button class="tab-btn" data-tab="network-graph" onclick="showTab('network-graph')">Network Graph</button>
  <button class="tab-btn" data-tab="investigation" onclick="showTab('investigation')">Investigation</button>
</nav>
"#;

const REPORT_CSS: &str = r#"
:root {
  --bg: #0d1117;
  --bg-secondary: #161b22;
  --border: #30363d;
  --text: #c9d1d9;
  --text-secondary: #8b949e;
  --accent: #58a6ff;
  --critical: #f85149;
  --high: #f0883e;
  --medium: #d29922;
  --low: #3fb950;
  --info: #79c0ff;
}
* { box-sizing: border-box; }
body { margin: 0; font-family: -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
.container { max-width: 1400px; margin: 0 auto; padding: 24px; }
header { border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 24px; display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between; }
header .meta { color: var(--text-secondary); font-size: 0.875rem; flex: 1 1 auto; }
h1 { margin: 0 0 8px; font-size: 1.75rem; letter-spacing: -0.5px; width: 100%; }
h2 { font-size: 1.25rem; margin: 24px 0 12px; border-bottom: 1px solid var(--border); padding-bottom: 8px; }
.meta { color: var(--text-secondary); font-size: 0.875rem; }
.stats-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(160px, 1fr)); gap: 16px; margin-bottom: 24px; }
.stat-card { background: var(--bg-secondary); border: 1px solid var(--border); border-radius: 8px; padding: 16px; }
.stat-value { font-size: 1.5rem; font-weight: 700; color: var(--accent); }
.stat-label { font-size: 0.75rem; color: var(--text-secondary); text-transform: uppercase; margin-top: 4px; letter-spacing: 0.5px; }
.tab-bar { display: flex; gap: 4px; border-bottom: 1px solid var(--border); margin-bottom: 16px; overflow-x: auto; }
.tab-btn { background: none; border: none; color: var(--text-secondary); padding: 10px 16px; cursor: pointer; font-size: 0.875rem; border-bottom: 2px solid transparent; white-space: nowrap; transition: color 0.15s; }
.tab-btn:hover { color: var(--text); }
.tab-btn.active { color: var(--accent); border-bottom-color: var(--accent); }
.tab-panel { display: none; animation: fadeIn 0.2s ease; }
.tab-panel.active { display: block; }
@keyframes fadeIn { from { opacity: 0; transform: translateY(4px); } to { opacity: 1; transform: translateY(0); } }
.severity-badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.3px; }
.severity-critical { background: rgba(248,81,73,0.15); color: var(--critical); border: 1px solid rgba(248,81,73,0.25); }
.severity-high { background: rgba(240,136,62,0.15); color: var(--high); border: 1px solid rgba(240,136,62,0.25); }
.severity-medium { background: rgba(210,153,34,0.15); color: var(--medium); border: 1px solid rgba(210,153,34,0.25); }
.severity-low { background: rgba(63,185,80,0.15); color: var(--low); border: 1px solid rgba(63,185,80,0.25); }
.filter-bar { display: flex; gap: 12px; margin-bottom: 16px; flex-wrap: wrap; align-items: center; }
.filter-bar select, .filter-bar input { background: var(--bg-secondary); border: 1px solid var(--border); color: var(--text); padding: 6px 10px; border-radius: 6px; font-size: 0.875rem; outline: none; }
.filter-bar select:focus, .filter-bar input:focus { border-color: var(--accent); }
.table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 8px; }
table { width: 100%; border-collapse: collapse; font-size: 0.875rem; }
th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); }
th { color: var(--text-secondary); font-weight: 600; font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.5px; background: var(--bg-secondary); position: sticky; top: 0; }
tr:last-child td { border-bottom: none; }
tr:hover td { background: rgba(88,166,255,0.04); }
.attack-matrix { display: grid; grid-template-columns: repeat(auto-fill, minmax(170px, 1fr)); gap: 12px; margin-top: 16px; }
.stage-column { background: var(--bg-secondary); border: 1px solid var(--border); border-radius: 8px; padding: 12px; }
.stage-title { font-size: 0.75rem; text-transform: uppercase; color: var(--text-secondary); margin-bottom: 10px; font-weight: 600; letter-spacing: 0.5px; }
.technique-cell { padding: 6px 8px; border-radius: 4px; margin-bottom: 6px; font-size: 0.75rem; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; cursor: default; transition: transform 0.1s; }
.technique-cell:hover { transform: translateX(2px); }
.technique-cell.critical { background: rgba(248,81,73,0.12); border: 1px solid rgba(248,81,73,0.25); color: var(--critical); }
.technique-cell.high { background: rgba(240,136,62,0.12); border: 1px solid rgba(240,136,62,0.25); color: var(--high); }
.technique-cell.medium { background: rgba(210,153,34,0.12); border: 1px solid rgba(210,153,34,0.25); color: var(--medium); }
.technique-cell.low { background: rgba(63,185,80,0.12); border: 1px solid rgba(63,185,80,0.25); color: var(--low); }
#correlation-graph { width: 100%; height: 520px; background: var(--bg-secondary); border: 1px solid var(--border); border-radius: 8px; margin-bottom: 24px; }
.timeline { position: relative; padding-left: 28px; }
.timeline::before { content: ''; position: absolute; left: 7px; top: 0; bottom: 0; width: 2px; background: var(--border); }
.timeline-event { position: relative; margin-bottom: 20px; padding-left: 16px; }
.timeline-event::before { content: ''; position: absolute; left: -25px; top: 5px; width: 10px; height: 10px; border-radius: 50%; background: var(--accent); border: 2px solid var(--bg); }
.timeline-event.finding::before { background: var(--high); }
.timeline-event.sample_candidate::before { background: var(--medium); }
.timeline-event.traffic_indicator::before { background: var(--info); }
.timeline-event.vulnerability_evidence::before { background: var(--critical); }
.timeline-time { font-size: 0.75rem; color: var(--text-secondary); font-family: ui-monospace, monospace; margin-bottom: 2px; }
.timeline-title { font-weight: 500; margin: 2px 0; }
.timeline-meta { font-size: 0.75rem; color: var(--text-secondary); margin-top: 2px; }
.empty-state { color: var(--text-secondary); font-style: italic; padding: 40px; text-align: center; border: 1px dashed var(--border); border-radius: 8px; margin: 16px 0; }
.risk-bar { height: 4px; border-radius: 2px; background: var(--border); margin-top: 6px; overflow: hidden; width: 80px; }
.risk-bar-fill { height: 100%; border-radius: 2px; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 0.8em; background: rgba(110,118,129,0.15); padding: 2px 5px; border-radius: 4px; }
pre { background: var(--bg-secondary); border: 1px solid var(--border); padding: 16px; border-radius: 8px; overflow-x: auto; font-size: 0.875rem; line-height: 1.6; white-space: pre-wrap; }
small { font-size: 0.8em; }
.watermark-bg { position: fixed; top: 0; left: 0; width: 100%; height: 100%; pointer-events: none; z-index: 9999; opacity: 0.03; background-image: repeating-linear-gradient(45deg, transparent, transparent 200px, rgba(255,255,255,0.05) 200px, rgba(255,255,255,0.05) 400px); }
.watermark-text { position: fixed; bottom: 12px; right: 16px; font-size: 0.65rem; color: var(--text-secondary); opacity: 0.35; pointer-events: none; z-index: 9999; user-select: none; }
.btn { display: inline-block; padding: 6px 14px; background: var(--accent); color: #fff; text-decoration: none; border-radius: 6px; font-size: 0.875rem; font-weight: 600; transition: opacity 0.15s; white-space: nowrap; }
.btn:hover { opacity: 0.85; }
details { background: var(--bg-secondary); border: 1px solid var(--border); border-radius: 8px; padding: 12px; margin-top: 12px; }
summary { cursor: pointer; font-weight: 600; color: var(--accent); font-size: 0.9rem; }
@media print { .watermark-bg { opacity: 0.08; } .watermark-text { opacity: 0.6; color: #333; } }
"#;
const REPORT_JS: &str = r#"
const DATA = JSON.parse(document.getElementById('report-data').textContent);

function showTab(id) {
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + id).classList.add('active');
  const btn = document.querySelector('[data-tab="' + id + '"]');
  if (btn) btn.classList.add('active');
  if (window.mermaid) {
    try { mermaid.run({ querySelector: '.mermaid' }); } catch (e) {}
  }
}

function severityClass(s) {
  s = (s || '').toLowerCase();
  if (s === 'critical') return 'severity-critical';
  if (s === 'high') return 'severity-high';
  if (s === 'medium') return 'severity-medium';
  return 'severity-low';
}

function escapeHtml(t) {
  if (t == null) return '';
  const d = document.createElement('div');
  d.textContent = t;
  return d.innerHTML;
}

function renderOverview() {
  const stageMap = {};
  DATA.findings.forEach(f => {
    if (!f.technique) return;
    const stage = f.attack_stage || 'unknown';
    if (!stageMap[stage]) stageMap[stage] = {};
    if (!stageMap[stage][f.technique]) stageMap[stage][f.technique] = { count: 0, maxSev: 0 };
    stageMap[stage][f.technique].count++;
    const sev = f.severity === 'critical' ? 4 : f.severity === 'high' ? 3 : f.severity === 'medium' ? 2 : 1;
    if (sev > stageMap[stage][f.technique].maxSev) stageMap[stage][f.technique].maxSev = sev;
  });

  let html = '';
  const stages = Object.keys(stageMap).sort();
  if (!stages.length) {
    html = '<div class="empty-state">No ATT&CK technique mappings found in findings.</div>';
  } else {
    html = '<div class="attack-matrix">';
    stages.forEach(stage => {
      html += '<div class="stage-column"><div class="stage-title">' + escapeHtml(stage.replace(/_/g, ' ')) + '</div>';
      const techs = Object.keys(stageMap[stage]).sort();
      techs.forEach(tech => {
        const info = stageMap[stage][tech];
        const cls = info.maxSev >= 4 ? 'critical' : info.maxSev >= 3 ? 'high' : info.maxSev >= 2 ? 'medium' : 'low';
        html += '<div class="technique-cell ' + cls + '" title="' + info.count + ' finding(s)">' + escapeHtml(tech) + '</div>';
      });
      html += '</div>';
    });
    html += '</div>';
  }
  document.getElementById('overview-matrix').innerHTML = html;
}

function renderFindings() {
  const sev = document.getElementById('filter-severity').value;
  const stage = document.getElementById('filter-stage').value;
  const search = document.getElementById('filter-search').value.toLowerCase();
  let filtered = DATA.findings.filter(f => {
    if (sev && f.severity !== sev) return false;
    if (stage && f.attack_stage !== stage) return false;
    if (search && !((f.title + ' ' + f.description + ' ' + f.technique).toLowerCase().includes(search))) return false;
    return true;
  });
  let html = '<table><thead><tr><th>Severity</th><th>Title / Description</th><th>Technique</th><th>Stage</th><th>Confidence</th><th>Evidence</th></tr></thead><tbody>';
  filtered.forEach(f => {
    html += '<tr>';
    html += '<td><span class="severity-badge ' + severityClass(f.severity) + '">' + escapeHtml(f.severity) + '</span></td>';
    html += '<td><strong>' + escapeHtml(f.title) + '</strong><br><small style="color:var(--text-secondary)">' + escapeHtml((f.description || '').substring(0, 140)) + ((f.description || '').length > 140 ? '...' : '') + '</small></td>';
    html += '<td><code>' + escapeHtml(f.technique || '') + '</code></td>';
    html += '<td>' + escapeHtml(f.attack_stage || '') + '</td>';
    html += '<td>' + escapeHtml(f.confidence || '') + '</td>';
    html += '<td>' + (f.evidence_refs || []).map(e => '<code>' + escapeHtml(e) + '</code>').join('<br>') + '</td>';
    html += '</tr>';
  });
  html += '</tbody></table>';
  if (!filtered.length) html = '<div class="empty-state">No findings match the current filters.</div>';
  document.getElementById('findings-table').innerHTML = html;
  document.getElementById('findings-count').textContent = filtered.length + ' / ' + DATA.findings.length + ' shown';
}

function renderEvidence() {
  if (!DATA.evidence.length) { document.getElementById('evidence-table').innerHTML = '<div class="empty-state">No evidence records.</div>'; return; }
  let html = '<table><thead><tr><th>ID</th><th>Type</th><th>Title</th><th>Source</th><th>Size</th><th>SHA256 (first 16)</th></tr></thead><tbody>';
  DATA.evidence.forEach(e => {
    html += '<tr>';
    html += '<td><code>' + escapeHtml(e.evidence_id) + '</code></td>';
    html += '<td>' + escapeHtml(e.evidence_type) + '</td>';
    html += '<td>' + escapeHtml(e.title) + '</td>';
    html += '<td><code>' + escapeHtml(e.source) + '</code></td>';
    html += '<td>' + (e.size ? e.size.toLocaleString() : '0') + '</td>';
    html += '<td><code>' + escapeHtml((e.sha256 || '').substring(0, 16)) + '</code></td>';
    html += '</tr>';
  });
  html += '</tbody></table>';
  document.getElementById('evidence-table').innerHTML = html;
}

function renderCorrelations() {
  if (!DATA.correlations.length) {
    document.getElementById('correlations-table').innerHTML = '<div class="empty-state">No correlations generated.</div>';
    document.getElementById('correlation-graph').style.display = 'none';
    return;
  }
  document.getElementById('correlation-graph').style.display = 'block';
  let html = '<table><thead><tr><th>ID</th><th>Type</th><th>Key</th><th>Confidence</th><th>Description</th><th>Linked</th></tr></thead><tbody>';
  DATA.correlations.forEach(c => {
    html += '<tr>';
    html += '<td><code>' + escapeHtml(c.correlation_id) + '</code></td>';
    html += '<td>' + escapeHtml(c.correlation_type.replace(/_/g, ' ')) + '</td>';
    html += '<td><code>' + escapeHtml((c.key || '').substring(0, 40)) + '</code></td>';
    html += '<td>' + escapeHtml(c.confidence || '') + '</td>';
    html += '<td>' + escapeHtml(c.description || '') + '</td>';
    const linked = [];
    if (c.linked_findings && c.linked_findings.length) linked.push('findings: ' + c.linked_findings.length);
    if (c.linked_samples && c.linked_samples.length) linked.push('samples: ' + c.linked_samples.length);
    if (c.linked_traffic && c.linked_traffic.length) linked.push('traffic: ' + c.linked_traffic.length);
    if (c.linked_evidence && c.linked_evidence.length) linked.push('evidence: ' + c.linked_evidence.length);
    html += '<td>' + linked.join('<br>') + '</td>';
    html += '</tr>';
  });
  html += '</tbody></table>';
  document.getElementById('correlations-table').innerHTML = html;
  drawGraph();
}

function drawGraph() {
  const canvas = document.getElementById('correlation-graph');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  canvas.width = canvas.offsetWidth * window.devicePixelRatio;
  canvas.height = canvas.offsetHeight * window.devicePixelRatio;
  ctx.scale(window.devicePixelRatio, window.devicePixelRatio);
  const W = canvas.offsetWidth, H = canvas.offsetHeight;

  const nodes = [];
  const nodeMap = {};
  function addNode(id, type, label) {
    if (nodeMap[id]) return nodeMap[id];
    const node = { id, type, label: label || id, x: Math.random() * (W - 40) + 20, y: Math.random() * (H - 40) + 20, vx: 0, vy: 0 };
    nodeMap[id] = node;
    nodes.push(node);
    return node;
  }
  const edges = [];

  const maxCorrs = Math.min(DATA.correlations.length, 60);
  for (let i = 0; i < maxCorrs; i++) {
    const c = DATA.correlations[i];
    const cNode = addNode(c.correlation_id, 'correlation', c.correlation_type);
    (c.linked_findings || []).forEach(id => { addNode(id, 'finding', id); edges.push([id, c.correlation_id]); });
    (c.linked_samples || []).forEach(id => { addNode(id, 'sample', id); edges.push([id, c.correlation_id]); });
    (c.linked_traffic || []).forEach(id => { addNode(id, 'traffic', id); edges.push([id, c.correlation_id]); });
    (c.linked_evidence || []).forEach(id => { addNode(id, 'evidence', id); edges.push([id, c.correlation_id]); });
  }

  if (nodes.length < 2) {
    ctx.clearRect(0, 0, W, H);
    ctx.fillStyle = '#8b949e';
    ctx.textAlign = 'center';
    ctx.font = '14px sans-serif';
    ctx.fillText('Not enough data for graph visualization', W / 2, H / 2);
    return;
  }

  const colors = { finding: '#f85149', sample: '#f0883e', traffic: '#58a6ff', evidence: '#3fb950', correlation: '#a371f7' };
  const sizes = { finding: 4, sample: 4, traffic: 4, evidence: 3, correlation: 7 };

  for (let iter = 0; iter < 400; iter++) {
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const dx = nodes[j].x - nodes[i].x, dy = nodes[j].y - nodes[i].y;
        let dist = Math.sqrt(dx * dx + dy * dy) || 1;
        const f = 2500 / (dist * dist);
        const fx = (dx / dist) * f, fy = (dy / dist) * f;
        nodes[i].vx -= fx; nodes[i].vy -= fy;
        nodes[j].vx += fx; nodes[j].vy += fy;
      }
    }
    edges.forEach(([a, b]) => {
      const na = nodeMap[a], nb = nodeMap[b];
      const dx = nb.x - na.x, dy = nb.y - na.y;
      const dist = Math.sqrt(dx * dx + dy * dy) || 1;
      const f = dist * 0.003;
      const fx = (dx / dist) * f, fy = (dy / dist) * f;
      na.vx += fx; na.vy += fy;
      nb.vx -= fx; nb.vy -= fy;
    });
    nodes.forEach(n => {
      n.vx += (W / 2 - n.x) * 0.0005;
      n.vy += (H / 2 - n.y) * 0.0005;
      n.vx *= 0.92; n.vy *= 0.92;
      n.x += n.vx; n.y += n.vy;
      n.x = Math.max(15, Math.min(W - 15, n.x));
      n.y = Math.max(15, Math.min(H - 15, n.y));
    });
  }

  ctx.clearRect(0, 0, W, H);
  edges.forEach(([a, b]) => {
    const na = nodeMap[a], nb = nodeMap[b];
    ctx.beginPath(); ctx.moveTo(na.x, na.y); ctx.lineTo(nb.x, nb.y);
    ctx.strokeStyle = 'rgba(139,148,158,0.15)'; ctx.lineWidth = 1; ctx.stroke();
  });
  nodes.forEach(n => {
    const r = sizes[n.type] || 4;
    ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, Math.PI * 2);
    ctx.fillStyle = colors[n.type] || '#8b949e'; ctx.fill();
    if (n.type === 'correlation') {
      ctx.strokeStyle = 'rgba(255,255,255,0.2)'; ctx.lineWidth = 2; ctx.stroke();
    }
    if (nodes.length < 80) {
      ctx.fillStyle = '#c9d1d9'; ctx.font = '10px sans-serif';
      ctx.fillText(n.label, n.x + r + 4, n.y + 3);
    }
  });
}

function renderVulnerabilities() {
  const container = document.getElementById('vulnerabilities-content');
  const vulns = DATA.vulnerabilities || [];
  if (!vulns.length) {
    container.innerHTML = '<div class="empty-state">No vulnerabilities detected.</div>';
    return;
  }
  let html = '<table><thead><tr><th>CVE</th><th>Type</th><th>Component</th><th>Trigger</th><th>Root Cause</th></tr></thead><tbody>';
  for (const v of vulns) {
    html += '<tr>';
    html += '<td><code>' + escapeHtml(v.suspected_cve || 'Unknown / 0-day') + '</code></td>';
    html += '<td>' + escapeHtml(v.vulnerability_type || '') + '</td>';
    html += '<td>' + escapeHtml(v.affected_component || '') + '</td>';
    html += '<td>' + escapeHtml(v.trigger_condition || '') + '</td>';
    html += '<td>' + escapeHtml(v.root_cause || '') + '</td>';
    html += '</tr>';
  }
  html += '</tbody></table>';
  container.innerHTML = html;
}

function renderBehavior() {
    const container = document.getElementById('behavior-content');
    const treeContainer = document.getElementById('process-tree-content');
    const events = DATA.behavior_events || [];
    if (events.length === 0) {
        container.innerHTML = '<p>No behavior events recorded.</p>';
        treeContainer.innerHTML = '';
        return;
    }
    let html = '<table class="data-table"><thead><tr><th>Time</th><th>Type</th><th>Process</th><th>PID</th><th>PPID</th><th>Details</th><th>Technique</th></tr></thead><tbody>';
    for (const ev of events) {
        html += '<tr>';
        html += '<td>' + (ev.timestamp_ms || '-') + '</td>';
        html += '<td>' + (ev.event_type || '-') + '</td>';
        html += '<td>' + escapeHtml(ev.process.image) + '</td>';
        html += '<td>' + ev.process.pid + '</td>';
        html += '<td>' + ev.process.ppid + '</td>';
        html += '<td>' + escapeHtml(JSON.stringify(ev.details)).substring(0, 80) + '</td>';
        html += '<td>' + (ev.llm_technique ? '<code>' + escapeHtml(ev.llm_technique) + '</code>' : '-') + '</td>';
        html += '</tr>';
    }
    html += '</tbody></table>';
    container.innerHTML = html;

    // Process tree
    const tree = {};
    for (const ev of events) {
        if (!tree[ev.process.ppid]) tree[ev.process.ppid] = [];
        tree[ev.process.ppid].push(ev);
    }
    let treeHtml = '<ul>';
    for (const [ppid, children] of Object.entries(tree)) {
        if (ppid === '0') continue;
        treeHtml += '<li>PPID ' + ppid + '<ul>';
        for (const child of children) {
            treeHtml += '<li>' + escapeHtml(child.process.image) + ' (PID ' + child.process.pid + ')</li>';
        }
        treeHtml += '</ul></li>';
    }
    treeHtml += '</ul>';
    treeContainer.innerHTML = treeHtml;
}

function renderTimeline() {
  if (!DATA.timeline.length) { document.getElementById('timeline-content').innerHTML = '<div class="empty-state">No timeline events.</div>'; return; }
  const events = [...DATA.timeline].sort((a, b) => {
    if (!a.timestamp && !b.timestamp) return 0;
    if (!a.timestamp) return 1;
    if (!b.timestamp) return -1;
    return a.timestamp - b.timestamp;
  });
  let html = '<div class="timeline">';
  events.forEach(e => {
    const time = e.timestamp ? new Date(e.timestamp * 1000).toLocaleString() : 'No timestamp';
    const cls = e.event_type || '';
    html += '<div class="timeline-event ' + cls + '">';
    html += '<div class="timeline-time">' + escapeHtml(time) + ' &middot; ' + escapeHtml(e.event_type || '') + ' &middot; ' + escapeHtml(e.confidence || '') + '</div>';
    html += '<div class="timeline-title">' + escapeHtml(e.title || '') + '</div>';
    if (e.evidence_refs && e.evidence_refs.length) {
      html += '<div class="timeline-meta">Evidence: ' + e.evidence_refs.map(r => '<code>' + escapeHtml(r) + '</code>').join(', ') + '</div>';
    }
    html += '</div>';
  });
  html += '</div>';
  document.getElementById('timeline-content').innerHTML = html;
}

document.addEventListener('DOMContentLoaded', () => {
  showTab('overview');
  renderOverview();
  renderExploitChains();
  renderTtpMapping();
  renderIocs();
  renderFindings();
  renderEvidence();
  renderCorrelations();
  renderTimeline();
  renderBehavior();
  renderVulnerabilities();
  document.getElementById('investigation-content').innerHTML = '<pre>' + escapeHtml(DATA.investigation || '') + '</pre>';

  // Set overview stats
  document.getElementById('stat-evidence').textContent = DATA.evidence_count || 0;
  document.getElementById('stat-findings').textContent = DATA.findings_count || 0;
  document.getElementById('stat-chains').textContent = DATA.exploit_chains_count || 0;
  document.getElementById('stat-ttp').textContent = DATA.ttp_mapped ? 'Yes' : 'No';

  const stages = Array.from(new Set(DATA.findings.map(f => f.attack_stage).filter(Boolean))).sort();
  const sel = document.getElementById('filter-stage');
  stages.forEach(s => { const opt = document.createElement('option'); opt.value = s; opt.textContent = s.replace(/_/g, ' '); sel.appendChild(opt); });

  const wm = document.querySelector('.watermark-text');
  if (wm) {
    const style = 'color:#58a6ff;font-weight:bold;';
    console.log('%cAPTIR DFIR Report', style);
    console.log('Case: ' + (DATA.case_id || 'unknown'));
    console.log('Generated: ' + (DATA.generated_at || 'unknown'));
    console.log('This document is confidential. Distribution without authorization is prohibited.');
  }
});

function renderExploitChains() {
  const container = document.getElementById('exploit-chains-content');
  if (!DATA.exploit_chains || !DATA.exploit_chains.length) {
    container.innerHTML = '<div class="empty-state">No exploit chains reconstructed. Run unified analysis with suspicious samples.</div>';
    return;
  }
  let html = '';
  DATA.exploit_chains.forEach(chain => {
    const sevClass = chain.confidence === 'high' ? 'severity-critical' : chain.confidence === 'medium' ? 'severity-high' : 'severity-medium';
    html += '<div style="background:var(--bg-secondary);border:1px solid var(--border);border-radius:8px;padding:16px;margin-bottom:16px;">';
    html += '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">';
    html += '<h3 style="margin:0;font-size:1rem;">' + escapeHtml(chain.chain_id) + '</h3>';
    html += '<span class="severity-badge ' + sevClass + '">' + escapeHtml(chain.confidence) + '</span>';
    html += '</div>';

    if (chain.vulnerability) {
      html += '<div style="margin-bottom:12px;padding:8px;background:rgba(248,81,73,0.08);border-radius:6px;">';
      html += '<strong>Vulnerability:</strong> ' + escapeHtml(chain.vulnerability.suspected_cve || 'Unknown / 0-day');
      html += ' (' + escapeHtml(chain.vulnerability.vulnerability_type) + ')<br>';
      html += '<small>' + escapeHtml(chain.vulnerability.affected_component) + ' — ' + escapeHtml(chain.vulnerability.trigger_condition) + '</small>';
      html += '</div>';
    }

    html += '<div class="timeline" style="padding-left:20px;">';
    chain.stages.forEach(stage => {
      html += '<div class="timeline-event">';
      html += '<div class="timeline-time">Stage ' + stage.stage_number + '</div>';
      html += '<div class="timeline-title">' + escapeHtml(stage.stage_name) + '</div>';
      html += '<div style="font-size:0.8rem;color:var(--text-secondary);margin-top:4px;">';
      html += '<code>' + escapeHtml(stage.technique_id) + '</code> ' + escapeHtml(stage.technique_name) + ' — ' + escapeHtml(stage.tactic);
      html += '</div>';
      if (stage.description) {
        html += '<div style="font-size:0.8rem;color:var(--text-secondary);margin-top:2px;">' + escapeHtml(stage.description) + '</div>';
      }
      html += '</div>';
    });
    html += '</div>';

    if (chain.narrative) {
      html += '<div style="margin-top:16px;padding:12px;background:rgba(88,166,255,0.08);border:1px solid rgba(88,166,255,0.25);border-radius:8px;font-size:0.9rem;line-height:1.6;">';
      html += '<div style="font-size:0.75rem;text-transform:uppercase;color:var(--accent);margin-bottom:6px;font-weight:600;letter-spacing:0.5px;">Attack Narrative</div>';
      html += escapeHtml(chain.narrative);
      html += '</div>';
    }

    html += '</div>';
  });
  container.innerHTML = html;
}

function renderTtpMapping() {
  const container = document.getElementById('ttp-mapping-content');
  const techniques = DATA.ttp_report && DATA.ttp_report.mitre_attack_mapping ? DATA.ttp_report.mitre_attack_mapping : [];
  if (!techniques.length) {
    container.innerHTML = '<div class="empty-state">No ATT&CK techniques mapped. Run reasoning layer for TTP extraction.</div>';
    return;
  }
  let html = '<table><thead><tr><th>Tactic</th><th>Technique</th><th>Procedures</th><th>Detection Logic</th></tr></thead><tbody>';
  techniques.forEach(t => {
    html += '<tr>';
    html += '<td>' + escapeHtml(t.tactic || '') + '</td>';
    html += '<td><code>' + escapeHtml(t.technique_id || '') + '</code><br><small>' + escapeHtml(t.technique_name || '') + '</small></td>';
    html += '<td>' + (t.procedures || []).map(p => escapeHtml(p)).join('<br>') + '</td>';
    html += '<td><small>' + escapeHtml(t.detection_logic || '') + '</small></td>';
    html += '</tr>';
  });
  html += '</tbody></table>';

  if (DATA.network_analysis && DATA.network_analysis.llm_narrative) {
    html += '<details><summary>Network Analysis Narrative</summary><div style="margin-top:8px;font-size:0.875rem;">' + escapeHtml(DATA.network_analysis.llm_narrative) + '</div></details>';
  }

  if (DATA.memory_analysis && DATA.memory_analysis.llm_narrative) {
    html += '<details><summary>Memory Analysis Narrative</summary><div style="margin-top:8px;font-size:0.875rem;">' + escapeHtml(DATA.memory_analysis.llm_narrative) + '</div></details>';
  }

  container.innerHTML = html;
}

function renderIocs() {
  const container = document.getElementById('iocs-content');
  const iocs = DATA.ttp_report && DATA.ttp_report.iocs ? DATA.ttp_report.iocs : [];
  if (!iocs.length) {
    container.innerHTML = '<div class="empty-state">No IoCs extracted.</div>';
    return;
  }
  let html = '<table><thead><tr><th>Type</th><th>Value</th><th>Context</th><th>Confidence</th></tr></thead><tbody>';
  iocs.forEach(ioc => {
    html += '<tr>';
    html += '<td><span class="severity-badge severity-high">' + escapeHtml(ioc.ioc_type || '') + '</span></td>';
    html += '<td><code>' + escapeHtml(ioc.value || '') + '</code></td>';
    html += '<td>' + escapeHtml(ioc.context || '') + '</td>';
    html += '<td>' + escapeHtml(ioc.confidence || '') + '</td>';
    html += '</tr>';
  });
  html += '</tbody></table>';
  container.innerHTML = html;
}
"#;

#[derive(Serialize)]
struct AttackNavigatorLayer {
    name: String,
    versions: AttackVersions,
    domain: String,
    description: String,
    techniques: Vec<AttackTechnique>,
    gradient: AttackGradient,
}

#[derive(Serialize)]
struct AttackVersions {
    attack: String,
    navigator: String,
}

#[derive(Serialize, Clone)]
struct AttackTechnique {
    technique_id: String,
    tactic: String,
    score: u8,
    comment: String,
    enabled: bool,
}

#[derive(Serialize)]
struct AttackGradient {
    colors: Vec<String>,
    min_value: u8,
    max_value: u8,
}

fn build_attack_navigator_layer(output: &crate::core::AnalysisOutput) -> Result<String, AptirError> {
    let mut techniques_map: std::collections::HashMap<(String, String), AttackTechnique> = std::collections::HashMap::new();

    // 1. ttp_report.mitre_attack_mapping
    if let Some(ttp) = &output.ttp_report {
        for mt in &ttp.mitre_attack_mapping {
            let key = (mt.technique_id.clone(), mt.tactic.clone());
            let comment = if mt.procedures.is_empty() {
                mt.detection_logic.clone()
            } else {
                format!("{} | Detection: {}", mt.procedures.join(", "), mt.detection_logic)
            };
            techniques_map.insert(key, AttackTechnique {
                technique_id: mt.technique_id.clone(),
                tactic: mt.tactic.clone(),
                score: 70,
                comment,
                enabled: true,
            });
        }
    }

    // 2. behavior_events with llm_technique
    for ev in &output.behavior_events {
        if let Some(ref tech) = ev.llm_technique {
            if let Some(tid) = extract_technique_id(tech) {
                let tactic = map_technique_to_tactic(&tid);
                let key = (tid.clone(), tactic.clone());
                let comment = format!("Behavior event: {:?} at {}", ev.event_type, ev.timestamp_ms);
                techniques_map.entry(key).or_insert(AttackTechnique {
                    technique_id: tid,
                    tactic,
                    score: 50,
                    comment,
                    enabled: true,
                });
            }
        }
    }

    // 3. findings with technique IDs
    for finding in &output.findings {
        if finding.technique.is_empty() { continue; }
        if let Some(tid) = extract_technique_id(&finding.technique) {
            let tactic = map_technique_to_tactic(&tid);
            let key = (tid.clone(), tactic.clone());
            let score = score_from_confidence(&finding.confidence).max(score_from_severity(&finding.severity));
            let comment = format!("Finding: {} (confidence: {}, severity: {})", finding.title, finding.confidence, finding.severity);
            techniques_map.entry(key).and_modify(|t| {
                if score > t.score { t.score = score; }
                write!(t.comment, "; {comment}").ok();
            }).or_insert(AttackTechnique {
                technique_id: tid,
                tactic,
                score,
                comment,
                enabled: true,
            });
        }
    }

    // 4. exploit_chains stages
    for chain in &output.exploit_chains {
        let chain_score = score_from_confidence(&chain.confidence);
        for stage in &chain.stages {
            if stage.technique_id.is_empty() { continue; }
            let tactic = if stage.tactic.is_empty() { map_technique_to_tactic(&stage.technique_id) } else { stage.tactic.clone() };
            let key = (stage.technique_id.clone(), tactic.clone());
            let comment = format!("Exploit chain {} stage {}: {}", chain.chain_id, stage.stage_number, stage.description);
            techniques_map.entry(key).and_modify(|t| {
                if chain_score > t.score { t.score = chain_score; }
                write!(t.comment, "; {comment}").ok();
            }).or_insert(AttackTechnique {
                technique_id: stage.technique_id.clone(),
                tactic,
                score: chain_score,
                comment,
                enabled: true,
            });
        }
    }

    let layer = AttackNavigatorLayer {
        name: "APTIR Analysis Layer".to_string(),
        versions: AttackVersions {
            attack: "16".to_string(),
            navigator: "5.1.0".to_string(),
        },
        domain: "enterprise-attack".to_string(),
        description: "Auto-generated from APTIR analysis".to_string(),
        techniques: techniques_map.into_values().collect(),
        gradient: AttackGradient {
            colors: vec!["#ffffff".to_string(), "#ff0000".to_string()],
            min_value: 0,
            max_value: 100,
        },
    };

    Ok(serde_json::to_string_pretty(&layer)?)
}

fn extract_technique_id(text: &str) -> Option<String> {
    let re = Regex::new(r"T\d{4}(?:\.\d{3})?").ok()?;
    re.find(text).map(|m| m.as_str().to_string())
}

fn map_technique_to_tactic(technique_id: &str) -> String {
    let base = technique_id.split('.').next().unwrap_or(technique_id);
    match base {
        "T1055" | "T1027" => "defense-evasion",
        "T1059" | "T1204" => "execution",
        "T1071" | "T1105" => "command-and-control",
        "T1566" => "initial-access",
        "T1574" => "persistence",
        "T1003" => "credential-access",
        _ => "discovery",
    }.to_string()
}

fn score_from_confidence(confidence: &str) -> u8 {
    match confidence.to_lowercase().as_str() {
        "critical" => 100,
        "high" => 80,
        "medium" => 60,
        "low" => 40,
        _ => 50,
    }
}

fn score_from_severity(severity: &str) -> u8 {
    match severity.to_lowercase().as_str() {
        "critical" => 100,
        "high" => 80,
        "medium" => 60,
        "low" => 40,
        _ => 50,
    }
}

fn build_process_mermaid(
    behavior_events: &[crate::core::BehaviorEvent],
    memory_analysis: Option<&MemoryAnalysis>,
    exploit_chains: &[ExploitChain],
    correlations: &[CorrelationRecord],
) -> String {
    if behavior_events.is_empty() {
        return "graph TD\n    NOTE[No behavior events recorded.]".to_string();
    }

    let mut lines = vec!["graph TD".to_string()];

    // Collect unique processes by PID (keep first occurrence)
    let mut processes: std::collections::HashMap<u32, &crate::core::BehaviorEvent> = std::collections::HashMap::new();
    for ev in behavior_events {
        processes.entry(ev.process.pid).or_insert(ev);
    }

    // Build nodes
    for (pid, ev) in &processes {
        let label = if let Some(ref tech) = ev.llm_technique {
            format!("{} (pid:{})<br/>{}", ev.process.image, pid, tech)
        } else {
            format!("{} (pid:{})", ev.process.image, pid)
        };
        lines.push(format!("    P{pid}[\"{label}\"]"));
    }

    // Build edges from PPID to PID
    let mut edges: std::collections::HashSet<String> = std::collections::HashSet::new();
    for ev in behavior_events {
        if ev.process.ppid != 0 && processes.contains_key(&ev.process.ppid) {
            edges.insert(format!("    P{} --> P{}", ev.process.ppid, ev.process.pid));
        }
    }
    for edge in edges {
        lines.push(edge);
    }

    // Highlight matched behavior chain processes
    let mut highlighted = std::collections::HashSet::new();
    for chain in exploit_chains {
        for stage in &chain.stages {
            for be_id in &stage.behavior_event_ids {
                if let Some(ev) = behavior_events.iter().find(|e| &e.event_id == be_id) {
                    highlighted.insert(ev.process.pid);
                }
            }
        }
    }
    for corr in correlations {
        for be_id in &corr.linked_behavior_events {
            if let Some(ev) = behavior_events.iter().find(|e| &e.event_id == be_id) {
                highlighted.insert(ev.process.pid);
            }
        }
    }

    if !highlighted.is_empty() {
        lines.push("    classDef chainHighlight fill:#f0883e,color:#fff".to_string());
        let pids: Vec<String> = highlighted.iter().map(|p| format!("P{p}")).collect();
        lines.push(format!("    class {} chainHighlight", pids.join(",")));
    }

    // Memory analysis: injected/hollowed processes
    if let Some(mem) = memory_analysis {
        let mut injected = std::collections::HashSet::new();
        for proc in &mem.processes {
            if proc.is_injected || proc.has_hollowed_process {
                injected.insert(proc.pid);
            }
        }
        if !injected.is_empty() {
            lines.push("    classDef injected fill:#f00,color:#fff".to_string());
            let pids: Vec<String> = injected.iter().map(|p| format!("P{p}")).collect();
            lines.push(format!("    class {} injected", pids.join(",")));
        }
    }

    lines.join("\n")
}

fn build_network_mermaid(network_analysis: Option<&NetworkAnalysis>) -> String {
    let Some(net) = network_analysis else { return "graph LR\n    NOTE[No network analysis available.]".to_string() };

    if net.flows.is_empty() && net.dns_queries.is_empty() {
        return "graph LR\n    NOTE[No network flows recorded.]".to_string();
    }

    let mut lines = vec!["graph LR".to_string()];
    let mut node_ids: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut suspicious: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut dst_counter = 0;

    // Collect internal hosts
    let mut internal_hosts: std::collections::HashSet<String> = std::collections::HashSet::new();
    for flow in &net.flows {
        if is_rfc1918(&flow.src_ip) {
            internal_hosts.insert(flow.src_ip.clone());
        }
    }

    // Create internal host nodes
    let internal_list: Vec<String> = internal_hosts.into_iter().collect();
    for (i, ip) in internal_list.iter().enumerate() {
        let id = format!("HOST{i}");
        let label = if internal_list.len() == 1 {
            "Infected Host".to_string()
        } else {
            ip.clone()
        };
        node_ids.insert(ip.clone(), id.clone());
        lines.push(format!(r#"    {id}["{label}"]"#));
    }

    // If no internal hosts but we have data, create a default host
    let default_host = if internal_list.is_empty() {
        lines.push(r#"    HOST["Infected Host"]"#.to_string());
        "HOST".to_string()
    } else {
        node_ids.get(&internal_list[0]).cloned().unwrap_or_else(|| "HOST".to_string())
    };

    // Determine suspicious destinations
    let mut suspicious_ips: std::collections::HashSet<String> = std::collections::HashSet::new();
    for dns in &net.dns_queries {
        if dns.is_dga {
            for ip in &dns.response_ips {
                suspicious_ips.insert(ip.clone());
            }
        }
    }
    for feat in &net.suspicious_features {
        suspicious_ips.insert(feat.clone());
    }
    for ioc in &net.iocs {
        suspicious_ips.insert(ioc.value.clone());
    }

    // Flows
    for flow in &net.flows {
        if is_rfc1918(&flow.dst_ip) {
            continue; // skip internal-to-internal
        }

        let src_id = if is_rfc1918(&flow.src_ip) {
            node_ids.get(&flow.src_ip).cloned().unwrap_or_else(|| default_host.clone())
        } else {
            default_host.clone()
        };

        let dst_id = format!("DST{dst_counter}");
        dst_counter += 1;

        // TLS matching
        let mut tls_info = String::new();
        for tls in &net.tls_handshakes {
            if tls.dst_ip == flow.dst_ip && tls.dst_port == flow.dst_port {
                if !tls.sni.is_empty() {
                    tls_info = format!("{}<br/>JA3: {}", tls.sni, tls.ja3_hash);
                } else if !tls.ja3_hash.is_empty() {
                    tls_info = format!("JA3: {}", tls.ja3_hash);
                }
                break;
            }
        }

        let dst_label = if tls_info.is_empty() {
            format!("{}<br/>{}/{}", flow.dst_ip, flow.dst_port, flow.protocol)
        } else {
            format!("{}<br/>{}<br/>{}/{}", flow.dst_ip, tls_info, flow.dst_port, flow.protocol)
        };

        lines.push(format!(r#"    {dst_id}["{dst_label}"]"#));
        lines.push(format!(r#"    {} -->|"{}/{}"| {}"#, src_id, flow.dst_port, flow.protocol, dst_id));

        if suspicious_ips.contains(&flow.dst_ip) {
            suspicious.insert(dst_id);
        }
    }

    // DNS queries
    for dns in &net.dns_queries {
        let dns_id = format!("DNS{dst_counter}");
        dst_counter += 1;
        let label = format!("{}<br/>type: {}", dns.query_name, dns.query_type);
        lines.push(format!(r#"    {dns_id}["{label}"]"#));
        lines.push(format!(r#"    {default_host} -->|"DNS"| {dns_id}"#));

        if dns.is_dga {
            suspicious.insert(dns_id);
        }
    }

    if !suspicious.is_empty() {
        lines.push("    classDef suspicious stroke:#f00,stroke-width:3px,fill:#300,color:#fff".to_string());
        lines.push(format!("    class {} suspicious", suspicious.into_iter().collect::<Vec<_>>().join(",")));
    }

    lines.join("\n")
}

fn is_rfc1918(ip: &str) -> bool {
    if let Some(octets) = parse_ipv4(ip) {
        if octets[0] == 10 { return true; }
        if octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31 { return true; }
        if octets[0] == 192 && octets[1] == 168 { return true; }
    }
    false
}

fn parse_ipv4(ip: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() != 4 { return None; }
    let mut octets = [0u8; 4];
    for i in 0..4 {
        octets[i] = parts[i].parse().ok()?;
    }
    Some(octets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{AnalysisOutput, MappedTechnique, TtpReport};

    #[test]
    fn test_attack_navigator_json_generation() {
        let mut output = AnalysisOutput::default();
        let mut report = TtpReport::default();
        report.mitre_attack_mapping.push(MappedTechnique {
            tactic: "defense-evasion".to_string(),
            technique_id: "T1055".to_string(),
            technique_name: "Process Injection".to_string(),
            procedures: vec!["Hollowed svchost.exe".to_string()],
            data_sources: vec!["Process monitoring".to_string()],
            detection_logic: "Memory mismatch".to_string(),
        });
        output.ttp_report = Some(report);

        let json = build_attack_navigator_layer(&output).unwrap();
        assert!(json.contains("T1055"));
        assert!(json.contains("defense-evasion"));
        assert!(json.contains("APTIR Analysis Layer"));
    }

    #[test]
    fn test_extract_technique_id() {
        assert_eq!(extract_technique_id("T1055"), Some("T1055".to_string()));
        assert_eq!(extract_technique_id("Process injection T1055.012 technique"), Some("T1055.012".to_string()));
        assert_eq!(extract_technique_id("No technique here"), None);
    }

    #[test]
    fn test_map_technique_to_tactic() {
        assert_eq!(map_technique_to_tactic("T1055"), "defense-evasion");
        assert_eq!(map_technique_to_tactic("T1059"), "execution");
        assert_eq!(map_technique_to_tactic("T9999"), "discovery");
    }

    #[test]
    fn test_score_mapping() {
        assert_eq!(score_from_confidence("critical"), 100);
        assert_eq!(score_from_confidence("high"), 80);
        assert_eq!(score_from_confidence("medium"), 60);
        assert_eq!(score_from_confidence("low"), 40);
        assert_eq!(score_from_confidence("unknown"), 50);
        assert_eq!(score_from_severity("critical"), 100);
    }

    #[test]
    fn test_is_rfc1918() {
        assert!(is_rfc1918("10.0.0.1"));
        assert!(is_rfc1918("172.16.0.1"));
        assert!(is_rfc1918("192.168.1.1"));
        assert!(!is_rfc1918("8.8.8.8"));
        assert!(!is_rfc1918("1.1.1.1"));
    }
}
