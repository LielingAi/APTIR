use crate::core::{
    AptirError, AttackerProfile, BehaviorEvent, CorrelationRecord, EvidenceRecord, ExploitChain,
    Finding, IndicatorOfCompromise, MappedTechnique, MemoryAnalysis, NetworkAnalysis, ParsedSample, TtpReport,
};
use crate::skills::llm_client::LlmClient;
use crate::util::now_unix_secs;
use crate::vault::CaseVault;
use log::warn;
use std::fmt::Write;

pub struct ReasoningLayer;

pub struct ReasoningLayerOutput {
    pub report: TtpReport,
}

impl ReasoningLayer {
    #[allow(clippy::too_many_arguments)]
    pub fn run(
        vault: &CaseVault,
        llm: Option<&LlmClient>,
        evidence: &[EvidenceRecord],
        findings: &[Finding],
        behavior: &[BehaviorEvent],
        correlations: &[CorrelationRecord],
        chains: &[ExploitChain],
        network_analysis: Option<&NetworkAnalysis>,
        memory_analysis: Option<&MemoryAnalysis>,
        parsed_samples: &[(String, ParsedSample)],
    ) -> ReasoningLayerOutput {
        // Build deterministic TTP report first (always works, no LLM needed)
        let mut report = build_deterministic_ttp_report(
            vault, evidence, findings, behavior, correlations, chains,
        );

        // LLM enhancement: if available, enrich narrative and suggest detections
        if let Some(client) = llm {
            if let Err(e) = enhance_with_llm(&mut report, client, evidence, findings, behavior, chains, network_analysis, memory_analysis, parsed_samples) {
                warn!("    [reasoning] LLM enhancement failed: {e}");
            }
        }

        ReasoningLayerOutput { report }
    }
}

fn build_deterministic_ttp_report(
    vault: &CaseVault,
    _evidence: &[EvidenceRecord],
    findings: &[Finding],
    _behavior: &[BehaviorEvent],
    correlations: &[CorrelationRecord],
    chains: &[ExploitChain],
) -> TtpReport {
    let mut report = TtpReport {
        case_id: vault.case_id.clone(),
        generated_at: now_unix_secs(),
        exploit_chains: chains.to_vec(),
        attacker_profile: None,
        sophistication: "unknown".to_string(),
        threat_level: "unknown".to_string(),
        mitre_attack_mapping: Vec::new(),
        iocs: Vec::new(),
        recommended_detections: Vec::new(),
        recommended_mitigations: Vec::new(),
        confidence_summary: "deterministic".to_string(),
    };

    // --- Map techniques from findings ---
    let mut technique_map: std::collections::HashMap<String, MappedTechnique> =
        std::collections::HashMap::new();

    for finding in findings {
        if finding.technique.is_empty() {
            continue;
        }
        let key = finding.technique.clone();
        technique_map
            .entry(key.clone())
            .and_modify(|t| {
                if !t.procedures.contains(&finding.title) {
                    t.procedures.push(finding.title.clone());
                }
                for ev in &finding.evidence_refs {
                    if !t.data_sources.contains(ev) {
                        t.data_sources.push(ev.clone());
                    }
                }
            })
            .or_insert(MappedTechnique {
                tactic: finding.attack_stage.clone(),
                technique_id: key.clone(),
                technique_name: finding.description.clone(),
                procedures: vec![finding.title.clone()],
                data_sources: finding.evidence_refs.clone(),
                detection_logic: format!(
                    "Detect when {} indicators are observed",
                    finding.technique
                ),
            });
    }

    // Add techniques from exploit chains
    for chain in chains {
        for stage in &chain.stages {
            let key = stage.technique_id.clone();
            technique_map
                .entry(key.clone())
                .and_modify(|t| {
                    if !t.procedures.contains(&stage.stage_name) {
                        t.procedures.push(stage.stage_name.clone());
                    }
                })
                .or_insert(MappedTechnique {
                    tactic: stage.tactic.clone(),
                    technique_id: key,
                    technique_name: stage.technique_name.clone(),
                    procedures: vec![stage.stage_name.clone()],
                    data_sources: stage.evidence_ids.clone(),
                    detection_logic: format!(
                        "Detect {} activity in {}",
                        stage.technique_name, stage.tactic
                    ),
                });
        }
    }

    report.mitre_attack_mapping = technique_map.into_values().collect();

    // --- Extract IoCs ---
    let mut ioc_set: std::collections::HashSet<String> = std::collections::HashSet::new();

    for finding in findings {
        for ioc in &finding.iocs_extracted {
            let key = format!("{}:{}", ioc.ioc_type, ioc.value);
            if ioc_set.insert(key) {
                report.iocs.push(IndicatorOfCompromise {
                    ioc_type: ioc.ioc_type.clone(),
                    value: ioc.value.clone(),
                    context: ioc.context.clone(),
                    confidence: finding.confidence.clone(),
                    first_seen: None,
                });
            }
        }
    }

    // Extract URLs from correlations
    for corr in correlations {
        if corr.correlation_type == "known_cve_exploit_chain" {
            // CVE itself is an indicator context
            report.iocs.push(IndicatorOfCompromise {
                ioc_type: "cve".to_string(),
                value: corr.key.clone(),
                context: corr.description.clone(),
                confidence: corr.confidence.clone(),
                first_seen: None,
            });
        }
    }

    // Extract PE strings as IoCs (placeholder for future enrichment)
    for _chain in &report.exploit_chains {
        // TODO: extract URLs/IPs from chain narrative or associated evidence
    }

    // --- Determine sophistication ---
    let mut sophistication_score = 0i32;

    // +3: 0-day or unknown CVE
    if chains.iter().any(|c| {
        c.vulnerability
            .as_ref()
            .is_some_and(|v| v.suspected_cve.is_none())
    }) {
        sophistication_score += 3;
    }

    // +2: multi-stage chain (3+ stages)
    if chains.iter().any(|c| c.stages.len() >= 3) {
        sophistication_score += 2;
    }

    // +2: persistence mechanisms present
    if chains.iter().any(|c| !c.persistence.is_empty()) {
        sophistication_score += 2;
    }

    // +2: anti-analysis indicators (packed, WX section, high entropy overlay)
    // Check correlations for "static_dynamic_mismatch" or findings for packed indicators
    if correlations
        .iter()
        .any(|c| c.correlation_type == "static_dynamic_mismatch")
    {
        sophistication_score += 2;
    }

    // +1: known APT CVEs (e.g., CVE-2017-11882 is often used by APT groups)
    let apt_cves = ["CVE-2017-11882", "CVE-2021-40444", "CVE-2023-36884"];
    let has_apt_cve = findings.iter().any(|f| {
        f.suspected_cves
            .iter()
            .any(|cve| apt_cves.contains(&cve.as_str()))
    });
    if has_apt_cve {
        sophistication_score += 1;
    }

    // +1: custom shellcode / injection APIs
    if findings.iter().any(|f| {
        f.title.contains("Shellcode") || f.title.contains("Process Injection")
    }) {
        sophistication_score += 1;
    }

    report.sophistication = match sophistication_score {
        0..=1 => "script_kiddie",
        2..=4 => "commodity",
        5..=7 => "organized_crime",
        _ => "apt",
    }
    .to_string();

    // --- Determine threat level ---
    let mut threat_score = 0i32;

    // +3: any critical severity finding
    if findings.iter().any(|f| f.severity == "critical") {
        threat_score += 3;
    }

    // +2: any high severity finding
    if findings.iter().any(|f| f.severity == "high") {
        threat_score += 2;
    }

    // +2: 0-day indicator
    if chains.iter().any(|c| {
        c.vulnerability
            .as_ref()
            .is_some_and(|v| v.suspected_cve.is_none())
    }) {
        threat_score += 2;
    }

    // +1: multi-stage
    if chains.iter().any(|c| c.stages.len() >= 3) {
        threat_score += 1;
    }

    // +1: C2 indicators present
    if correlations.iter().any(|c| {
        c.correlation_type == "c2_communication" || c.key.contains("http")
    }) {
        threat_score += 1;
    }

    report.threat_level = match threat_score {
        0..=1 => "low",
        2..=4 => "medium",
        5..=7 => "high",
        _ => "critical",
    }
    .to_string();

    // --- Generate attacker profile ---
    report.attacker_profile = Some(generate_attacker_profile(
        &report.sophistication,
        &report.threat_level,
        chains,
        findings,
    ));

    // --- Generate detection recommendations ---
    for chain in chains {
        for stage in &chain.stages {
            match stage.tactic.as_str() {
                "initial_access" => {
                    report.recommended_detections.push(format!(
                        "email_filter: block attachments with {} extensions",
                        stage.technique_name
                    ));
                }
                "execution" => {
                    report.recommended_detections.push(format!(
                        "edr: alert on {} execution via {}",
                        stage.stage_name, stage.technique_id
                    ));
                }
                "defense_evasion" => {
                    report.recommended_detections.push(format!(
                        "edr: detect {} in process memory",
                        stage.stage_name
                    ));
                }
                "command_and_control" => {
                    report.recommended_detections.push(format!(
                        "network: monitor for {} beacon patterns",
                        stage.technique_id
                    ));
                }
                "persistence" => {
                    report.recommended_detections.push(format!(
                        "siem: monitor registry/run keys for {} modifications",
                        stage.stage_name
                    ));
                }
                _ => {}
            }
        }
    }
    // Deduplicate
    report.recommended_detections.sort();
    report.recommended_detections.dedup();

    // --- Generate mitigation recommendations ---
    let mut mitigations = vec![
        "Disable Office macros from untrusted sources".to_string(),
        "Enable Attack Surface Reduction (ASR) rules".to_string(),
        "Implement application allowlisting".to_string(),
    ];

    for chain in chains {
        if chain
            .stages
            .iter()
            .any(|s| s.stage_name.contains("Equation Native"))
        {
            mitigations.push("Uninstall Microsoft Equation Editor (EQNEDT32.EXE)".to_string());
        }
        if chain.stages.iter().any(|s| s.stage_name.contains("Macro")) {
            mitigations.push("Block VBA macros in Office documents from the internet".to_string());
        }
        if chain.stages.iter().any(|s| s.stage_name.contains("DDE")) {
            mitigations.push("Disable DDEAUTO in Office via Group Policy".to_string());
        }
        if chain
            .stages
            .iter()
            .any(|s| s.stage_name.contains("Process Injection"))
        {
            mitigations.push("Enable Credential Guard and LSASS protection".to_string());
        }
    }

    mitigations.sort();
    mitigations.dedup();
    report.recommended_mitigations = mitigations;

    if !chains.is_empty() {
        report.confidence_summary = format!(
            "{} exploit chain(s) reconstructed with {} confidence",
            chains.len(),
            if chains.iter().any(|c| c.confidence == "high") {
                "high"
            } else {
                "medium"
            }
        );
    }

    report
}

fn generate_attacker_profile(
    sophistication: &str,
    threat_level: &str,
    chains: &[ExploitChain],
    findings: &[Finding],
) -> AttackerProfile {
    let mut hints = Vec::new();

    hints.push(format!("Sophistication: {sophistication}"));
    hints.push(format!("Threat level: {threat_level}"));

    let cves: Vec<String> = findings
        .iter()
        .flat_map(|f| f.suspected_cves.clone())
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();
    if !cves.is_empty() {
        hints.push(format!("Known CVE arsenal: {}", cves.join(", ")));
    }

    let tactics: Vec<String> = chains
        .iter()
        .flat_map(|c| c.stages.iter().map(|s| s.tactic.clone()))
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();
    if !tactics.is_empty() {
        hints.push(format!("Tactics covered: {}", tactics.join(", ")));
    }

    let entry_points: Vec<String> = chains
        .iter()
        .map(|c| match &c.entry_point {
            crate::core::EntryPoint::PhishingAttachment { file_type, .. } => {
                format!("phishing ({file_type})")
            }
            crate::core::EntryPoint::WebExploit { url, .. } => {
                format!("drive-by ({url})")
            }
            crate::core::EntryPoint::USBRemovableMedia { device_id } => {
                format!("USB ({device_id})")
            }
            crate::core::EntryPoint::SupplyChain { compromised_component } => {
                format!("supply-chain ({compromised_component})")
            }
            crate::core::EntryPoint::PhysicalAccess => "physical-access".to_string(),
            crate::core::EntryPoint::Unknown => "unknown".to_string(),
        })
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();
    if !entry_points.is_empty() {
        hints.push(format!("Entry vectors: {}", entry_points.join(", ")));
    }

    AttackerProfile {
        actor_type: sophistication.to_string(),
        attribution_hints: hints,
    }
}

#[allow(clippy::too_many_arguments)]
fn enhance_with_llm(
    report: &mut TtpReport,
    llm: &LlmClient,
    evidence: &[EvidenceRecord],
    findings: &[Finding],
    behavior: &[BehaviorEvent],
    chains: &[ExploitChain],
    network_analysis: Option<&NetworkAnalysis>,
    memory_analysis: Option<&MemoryAnalysis>,
    parsed_samples: &[(String, ParsedSample)],
) -> Result<(), AptirError> {
    let prompt = build_ttp_llm_prompt(report, evidence, findings, behavior, chains, network_analysis, memory_analysis, parsed_samples);
    let response = llm.query(&prompt)?;

    let trimmed = response.trim();
    if trimmed.is_empty() || trimmed.len() <= 50 {
        return Ok(());
    }

    // 1. Primary: JSON mapping {"narratives": {"CHAIN-PE-001": "...", ...}}
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if let Some(obj) = val.get("narratives").and_then(|v| v.as_object()) {
            for (chain_id, narrative_val) in obj {
                if let Some(narrative) = narrative_val.as_str() {
                    if let Some(chain) = report.exploit_chains.iter_mut().find(|c| c.chain_id == *chain_id) {
                        chain.narrative = narrative.to_string();
                    }
                }
            }
            return Ok(());
        }
    }

    // 2. Fallback: regex to find Chain (CHAIN-[^:]+):\s*(.+?)(?=Chain|$) blocks
    let re = regex::Regex::new(r"Chain\s*\((CHAIN-[^)]+)\):\s*([^
]*)").expect("valid regex");
    let mut matched = false;
    for cap in re.captures_iter(trimmed) {
        let chain_id = cap[1].trim().to_string();
        let narrative = cap[2].trim().to_string();
        if let Some(chain) = report.exploit_chains.iter_mut().find(|c| c.chain_id == chain_id) {
            chain.narrative = narrative;
            matched = true;
        }
    }
    if matched {
        return Ok(());
    }

    // 3. Last resort: if only one chain, apply the whole response
    if report.exploit_chains.len() == 1 {
        report.exploit_chains[0].narrative = trimmed.to_string();
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_ttp_llm_prompt(
    _report: &TtpReport,
    evidence: &[EvidenceRecord],
    findings: &[Finding],
    behavior: &[BehaviorEvent],
    chains: &[ExploitChain],
    network_analysis: Option<&NetworkAnalysis>,
    memory_analysis: Option<&MemoryAnalysis>,
    parsed_samples: &[(String, ParsedSample)],
) -> String {
    let mut prompt = String::new();
    prompt.push_str(
        "You are a senior threat intelligence analyst. Review the following investigation data and provide a comprehensive threat assessment.\n\n",
    );

    prompt.push_str("## Exploit Chains\n");
    for chain in chains {
        writeln!(prompt, "- {} (confidence: {})", chain.chain_id, chain.confidence).ok();
        for stage in &chain.stages {
            writeln!(prompt, "  Stage {}: {} ({} - {})",
                stage.stage_number, stage.stage_name, stage.technique_id, stage.tactic
            ).ok();
        }
        if let Some(ref vuln) = chain.vulnerability {
            writeln!(prompt, "  Vulnerability: {} ({}), trigger: {}",
                vuln.suspected_cve.as_deref().unwrap_or("unknown/0-day"),
                vuln.vulnerability_type,
                vuln.trigger_condition
            ).ok();
        }
    }

    prompt.push_str("\n## Findings\n");
    for finding in findings.iter().take(20) {
        writeln!(prompt, "- [{}] {} ({}): {}",
            finding.severity, finding.finding_id, finding.technique, finding.title
        ).ok();
    }

    prompt.push_str("\n## Evidence\n");
    for record in evidence.iter().take(10) {
        writeln!(prompt, "- {} [{}] {}", record.evidence_id, record.evidence_type, record.title).ok();
    }

    prompt.push_str("\n## Parsed Samples (with LLM assessments)\n");
    for (evid, sample) in parsed_samples.iter().take(10) {
        let summary = match sample {
            ParsedSample::Pe(pe) => format!("PE packed={} apis={}", pe.is_packed, pe.suspicious_apis.len()),
            ParsedSample::Pdf(pdf) => format!("PDF js={} urls={}", pdf.has_embedded_javascript, pdf.urls.len()),
            ParsedSample::Office(off) => format!("Office macros={} links={}", off.has_macros, off.external_links.len()),
            ParsedSample::Elf(elf) => format!("ELF arch={} wx={}", elf.architecture, elf.has_wx_segment),
            ParsedSample::Macho(macho) => format!("Mach-O arch={} sig={}", macho.architecture, macho.has_code_signature),
            ParsedSample::Other { file_type, note } => format!("Other({file_type}): {note}"),
        };
        let assessment = match sample {
            ParsedSample::Pe(pe) => pe.llm_assessment.as_deref().unwrap_or(""),
            ParsedSample::Pdf(pdf) => pdf.llm_assessment.as_deref().unwrap_or(""),
            ParsedSample::Office(off) => off.llm_assessment.as_deref().unwrap_or(""),
            ParsedSample::Elf(elf) => elf.llm_assessment.as_deref().unwrap_or(""),
            ParsedSample::Macho(macho) => macho.llm_assessment.as_deref().unwrap_or(""),
            ParsedSample::Other { .. } => "",
        };
        write!(prompt, "- {evid}: {summary}").ok();
        if !assessment.is_empty() {
            write!(prompt, " | LLM: {}", assessment.chars().take(80).collect::<String>()).ok();
        }
        prompt.push('\n');
    }

    prompt.push_str("\n## Behavior Events (with LLM techniques)\n");
    for event in behavior.iter().take(15) {
        let technique = event.llm_technique.as_deref().unwrap_or("");
        write!(prompt, "- {} | {} | pid={} ppid={} type={:?}",
            event.event_id, event.process.image, event.process.pid, event.process.ppid, event.event_type
        ).ok();
        if !technique.is_empty() {
            write!(prompt, " | technique={technique}").ok();
        }
        prompt.push('\n');
    }

    if let Some(net) = network_analysis {
        write!(prompt, "\n## Network Analysis\n- Flows: {}\n", net.flows.len()).ok();
        let suspicious_dns: Vec<_> = net.dns_queries.iter().filter(|d| d.is_dga).take(5).map(|d| d.query_name.clone()).collect();
        if !suspicious_dns.is_empty() {
            writeln!(prompt, "- Suspicious DNS: {}", suspicious_dns.join(", ")).ok();
        }
        let hosts: Vec<_> = net.http_requests.iter().take(5).map(|h| format!("{} {}", h.method, h.host)).collect();
        if !hosts.is_empty() {
            writeln!(prompt, "- HTTP requests: {}", hosts.join(", ")).ok();
        }
        if !net.suspicious_features.is_empty() {
            writeln!(prompt, "- Suspicious features: {}", net.suspicious_features.iter().take(5).cloned().collect::<Vec<_>>().join(", ")).ok();
        }
    }

    if let Some(mem) = memory_analysis {
        write!(prompt, "\n## Memory Analysis\n- Processes: {}\n", mem.processes.len()).ok();
        let injected: Vec<_> = mem.processes.iter().filter(|p| p.is_injected || p.has_hollowed_process).map(|p| p.name.clone()).collect();
        if !injected.is_empty() {
            writeln!(prompt, "- Injected/hollowed processes: {}", injected.join(", ")).ok();
        }
        if !mem.injected_modules.is_empty() {
            writeln!(prompt, "- Injected modules: {}", mem.injected_modules.iter().take(5).cloned().collect::<Vec<_>>().join(", ")).ok();
        }
        if !mem.suspicious_regions.is_empty() {
            writeln!(prompt, "- Suspicious regions: {}", mem.suspicious_regions.len()).ok();
        }
    }

    prompt.push_str("\nProvide:\n");
    if chains.len() > 1 {
        prompt.push_str("Return a JSON mapping of narratives per chain:\n");
        prompt.push_str("{\"narratives\": {\"CHAIN-PE-001\": \"...\", \"CHAIN-PDF-002\": \"...\"}}\n");
    } else {
        prompt.push_str("1. A one-paragraph attack narrative\n");
        prompt.push_str("2. The most likely attacker intent\n");
        prompt.push_str("3. Recommended priority actions\n");
        prompt.push_str("4. Cross-dimensional timeline reconstruction (how do network, memory, static, and dynamic evidence fit together chronologically)\n");
        prompt.push_str("5. Attribution assessment (nation-state, crimeware, insider, or unknown)\n");
    }

    prompt
}
