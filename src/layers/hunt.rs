use crate::core::{AptirError, EvidenceRecord, Finding, ParsedSample};
use crate::rules::exploit_chain;
use crate::skills::llm_client::LlmClient;
use crate::vault::CaseVault;
use log::{info, warn};
use std::fmt::Write;

pub struct HuntLayer;

pub struct HuntLayerOutput {
    pub findings: Vec<Finding>,
}

impl HuntLayer {
    pub fn run(
        vault: &CaseVault,
        llm: Option<&LlmClient>,
        evidence: &[EvidenceRecord],
        parsed_samples: &[(String, ParsedSample)],
    ) -> Result<HuntLayerOutput, AptirError> {
        // Step 1: Run existing hunt engine (deterministic IOC/YARA matching)
        let base_count = crate::hunt::run(vault)?;
        info!("    hunt: {base_count} base finding(s)");

        let mut findings = vault.read_findings().unwrap_or_default();

        // Step 2: Load exploit chain rules
        let exp_rules = exploit_chain::resolve_rules();
        info!("    exploit chain rules: {} loaded", exp_rules.len());

        // Step 3: Parse samples and match against exploit chain rules
        let mut exp_findings = Vec::new();
        for record in evidence {
            let path = vault.absolute_evidence_path(record);
            let Ok(bytes) = std::fs::read(&path) else { continue };

            // Try to parse as sample
            if let Some(parsed) = crate::layers::evidence::try_parse_sample(&bytes, &record.title) {
                let matches = exploit_chain::match_sample(
                    &record.evidence_id,
                    &record.title,
                    &parsed,
                    &exp_rules,
                );
                if !matches.is_empty() {
                    info!(
                        "      {}: {} exploit chain match(es)",
                        record.evidence_id,
                        matches.len()
                    );
                    let new_findings = exploit_chain::matches_to_findings(
                        &record.evidence_id,
                        &matches,
                        findings.len() + exp_findings.len(),
                    );
                    exp_findings.extend(new_findings);
                }
            }
        }

        let has_exp_findings = !exp_findings.is_empty();
        if has_exp_findings {
            info!(
                "    exploit chain findings: {} added",
                exp_findings.len()
            );
            findings.extend(exp_findings);
        }

        // Step 4: LLM enhancement - ask for missed techniques
        if let Some(client) = llm {
            let prompt = build_hunt_llm_prompt(&findings, parsed_samples);
            match client.query(&prompt) {
                Ok(response) => {
                    let extra = parse_llm_findings(&response, findings.len());
                    if !extra.is_empty() {
                        info!("    hunt: {} LLM finding(s) added", extra.len());
                        findings.extend(extra);
                    }
                }
                Err(e) => {
                    warn!("    [hunt] LLM warning: {e}");
                }
            }
        }

        if has_exp_findings || !findings.is_empty() {
            vault.write_findings(&findings)?;
        }

        Ok(HuntLayerOutput { findings })
    }
}

fn build_hunt_llm_prompt(findings: &[Finding], parsed_samples: &[(String, ParsedSample)]) -> String {
    let mut prompt = String::new();
    prompt.push_str("You are a senior threat hunter. Given the following findings and sample features, identify any additional MITRE ATT&CK techniques or suspicious patterns that deterministic rules may have missed.\n\n");
    prompt.push_str("Return JSON in this exact format:\n");
    prompt.push_str("{\"findings\": [{\"severity\": \"...\", \"title\": \"...\", \"technique\": \"...\", \"description\": \"...\"}]}\n\n");
    prompt.push_str("Allowed severities: low, medium, high, critical.\n\n");

    prompt.push_str("## Existing Findings\n");
    for f in findings.iter().take(20) {
        writeln!(prompt, "- [{}] {} ({}): {}", f.severity, f.finding_id, f.technique, f.title).ok();
    }

    prompt.push_str("\n## Parsed Samples\n");
    for (evid, sample) in parsed_samples.iter().take(10) {
        let summary = sample_summary(sample);
        writeln!(prompt, "- {evid}: {summary}").ok();
    }

    prompt.push_str("\nIdentify any missed techniques or patterns. Be concise.\n");
    prompt
}

fn sample_summary(sample: &ParsedSample) -> String {
    match sample {
        ParsedSample::Pe(pe) => {
            let mut s = format!("PE packed={} apis={}", pe.is_packed, pe.suspicious_apis.len());
            if let Some(ref assessment) = pe.llm_assessment {
                write!(s, " | LLM: {}", assessment.chars().take(100).collect::<String>()).ok();
            }
            s
        }
        ParsedSample::Pdf(pdf) => {
            let mut s = format!("PDF js={} urls={}", pdf.has_embedded_javascript, pdf.urls.len());
            if let Some(ref assessment) = pdf.llm_assessment {
                write!(s, " | LLM: {}", assessment.chars().take(100).collect::<String>()).ok();
            }
            s
        }
        ParsedSample::Office(off) => {
            let mut s = format!("Office macros={} links={}", off.has_macros, off.external_links.len());
            if let Some(ref assessment) = off.llm_assessment {
                write!(s, " | LLM: {}", assessment.chars().take(100).collect::<String>()).ok();
            }
            s
        }
        ParsedSample::Elf(elf) => {
            let mut s = format!("ELF arch={} wx={}", elf.architecture, elf.has_wx_segment);
            if let Some(ref assessment) = elf.llm_assessment {
                write!(s, " | LLM: {}", assessment.chars().take(100).collect::<String>()).ok();
            }
            s
        }
        ParsedSample::Macho(macho) => {
            let mut s = format!("Mach-O arch={} sig={}", macho.architecture, macho.has_code_signature);
            if let Some(ref assessment) = macho.llm_assessment {
                write!(s, " | LLM: {}", assessment.chars().take(100).collect::<String>()).ok();
            }
            s
        }
        ParsedSample::Other { file_type, note } => format!("Other({file_type}): {note}"),
    }
}

fn parse_llm_findings(response: &str, start_idx: usize) -> Vec<Finding> {
    let mut findings = Vec::new();

    // 1. Primary: JSON parsing
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(response) {
        if let Some(arr) = val.get("findings").and_then(|v| v.as_array()) {
            for item in arr {
                if let (Some(sev), Some(title), Some(technique), Some(description)) = (
                    item.get("severity").and_then(|v| v.as_str()),
                    item.get("title").and_then(|v| v.as_str()),
                    item.get("technique").and_then(|v| v.as_str()),
                    item.get("description").and_then(|v| v.as_str()),
                ) {
                    let severity = sev.trim().to_lowercase();
                    if !["low", "medium", "high", "critical"].contains(&severity.as_str()) {
                        continue;
                    }
                    let title = title.trim().to_string();
                    let technique = technique.trim().to_string();
                    let description = description.trim().to_string();
                    if title.is_empty() || technique.is_empty() {
                        continue;
                    }
                    findings.push(make_llm_finding(&severity, &title, &technique, &description, start_idx + findings.len()));
                }
            }
            return findings;
        }
    }

    // 2. Fallback: regex extraction
    let re = regex::Regex::new(r"Severity:\s*(\w+)[\n\r]+Title:\s*(.+?)[\n\r]+Technique:\s*(.+?)[\n\r]+Description:\s*(.+?)(?:\n|$)").expect("valid regex");
    for cap in re.captures_iter(response) {
        let severity = cap[1].trim().to_lowercase();
        if !["low", "medium", "high", "critical"].contains(&severity.as_str()) {
            continue;
        }
        let title = cap[2].trim().to_string();
        let technique = cap[3].trim().to_string();
        let description = cap[4].trim().to_string();
        if title.is_empty() || technique.is_empty() {
            continue;
        }
        findings.push(make_llm_finding(&severity, &title, &technique, &description, start_idx + findings.len()));
    }

    // 3. Last resort: split('|') with validation
    for line in response.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() < 4 {
            continue;
        }
        let severity = parts[0].trim().to_lowercase();
        if !["low", "medium", "high", "critical"].contains(&severity.as_str()) {
            continue;
        }
        let title = parts[1].trim().to_string();
        let technique = parts[2].trim().to_string();
        let description = parts[3].trim().to_string();
        if title.is_empty() || technique.is_empty() {
            continue;
        }
        findings.push(make_llm_finding(&severity, &title, &technique, &description, start_idx + findings.len()));
    }

    findings
}

fn make_llm_finding(severity: &str, title: &str, technique: &str, description: &str, idx: usize) -> Finding {
    Finding {
        finding_id: format!("FIND-LLM-{:06}", idx + 1),
        severity: severity.to_string(),
        title: title.to_string(),
        description: description.to_string(),
        evidence_refs: Vec::new(),
        attack_stage: "unknown".to_string(),
        technique: technique.to_string(),
        confidence: "medium".to_string(),
        chain_stage: None,
        suspected_cves: Vec::new(),
        procedure: String::new(),
        iocs_extracted: Vec::new(),
    }
}

// Sample parsing delegated to layers::evidence to avoid duplication.
