use std::collections::HashMap;

use crate::core::{
    AptirError, BehaviorEvent, CorrelationRecord, EvidenceRecord, ExploitChain,
    ExploitStage, Finding, MemoryAnalysis, NetworkAnalysis, ParsedSample, VulnerabilityInfo,
};
use crate::skills::llm_client::LlmClient;
use crate::vault::CaseVault;
use log::{info, warn};
use std::fmt::Write;

pub struct CorrelateLayer;

pub struct CorrelateLayerOutput {
    pub records: Vec<CorrelationRecord>,
    pub chains: Vec<ExploitChain>,
}

impl CorrelateLayer {
    #[allow(clippy::too_many_arguments)]
    pub fn run(
        vault: &CaseVault,
        llm: Option<&LlmClient>,
        evidence: &[EvidenceRecord],
        findings: &[Finding],
        behavior_events: &[BehaviorEvent],
        parsed_samples: &[(String, ParsedSample)],
        network_analysis: Option<&NetworkAnalysis>,
        memory_analysis: Option<&MemoryAnalysis>,
        evidence_vulnerabilities: &HashMap<String, Vec<VulnerabilityInfo>>,
    ) -> Result<CorrelateLayerOutput, AptirError> {
        // Step 1: Run existing deterministic correlations
        let base_count = crate::correlate::run(vault)?;
        let mut records = vault.read_correlations().unwrap_or_default();
        info!("    correlate: {base_count} base correlation(s)");

        // Step 1b: Link evidence records to parsed samples
        for (evid, sample) in parsed_samples {
            if let Some(ev) = evidence.iter().find(|e| e.evidence_id == *evid) {
                let type_name = match sample {
                    ParsedSample::Pdf(_) => "PDF",
                    ParsedSample::Office(_) => "Office",
                    ParsedSample::Pe(_) => "PE",
                    ParsedSample::Elf(_) => "ELF",
                    ParsedSample::Macho(_) => "Mach-O",
                    ParsedSample::Other { .. } => "Other",
                };
                records.push(CorrelationRecord {
                    correlation_id: format!("CORR-EVID-{:06}", records.len() + 1),
                    correlation_type: "evidence_parsed_sample".to_string(),
                    key: evid.clone(),
                    linked_evidence: vec![evid.clone()],
                    linked_findings: Vec::new(),
                    linked_behavior_events: Vec::new(),
                    linked_samples: vec![ev.title.clone()],
                    linked_traffic: Vec::new(),
                    confidence: "high".to_string(),
                    description: format!("Evidence {} parsed as {}", ev.title, type_name),
                    chain_stage_link: None,
                });
            }
        }

        // Step 1c: Link network analysis to evidence
        if let Some(net) = network_analysis {
            if !net.flows.is_empty() {
                records.push(CorrelationRecord {
                    correlation_id: format!("CORR-NET-{:06}", records.len() + 1),
                    correlation_type: "network_traffic_observed".to_string(),
                    key: "network".to_string(),
                    linked_evidence: Vec::new(),
                    linked_findings: Vec::new(),
                    linked_behavior_events: Vec::new(),
                    linked_samples: Vec::new(),
                    linked_traffic: net.flows.iter().map(|f| format!("{}:{} -> {}:{}", f.src_ip, f.src_port, f.dst_ip, f.dst_port)).collect(),
                    confidence: "high".to_string(),
                    description: format!("Observed {} network flows, {} DNS queries, {} HTTP requests", net.flows.len(), net.dns_queries.len(), net.http_requests.len()),
                    chain_stage_link: Some("c2_communication".to_string()),
                });
            }
        }

        // Step 1d: Link memory analysis to evidence
        if let Some(mem) = memory_analysis {
            if mem.processes.iter().any(|p| p.is_injected || p.has_hollowed_process) {
                records.push(CorrelationRecord {
                    correlation_id: format!("CORR-MEM-{:06}", records.len() + 1),
                    correlation_type: "memory_injection_detected".to_string(),
                    key: "memory".to_string(),
                    linked_evidence: Vec::new(),
                    linked_findings: Vec::new(),
                    linked_behavior_events: Vec::new(),
                    linked_samples: Vec::new(),
                    linked_traffic: Vec::new(),
                    confidence: "critical".to_string(),
                    description: format!("Memory analysis reveals {} injected / hollowed processes", mem.processes.iter().filter(|p| p.is_injected || p.has_hollowed_process).count()),
                    chain_stage_link: Some("defense_evasion".to_string()),
                });
            }
        }

        // Step 2: Build exploit chains from findings + parsed samples + behavior
        let mut chains = Vec::new();

        // --- Chain builder: PDF/Office exploit path ---
        for (evid, sample) in parsed_samples {
            match sample {
                ParsedSample::Pdf(pdf) => {
                    if !pdf.javascript.is_empty() || !pdf.urls.is_empty() {
                        chains.push(build_pdf_exploit_chain(
                            evid,
                            pdf,
                            findings,
                            behavior_events,
                            evidence_vulnerabilities,
                        ));
                    }
                }
                ParsedSample::Office(office) => {
                    if !office.vba_macros.is_empty() || !office.external_links.is_empty() {
                        chains.push(build_office_exploit_chain(
                            evid,
                            office,
                            findings,
                            behavior_events,
                            evidence_vulnerabilities,
                        ));
                    }
                }
                ParsedSample::Pe(pe) => {
                    if !pe.suspicious_apis.is_empty() {
                        chains.push(build_pe_exploit_chain(
                            evid,
                            pe,
                            findings,
                            behavior_events,
                            evidence_vulnerabilities,
                        ));
                    }
                }
                ParsedSample::Elf(elf) => {
                    chains.push(build_elf_exploit_chain(
                        evid,
                        elf,
                        findings,
                        behavior_events,
                        evidence_vulnerabilities,
                    ));
                }
                ParsedSample::Macho(macho) => {
                    chains.push(build_macho_exploit_chain(
                        evid,
                        macho,
                        findings,
                        behavior_events,
                        evidence_vulnerabilities,
                    ));
                }
                ParsedSample::Other { .. } => {}
            }
        }

        // Step 3: Create correlations that link exploit chain stages
        for chain in &chains {
            for stage in &chain.stages {
                if stage.evidence_ids.len() >= 2 {
                    let corr_id = format!("CORR-CHAIN-{:06}", records.len() + 1);
                    records.push(CorrelationRecord {
                        correlation_id: corr_id,
                        correlation_type: "exploit_chain_stage".to_string(),
                        key: format!("{}-stage-{}", chain.chain_id, stage.stage_number),
                        linked_evidence: stage.evidence_ids.clone(),
                        linked_findings: Vec::new(),
                        linked_behavior_events: stage.behavior_event_ids.clone(),
                        linked_samples: Vec::new(),
                        linked_traffic: Vec::new(),
                        confidence: chain.confidence.clone(),
                        description: format!(
                            "Exploit chain stage: {} ({})",
                            stage.stage_name, stage.description
                        ),
                        chain_stage_link: Some(stage.stage_name.clone()),
                    });
                }
            }
        }

        // Step 4: Static-Dynamic mismatch correlation
        if !behavior_events.is_empty() {
            for (evid, sample) in parsed_samples {
                if has_static_dynamic_mismatch(sample, behavior_events) {
                    records.push(CorrelationRecord {
                        correlation_id: format!("CORR-{:06}", records.len() + 1),
                        correlation_type: "static_dynamic_mismatch".to_string(),
                        key: evid.clone(),
                        linked_evidence: vec![evid.clone()],
                        linked_findings: Vec::new(),
                        linked_behavior_events: behavior_events.iter().map(|e| e.event_id.clone()).collect(),
                        linked_samples: Vec::new(),
                        linked_traffic: Vec::new(),
                        confidence: "medium".to_string(),
                        description: "Static analysis found suspicious content but sandbox behavior did not match expectations (possible anti-sandbox or conditional execution)".to_string(),
                        chain_stage_link: None,
                    });
                }
            }
        }

        // Step 5: Known CVE exploit chain correlations (from findings)
        let mut cve_findings: Vec<&Finding> = findings
            .iter()
            .filter(|f| !f.suspected_cves.is_empty())
            .collect();
        if !cve_findings.is_empty() {
            cve_findings.sort_by(|a, b| b.severity.cmp(&a.severity));
            let primary = &cve_findings[0];
            records.push(CorrelationRecord {
                correlation_id: format!("CORR-{:06}", records.len() + 1),
                correlation_type: "known_cve_exploit_chain".to_string(),
                key: primary.suspected_cves.join(","),
                linked_evidence: primary.evidence_refs.clone(),
                linked_findings: cve_findings.iter().map(|f| f.finding_id.clone()).collect(),
                linked_behavior_events: Vec::new(),
                linked_samples: Vec::new(),
                linked_traffic: Vec::new(),
                confidence: primary.confidence.clone(),
                description: format!(
                    "Suspected CVE exploit chain: {} ({})",
                    primary.suspected_cves.join(", "),
                    primary.title
                ),
                chain_stage_link: primary.chain_stage.clone(),
            });
        }

        // Save updated correlations
        vault.write_correlations(&records)?;

        // LLM enhancement: cross-dimensional correlation and chain narrative refinement
        if let Some(client) = llm {
            // Part 1: cross-dimensional correlations
            let prompt = build_correlate_llm_prompt(parsed_samples, &records, behavior_events, network_analysis, memory_analysis);
            match client.query(&prompt) {
                Ok(response) => {
                    let extra = parse_llm_correlations(&response, &records);
                    if !extra.is_empty() {
                        info!("    correlate: {} LLM correlation(s) added", extra.len());
                        records.extend(extra);
                    }
                }
                Err(e) => {
                    warn!("    [correlate] LLM warning: {e}");
                }
            }

            // Part 2: refine most critical exploit chain narrative
            if let Some(chain) = chains.iter_mut().max_by_key(|c| match c.confidence.as_str() {
                "critical" => 4,
                "high" => 3,
                "medium" => 2,
                _ => 1,
            }) {
                let narrative_prompt = build_chain_narrative_prompt(chain, findings, behavior_events, network_analysis, memory_analysis);
                match client.query(&narrative_prompt) {
                    Ok(response) => {
                        let trimmed = response.trim();
                        if trimmed.len() > 50 {
                            chain.narrative = trimmed.to_string();
                        }
                    }
                    Err(e) => {
                        warn!("    [correlate] LLM chain narrative warning: {e}");
                    }
                }
            }

            // Re-save after LLM additions
            vault.write_correlations(&records)?;
        }

        Ok(CorrelateLayerOutput { records, chains })
    }
}

fn build_pdf_exploit_chain(
    evid: &str,
    pdf: &crate::core::PdfAnalysis,
    findings: &[Finding],
    behavior: &[BehaviorEvent],
    evidence_vulnerabilities: &HashMap<String, Vec<VulnerabilityInfo>>,
) -> ExploitChain {
    let mut stages = Vec::new();

    // Stage 1: Initial Access (PDF opened)
    stages.push(ExploitStage {
        stage_number: 1,
        stage_name: "Initial Access".to_string(),
        description: "Malicious PDF document opened by victim".to_string(),
        tactic: "initial_access".to_string(),
        technique_id: "T1566.001".to_string(),
        technique_name: "Spearphishing Attachment".to_string(),
        evidence_ids: vec![evid.to_string()],
        behavior_event_ids: Vec::new(),
        static_findings: vec!["suspicious_pdf".to_string()],
        timestamp: None,
    });

    // Stage 2: Vulnerability Trigger or JavaScript Execution
    if !pdf.javascript.is_empty() {
        let js_desc = if pdf.has_embedded_javascript {
            format!("PDF JavaScript triggered (embedded JS confirmed): {}", pdf.javascript[0].chars().take(80).collect::<String>())
        } else {
            format!("PDF JavaScript triggered: {}", pdf.javascript[0].chars().take(80).collect::<String>())
        };
        stages.push(ExploitStage {
            stage_number: 2,
            stage_name: "JavaScript Execution".to_string(),
            description: js_desc,
            tactic: "execution".to_string(),
            technique_id: "T1059.007".to_string(),
            technique_name: "JavaScript".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: behavior.iter().filter(|b| b.process.image.contains("Acro") || b.process.image.contains("PDF")).map(|b| b.event_id.clone()).collect(),
            static_findings: vec!["pdf_javascript".to_string()],
            timestamp: None,
        });
    }

    if !pdf.open_actions.is_empty() {
        stages.push(ExploitStage {
            stage_number: 2,
            stage_name: "OpenAction Trigger".to_string(),
            description: format!("PDF OpenAction executes on open: {}", pdf.open_actions[0].chars().take(80).collect::<String>()),
            tactic: "execution".to_string(),
            technique_id: "T1203".to_string(),
            technique_name: "Exploitation for Client Execution".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: Vec::new(),
            static_findings: vec!["pdf_openaction".to_string()],
            timestamp: None,
        });
    }

    // Stage 3: Payload Delivery (embedded files or URL download)
    if !pdf.embedded_files.is_empty() {
        let emb = &pdf.embedded_files[0];
        stages.push(ExploitStage {
            stage_number: 3,
            stage_name: "Payload Delivery".to_string(),
            description: format!("Embedded file extracted: {} ({} bytes)", emb.name, emb.size),
            tactic: "execution".to_string(),
            technique_id: "T1204.002".to_string(),
            technique_name: "Malicious File".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: Vec::new(),
            static_findings: vec!["embedded_file".to_string()],
            timestamp: None,
        });
    } else if !pdf.urls.is_empty() {
        stages.push(ExploitStage {
            stage_number: 3,
            stage_name: "Payload Download".to_string(),
            description: format!("URL accessed: {}", pdf.urls[0]),
            tactic: "command_and_control".to_string(),
            technique_id: "T1071.001".to_string(),
            technique_name: "Application Layer Protocol: Web Protocols".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: Vec::new(),
            static_findings: vec!["malicious_url".to_string()],
            timestamp: None,
        });
    }

    let high_entropy_count = pdf.suspicious_streams.iter().filter(|s| s.entropy > 7.0).count();
    let vuln = evidence_vulnerabilities
        .get(evid)
        .and_then(|vulns| vulns.first().cloned())
        .or_else(|| {
            if pdf.suspicious_streams.iter().any(|s| s.has_shellcode_pattern || s.entropy > 7.0) {
                Some(VulnerabilityInfo {
                    suspected_cve: None,
                    vulnerability_type: "memory_corruption".to_string(),
                    affected_component: "PDF Parser / Stream Handler".to_string(),
                    trigger_condition: format!("High-entropy stream object in PDF ({high_entropy_count} suspicious streams)"),
                    root_cause: None,
                })
            } else {
                None
            }
        });

    // Extract IoCs from findings that reference this evidence
    let related_findings: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.evidence_refs.contains(&evid.to_string()))
        .collect();

    let confidence = if related_findings.is_empty() {
        "low"
    } else if related_findings.iter().any(|f| f.severity == "critical" || f.severity == "high") {
        "high"
    } else {
        "medium"
    };

    ExploitChain {
        chain_id: format!("CHAIN-PDF-{evid}"),
        entry_point: crate::core::EntryPoint::PhishingAttachment {
            file_type: "PDF".to_string(),
            lure: "document with suspicious content".to_string(),
        },
        vulnerability: vuln,
        stages,
        persistence: Vec::new(),
        c2_channels: Vec::new(),
        confidence: confidence.to_string(),
        narrative: format!("PDF-based attack chain via {evid}"),
    }
}

fn build_office_exploit_chain(
    evid: &str,
    office: &crate::core::OfficeAnalysis,
    findings: &[Finding],
    behavior: &[BehaviorEvent],
    evidence_vulnerabilities: &HashMap<String, Vec<VulnerabilityInfo>>,
) -> ExploitChain {
    let mut stages = Vec::new();

    stages.push(ExploitStage {
        stage_number: 1,
        stage_name: "Initial Access".to_string(),
        description: "Malicious Office document opened".to_string(),
        tactic: "initial_access".to_string(),
        technique_id: "T1566.001".to_string(),
        technique_name: "Spearphishing Attachment".to_string(),
        evidence_ids: vec![evid.to_string()],
        behavior_event_ids: Vec::new(),
        static_findings: vec!["suspicious_office".to_string()],
        timestamp: None,
    });

    if office.equation_native_detected {
        stages.push(ExploitStage {
            stage_number: 2,
            stage_name: "Equation Native Exploitation".to_string(),
            description: "Office document contains Equation Native stream — CVE-2017-11882/0802 indicator".to_string(),
            tactic: "execution".to_string(),
            technique_id: "T1203".to_string(),
            technique_name: "Exploitation for Client Execution".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: behavior.iter().filter(|b| b.process.image.contains("eqnedt32")).map(|b| b.event_id.clone()).collect(),
            static_findings: vec!["equation_native".to_string()],
            timestamp: None,
        });
    }

    if !office.vba_macros.is_empty() {
        let auto = office.vba_macros.iter().any(|m| m.is_auto_open);
        let macro_desc = if office.has_macros {
            format!(
                "VBA macro{} triggered on document open ({} modules found)",
                if auto { " (AutoOpen)" } else { "" },
                office.vba_macros.len()
            )
        } else {
            format!(
                "VBA macro{} triggered on document open",
                if auto { " (AutoOpen)" } else { "" }
            )
        };
        stages.push(ExploitStage {
            stage_number: 2,
            stage_name: "Macro Execution".to_string(),
            description: macro_desc,
            tactic: "execution".to_string(),
            technique_id: "T1059.005".to_string(),
            technique_name: "Visual Basic".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: behavior
                .iter()
                .filter(|b| {
                    b.process.image.contains("winword")
                        || b.process.image.contains("excel")
                        || b.process.image.contains("powerpnt")
                })
                .map(|b| b.event_id.clone())
                .collect(),
            static_findings: vec!["vba_macro".to_string()],
            timestamp: None,
        });
    }

    if !office.dde_fields.is_empty() {
        stages.push(ExploitStage {
            stage_number: 2,
            stage_name: "DDE Execution".to_string(),
            description: format!("DDE field detected: {}", office.dde_fields[0].chars().take(80).collect::<String>()),
            tactic: "execution".to_string(),
            technique_id: "T1059".to_string(),
            technique_name: "Command and Scripting Interpreter".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: Vec::new(),
            static_findings: vec!["dde_field".to_string()],
            timestamp: None,
        });
    }

    if !office.external_links.is_empty() {
        stages.push(ExploitStage {
            stage_number: 3,
            stage_name: "Remote Resource Load".to_string(),
            description: format!("External link: {}", office.external_links[0]),
            tactic: "command_and_control".to_string(),
            technique_id: "T1071.001".to_string(),
            technique_name: "Application Layer Protocol: Web Protocols".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: Vec::new(),
            static_findings: vec!["external_link".to_string()],
            timestamp: None,
        });
    }

    let related: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.evidence_refs.contains(&evid.to_string()))
        .collect();
    let confidence = if related.iter().any(|f| f.severity == "critical" || f.severity == "high") {
        "high"
    } else {
        "medium"
    };

    let vuln = evidence_vulnerabilities
        .get(evid)
        .and_then(|vulns| vulns.first().cloned());

    ExploitChain {
        chain_id: format!("CHAIN-OFFICE-{evid}"),
        entry_point: crate::core::EntryPoint::PhishingAttachment {
            file_type: "Office".to_string(),
            lure: "document with macro/external link".to_string(),
        },
        vulnerability: vuln,
        stages,
        persistence: Vec::new(),
        c2_channels: Vec::new(),
        confidence: confidence.to_string(),
        narrative: format!("Office-based attack chain via {evid}"),
    }
}

fn build_elf_exploit_chain(
    evid: &str,
    elf: &crate::core::ElfAnalysis,
    findings: &[Finding],
    _behavior: &[BehaviorEvent],
    evidence_vulnerabilities: &HashMap<String, Vec<VulnerabilityInfo>>,
) -> ExploitChain {
    let mut stages = Vec::new();

    stages.push(ExploitStage {
        stage_number: 1,
        stage_name: "Initial Execution".to_string(),
        description: "ELF executable launched".to_string(),
        tactic: "execution".to_string(),
        technique_id: "T1204.002".to_string(),
        technique_name: "Malicious File".to_string(),
        evidence_ids: vec![evid.to_string()],
        behavior_event_ids: Vec::new(),
        static_findings: vec!["elf_executable".to_string()],
        timestamp: None,
    });

    if elf.has_wx_segment {
        stages.push(ExploitStage {
            stage_number: 2,
            stage_name: "Defense Evasion".to_string(),
            description: "ELF has writable+executable segment".to_string(),
            tactic: "defense_evasion".to_string(),
            technique_id: "T1055".to_string(),
            technique_name: "Process Injection".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: Vec::new(),
            static_findings: vec!["wx_segment".to_string()],
            timestamp: None,
        });
    }

    if !elf.high_entropy_sections.is_empty() {
        stages.push(ExploitStage {
            stage_number: 2,
            stage_name: "Defense Evasion".to_string(),
            description: format!("ELF has high-entropy sections: {}", elf.high_entropy_sections.join(", ")),
            tactic: "defense_evasion".to_string(),
            technique_id: "T1027.002".to_string(),
            technique_name: "Software Packing".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: Vec::new(),
            static_findings: vec!["packed_binary".to_string()],
            timestamp: None,
        });
    }

    if !elf.imported_functions.is_empty() {
        stages.push(ExploitStage {
            stage_number: 2,
            stage_name: "Execution".to_string(),
            description: format!("Suspicious imports: {}", elf.imported_functions.join(", ")),
            tactic: "execution".to_string(),
            technique_id: "T1059".to_string(),
            technique_name: "Command and Scripting Interpreter".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: Vec::new(),
            static_findings: vec!["suspicious_imports".to_string()],
            timestamp: None,
        });
    }

    let related: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.evidence_refs.contains(&evid.to_string()))
        .collect();
    let confidence = if related.iter().any(|f| f.severity == "critical" || f.severity == "high") {
        "high"
    } else {
        "medium"
    };

    let vuln = evidence_vulnerabilities
        .get(evid)
        .and_then(|vulns| vulns.first().cloned());

    ExploitChain {
        chain_id: format!("CHAIN-ELF-{evid}"),
        entry_point: crate::core::EntryPoint::PhishingAttachment {
            file_type: "ELF Executable".to_string(),
            lure: "executable payload".to_string(),
        },
        vulnerability: vuln,
        stages,
        persistence: Vec::new(),
        c2_channels: Vec::new(),
        confidence: confidence.to_string(),
        narrative: format!("ELF-based attack chain via {evid}"),
    }
}

fn build_macho_exploit_chain(
    evid: &str,
    macho: &crate::core::MachoAnalysis,
    findings: &[Finding],
    _behavior: &[BehaviorEvent],
    evidence_vulnerabilities: &HashMap<String, Vec<VulnerabilityInfo>>,
) -> ExploitChain {
    let mut stages = Vec::new();

    stages.push(ExploitStage {
        stage_number: 1,
        stage_name: "Initial Execution".to_string(),
        description: "Mach-O executable launched".to_string(),
        tactic: "execution".to_string(),
        technique_id: "T1204.002".to_string(),
        technique_name: "Malicious File".to_string(),
        evidence_ids: vec![evid.to_string()],
        behavior_event_ids: Vec::new(),
        static_findings: vec!["macho_executable".to_string()],
        timestamp: None,
    });

    if macho.suspicious_features.iter().any(|f| f.contains("wx_segment")) {
        stages.push(ExploitStage {
            stage_number: 2,
            stage_name: "Defense Evasion".to_string(),
            description: "Mach-O has writable+executable segment".to_string(),
            tactic: "defense_evasion".to_string(),
            technique_id: "T1055".to_string(),
            technique_name: "Process Injection".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: Vec::new(),
            static_findings: vec!["wx_segment".to_string()],
            timestamp: None,
        });
    }

    if macho.suspicious_features.iter().any(|f| f.contains("no_code_signature")) {
        stages.push(ExploitStage {
            stage_number: 2,
            stage_name: "Defense Evasion".to_string(),
            description: "Mach-O lacks code signature".to_string(),
            tactic: "defense_evasion".to_string(),
            technique_id: "T1027".to_string(),
            technique_name: "Obfuscated Files or Information".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: Vec::new(),
            static_findings: vec!["no_code_signature".to_string()],
            timestamp: None,
        });
    }

    if macho.is_encrypted {
        stages.push(ExploitStage {
            stage_number: 2,
            stage_name: "Defense Evasion".to_string(),
            description: "Mach-O binary is encrypted".to_string(),
            tactic: "defense_evasion".to_string(),
            technique_id: "T1027".to_string(),
            technique_name: "Obfuscated Files or Information".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: Vec::new(),
            static_findings: vec!["encrypted_binary".to_string()],
            timestamp: None,
        });
    }

    let related: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.evidence_refs.contains(&evid.to_string()))
        .collect();
    let confidence = if related.iter().any(|f| f.severity == "critical" || f.severity == "high") {
        "high"
    } else {
        "medium"
    };

    let vuln = evidence_vulnerabilities
        .get(evid)
        .and_then(|vulns| vulns.first().cloned());

    ExploitChain {
        chain_id: format!("CHAIN-MACHO-{evid}"),
        entry_point: crate::core::EntryPoint::PhishingAttachment {
            file_type: "Mach-O Executable".to_string(),
            lure: "executable payload".to_string(),
        },
        vulnerability: vuln,
        stages,
        persistence: Vec::new(),
        c2_channels: Vec::new(),
        confidence: confidence.to_string(),
        narrative: format!("Mach-O-based attack chain via {evid}"),
    }
}

fn build_pe_exploit_chain(
    evid: &str,
    pe: &crate::core::PeAnalysis,
    findings: &[Finding],
    behavior: &[BehaviorEvent],
    evidence_vulnerabilities: &HashMap<String, Vec<VulnerabilityInfo>>,
) -> ExploitChain {
    let mut stages = Vec::new();

    stages.push(ExploitStage {
        stage_number: 1,
        stage_name: "Initial Execution".to_string(),
        description: "PE executable launched".to_string(),
        tactic: "execution".to_string(),
        technique_id: "T1204.002".to_string(),
        technique_name: "Malicious File".to_string(),
        evidence_ids: vec![evid.to_string()],
        behavior_event_ids: Vec::new(),
        static_findings: vec!["pe_executable".to_string()],
        timestamp: None,
    });

    if pe.is_packed {
        stages.push(ExploitStage {
            stage_number: 2,
            stage_name: "Defense Evasion".to_string(),
            description: format!(
                "Packed/Obfuscated binary: {}",
                pe.packer_hint.as_deref().unwrap_or("unknown packer")
            ),
            tactic: "defense_evasion".to_string(),
            technique_id: "T1027.002".to_string(),
            technique_name: "Software Packing".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: Vec::new(),
            static_findings: vec!["packed_binary".to_string()],
            timestamp: None,
        });
    }

    let injection_apis: Vec<&String> = pe.suspicious_apis.iter().filter(|a| a.contains("VirtualProtectEx") || a.contains("WriteProcessMemory") || a.contains("CreateRemoteThread")).collect();
    if !injection_apis.is_empty() {
        stages.push(ExploitStage {
            stage_number: 2,
            stage_name: "Process Injection".to_string(),
            description: format!("PE imports suspicious APIs: {}", injection_apis.iter().take(3).map(|s| (*s).clone()).collect::<Vec<_>>().join(", ")),
            tactic: "defense_evasion".to_string(),
            technique_id: "T1055".to_string(),
            technique_name: "Process Injection".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: Vec::new(),
            static_findings: vec!["process_injection_api".to_string()],
            timestamp: None,
        });
    }

    let shellcode_hints: Vec<&String> = pe.suspicious_apis.iter().filter(|a| a.contains("PEB traversal") || a.contains("GetPC") || a.contains("NOP sled") || a.contains("INT3 sled")).collect();
    if !shellcode_hints.is_empty() {
        stages.push(ExploitStage {
            stage_number: 2,
            stage_name: "Shellcode Execution".to_string(),
            description: format!("Shellcode indicators: {}", shellcode_hints.iter().take(3).map(|s| (*s).clone()).collect::<Vec<_>>().join(", ")),
            tactic: "execution".to_string(),
            technique_id: "T1059".to_string(),
            technique_name: "Command and Scripting Interpreter".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: Vec::new(),
            static_findings: vec!["shellcode_indicators".to_string()],
            timestamp: None,
        });
    }

    if pe.sections.iter().any(|s| s.is_writable && s.is_executable) {
        stages.push(ExploitStage {
            stage_number: 2,
            stage_name: "Writable+Executable Section".to_string(),
            description: "PE section with both WRITE and EXECUTE permissions detected".to_string(),
            tactic: "defense_evasion".to_string(),
            technique_id: "T1055".to_string(),
            technique_name: "Process Injection".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: Vec::new(),
            static_findings: vec!["wx_section".to_string()],
            timestamp: None,
        });
    }

    let url_iocs: Vec<String> = pe
        .strings
        .iter()
        .filter(|s| s.category == "url")
        .map(|s| s.value.clone())
        .collect();
    if !url_iocs.is_empty() {
        stages.push(ExploitStage {
            stage_number: 3,
            stage_name: "C2 Communication".to_string(),
            description: format!("Hardcoded C2 URL: {}", url_iocs[0]),
            tactic: "command_and_control".to_string(),
            technique_id: "T1071.001".to_string(),
            technique_name: "Application Layer Protocol: Web Protocols".to_string(),
            evidence_ids: vec![evid.to_string()],
            behavior_event_ids: behavior
                .iter()
                .filter(|b| b.event_type == crate::core::BehaviorType::NetworkConnect)
                .map(|b| b.event_id.clone())
                .collect(),
            static_findings: vec!["c2_url".to_string()],
            timestamp: None,
        });
    }

    let related: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.evidence_refs.contains(&evid.to_string()))
        .collect();
    let confidence = if related.iter().any(|f| f.severity == "critical" || f.severity == "high") {
        "high"
    } else {
        "medium"
    };

    let vuln = evidence_vulnerabilities
        .get(evid)
        .and_then(|vulns| vulns.first().cloned());

    ExploitChain {
        chain_id: format!("CHAIN-PE-{evid}"),
        entry_point: crate::core::EntryPoint::PhishingAttachment {
            file_type: "PE Executable".to_string(),
            lure: "executable payload".to_string(),
        },
        vulnerability: vuln,
        stages,
        persistence: Vec::new(),
        c2_channels: Vec::new(),
        confidence: confidence.to_string(),
        narrative: format!("PE-based attack chain via {evid}"),
    }
}

fn has_static_dynamic_mismatch(
    sample: &ParsedSample,
    behavior: &[BehaviorEvent],
) -> bool {
    match sample {
        ParsedSample::Pdf(pdf) => {
            (!pdf.javascript.is_empty() || pdf.has_embedded_javascript || !pdf.open_actions.is_empty())
                && !behavior.iter().any(|b| {
                    b.process.image.contains("wscript")
                        || b.process.image.contains("cscript")
                        || b.process.image.contains("cmd")
                })
        }
        ParsedSample::Office(office) => {
            (!office.vba_macros.is_empty() || office.equation_native_detected)
                && !behavior.iter().any(|b| {
                    b.process.image.contains("powershell")
                        || b.process.image.contains("cmd")
                        || b.process.image.contains("wscript")
                })
        }
        ParsedSample::Pe(pe) => {
            let has_injection_apis = pe.suspicious_apis.iter().any(|a| {
                a.contains("VirtualProtectEx")
                    || a.contains("WriteProcessMemory")
                    || a.contains("CreateRemoteThread")
            });
            has_injection_apis
                && !behavior.iter().any(|b| {
                    matches!(b.event_type, crate::core::BehaviorType::MemoryAlloc)
                })
        }
        _ => false,
    }
}

fn build_correlate_llm_prompt(
    parsed_samples: &[(String, ParsedSample)],
    records: &[CorrelationRecord],
    behavior_events: &[BehaviorEvent],
    network_analysis: Option<&NetworkAnalysis>,
    memory_analysis: Option<&MemoryAnalysis>,
) -> String {
    let mut prompt = String::new();
    prompt.push_str("As a senior threat analyst, identify cross-dimensional correlations that link these artifacts into a unified attack story.\n\n");
    prompt.push_str("Return JSON in this exact format:\n");
    prompt.push_str("{\"correlations\": [{\"type\": \"...\", \"description\": \"...\", \"confidence\": \"...\", \"evidence_ids\": [\"...\"]}]}\n\n");
    prompt.push_str("Allowed confidence values: low, medium, high, critical.\n");
    prompt.push_str("evidence_ids should be an array of evidence IDs (or empty).\n\n");

    prompt.push_str("## Parsed Samples\n");
    for (evid, sample) in parsed_samples.iter().take(10) {
        let summary = match sample {
            ParsedSample::Pe(pe) => format!("PE packed={} apis={}", pe.is_packed, pe.suspicious_apis.len()),
            ParsedSample::Pdf(pdf) => format!("PDF js={} urls={}", pdf.has_embedded_javascript, pdf.urls.len()),
            ParsedSample::Office(off) => format!("Office macros={} links={}", off.has_macros, off.external_links.len()),
            ParsedSample::Elf(elf) => format!("ELF arch={} wx={}", elf.architecture, elf.has_wx_segment),
            ParsedSample::Macho(macho) => format!("Mach-O arch={} sig={}", macho.architecture, macho.has_code_signature),
            ParsedSample::Other { file_type, note } => format!("Other({file_type}): {note}"),
        };
        let llm_note = match sample {
            ParsedSample::Pe(pe) => pe.llm_assessment.as_deref().unwrap_or(""),
            ParsedSample::Pdf(pdf) => pdf.llm_assessment.as_deref().unwrap_or(""),
            ParsedSample::Office(off) => off.llm_assessment.as_deref().unwrap_or(""),
            ParsedSample::Elf(elf) => elf.llm_assessment.as_deref().unwrap_or(""),
            ParsedSample::Macho(macho) => macho.llm_assessment.as_deref().unwrap_or(""),
            ParsedSample::Other { .. } => "",
        };
        write!(prompt, "- {evid}: {summary}").ok();
        if !llm_note.is_empty() {
            write!(prompt, " | LLM: {}", llm_note.chars().take(80).collect::<String>()).ok();
        }
        prompt.push('\n');
    }

    prompt.push_str("\n## Top Findings\n");
    for r in records.iter().take(10) {
        writeln!(prompt, "- [{}] {} ({}): {}", r.confidence, r.correlation_id, r.correlation_type, r.description).ok();
    }

    prompt.push_str("\n## Top Behavior Events\n");
    for event in behavior_events.iter().take(10) {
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
        let hosts: Vec<_> = net.http_requests.iter().take(5).map(|h| h.host.clone()).collect();
        if !hosts.is_empty() {
            writeln!(prompt, "- HTTP hosts: {}", hosts.join(", ")).ok();
        }
        if !net.suspicious_features.is_empty() {
            writeln!(prompt, "- Suspicious features: {}", net.suspicious_features.iter().take(5).cloned().collect::<Vec<_>>().join(", ")).ok();
        }
    }

    if let Some(mem) = memory_analysis {
        write!(prompt, "\n## Memory Analysis\n- Processes: {}\n", mem.processes.len()).ok();
        let injected: Vec<_> = mem.processes.iter().filter(|p| p.is_injected || p.has_hollowed_process).map(|p| p.name.clone()).collect();
        if !injected.is_empty() {
            writeln!(prompt, "- Injected/hollowed: {}", injected.join(", ")).ok();
        }
        if !mem.suspicious_regions.is_empty() {
            writeln!(prompt, "- Suspicious regions: {}", mem.suspicious_regions.len()).ok();
        }
    }

    prompt.push_str("\nIdentify cross-dimensional correlations. Be concise.\n");
    prompt
}

fn parse_llm_correlations(response: &str, existing: &[CorrelationRecord]) -> Vec<CorrelationRecord> {
    let mut correlations = Vec::new();

    // 1. Primary: JSON parsing
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(response) {
        if let Some(arr) = val.get("correlations").and_then(|v| v.as_array()) {
            for item in arr {
                if let (Some(corr_type), Some(description), Some(confidence)) = (
                    item.get("type").and_then(|v| v.as_str()),
                    item.get("description").and_then(|v| v.as_str()),
                    item.get("confidence").and_then(|v| v.as_str()),
                ) {
                    let confidence = confidence.trim().to_lowercase();
                    if !["low", "medium", "high", "critical"].contains(&confidence.as_str()) {
                        continue;
                    }
                    let linked_evidence: Vec<String> = item.get("evidence_ids")
                        .and_then(|v| v.as_array())
                        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(|s| s.trim().to_string())).filter(|s| !s.is_empty()).collect())
                        .unwrap_or_default();
                    let corr_type = corr_type.trim().to_string();
                    let description = description.trim().to_string();
                    if corr_type.is_empty() || description.is_empty() {
                        continue;
                    }
                    correlations.push(CorrelationRecord {
                        correlation_id: format!("CORR-LLM-{:06}", existing.len() + correlations.len() + 1),
                        correlation_type: corr_type,
                        key: "llm_correlation".to_string(),
                        linked_evidence,
                        linked_findings: Vec::new(),
                        linked_behavior_events: Vec::new(),
                        linked_samples: Vec::new(),
                        linked_traffic: Vec::new(),
                        confidence,
                        description,
                        chain_stage_link: None,
                    });
                }
            }
            return correlations;
        }
    }

    // 2. Fallback: line-by-line key-value parsing
    let re = regex::Regex::new(r"Type:\s*(.+?)[\n\r]+Description:\s*(.+?)[\n\r]+Confidence:\s*(\w+)[\n\r]+Evidence IDs:\s*(.+?)(?:\n|$)").expect("valid regex");
    for cap in re.captures_iter(response) {
        let corr_type = cap[1].trim().to_string();
        let description = cap[2].trim().to_string();
        let confidence = cap[3].trim().to_lowercase();
        if !["low", "medium", "high", "critical"].contains(&confidence.as_str()) {
            continue;
        }
        let linked_evidence: Vec<String> = cap[4]
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != "none")
            .collect();
        if corr_type.is_empty() || description.is_empty() {
            continue;
        }
        correlations.push(CorrelationRecord {
            correlation_id: format!("CORR-LLM-{:06}", existing.len() + correlations.len() + 1),
            correlation_type: corr_type,
            key: "llm_correlation".to_string(),
            linked_evidence,
            linked_findings: Vec::new(),
            linked_behavior_events: Vec::new(),
            linked_samples: Vec::new(),
            linked_traffic: Vec::new(),
            confidence,
            description,
            chain_stage_link: None,
        });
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
        let corr_type = parts[0].trim().to_string();
        let description = parts[1].trim().to_string();
        let confidence = parts[2].trim().to_lowercase();
        if !["low", "medium", "high", "critical"].contains(&confidence.as_str()) {
            continue;
        }
        let linked_evidence: Vec<String> = parts[3]
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != "none")
            .collect();
        if corr_type.is_empty() || description.is_empty() {
            continue;
        }
        correlations.push(CorrelationRecord {
            correlation_id: format!("CORR-LLM-{:06}", existing.len() + correlations.len() + 1),
            correlation_type: corr_type,
            key: "llm_correlation".to_string(),
            linked_evidence,
            linked_findings: Vec::new(),
            linked_behavior_events: Vec::new(),
            linked_samples: Vec::new(),
            linked_traffic: Vec::new(),
            confidence,
            description,
            chain_stage_link: None,
        });
    }

    correlations
}

fn build_chain_narrative_prompt(
    chain: &ExploitChain,
    findings: &[Finding],
    behavior_events: &[BehaviorEvent],
    network_analysis: Option<&NetworkAnalysis>,
    memory_analysis: Option<&MemoryAnalysis>,
) -> String {
    let mut prompt = String::new();
    prompt.push_str("You are a senior threat analyst. Refine the following exploit chain narrative into a compelling one-paragraph attack story.\n\n");
    prompt.push_str("## Chain Stages\n");
    for stage in &chain.stages {
        writeln!(prompt, "- Stage {}: {} ({} - {})",
            stage.stage_number, stage.stage_name, stage.technique_id, stage.tactic
        ).ok();
    }

    prompt.push_str("\n## Related Findings\n");
    for f in findings.iter().take(10) {
        writeln!(prompt, "- [{}] {}", f.severity, f.title).ok();
    }

    prompt.push_str("\n## Behavior Events\n");
    for event in behavior_events.iter().take(10) {
        writeln!(prompt, "- {} | {} | {:?}", event.event_id, event.process.image, event.event_type).ok();
    }

    if let Some(net) = network_analysis {
        write!(prompt, "\n## Network\n- {} flows, {} DNS, {} HTTP\n", net.flows.len(), net.dns_queries.len(), net.http_requests.len()).ok();
    }
    if let Some(mem) = memory_analysis {
        write!(prompt, "\n## Memory\n- {} processes, {} injected, {} suspicious regions\n",
            mem.processes.len(),
            mem.processes.iter().filter(|p| p.is_injected).count(),
            mem.suspicious_regions.len()
        ).ok();
    }

    write!(prompt, "\nCurrent narrative: {}\n\n", chain.narrative).ok();
    prompt.push_str("Provide a refined one-paragraph attack story.\n");
    prompt
}
