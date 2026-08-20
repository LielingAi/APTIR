use std::fs;
use std::path::Path;

use crate::core::{AptirError, Finding};
use crate::rules::{self, HuntRule};
use crate::vault::CaseVault;
use log::info;

pub fn run(vault: &CaseVault) -> Result<usize, AptirError> {
    let rules = resolve_rules(vault)?;
    let manifest = vault.read_manifest();
    let mut findings = vault.read_findings().unwrap_or_default();

    for record in manifest {
        let path = vault.absolute_evidence_path(&record);
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let inspect_len = bytes.len().min(10 * 1024 * 1024);
        let content = String::from_utf8_lossy(&bytes[..inspect_len]).to_ascii_lowercase();
        for rule in &rules {
            if content.contains(&rule.needle.to_ascii_lowercase()) {
                findings.push(Finding {
                    finding_id: format!("FIND-{:06}", findings.len() + 1),
                    severity: rule.severity.clone(),
                    title: rule.title.clone(),
                    description: rule.description.clone(),
                    evidence_refs: vec![record.evidence_id.clone()],
                    attack_stage: rule.stage.clone(),
                    technique: rule.technique.clone(),
                    confidence: "medium".to_string(),
                    chain_stage: None,
                    suspected_cves: Vec::new(),
                    procedure: String::new(),
                    iocs_extracted: Vec::new(),
                });
            }
        }
    }

    vault.write_findings(&findings)?;
    Ok(findings.len())
}

fn resolve_rules(vault: &CaseVault) -> Result<Vec<HuntRule>, AptirError> {
    let case_rules = vault.root.join("rules.yml");
    if case_rules.exists() {
        let (r, mtime) = rules::load_hunt_rules_hot(&case_rules)?;
        let mtime_str = mtime.map(|t| format!(" modified={t}")).unwrap_or_default();
        info!("    using case rules: {}{}", r.len(), mtime_str);
        return Ok(r);
    }
    let project_rules = Path::new("rules/hunt.yml");
    if project_rules.exists() {
        let (r, mtime) = rules::load_hunt_rules_hot(project_rules)?;
        let mtime_str = mtime.map(|t| format!(" modified={t}")).unwrap_or_default();
        info!("    using project rules: {}{}", r.len(), mtime_str);
        return Ok(r);
    }
    let r = rules::default_hunt_rules();
    info!("    using embedded rules: {} loaded", r.len());
    Ok(r)
}
