use crate::core::{AptirError, CorrelationRecord};
use crate::vault::CaseVault;
use log::info;

pub fn run(vault: &CaseVault) -> Result<usize, AptirError> {
    let findings = vault.read_findings().unwrap_or_default();

    info!("    inputs: {} findings", findings.len());

    let mut correlations: Vec<CorrelationRecord> = Vec::new();
    let mut next_id = 1usize;

    // --- Technique correlation: multiple findings with same technique ---
    let mut technique_map: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for finding in &findings {
        if !finding.technique.is_empty() {
            technique_map
                .entry(finding.technique.clone())
                .or_default()
                .push(finding.finding_id.clone());
        }
    }
    for (technique, ids) in &technique_map {
        if ids.len() >= 2 {
            correlations.push(CorrelationRecord {
                correlation_id: format!("CORR-{next_id:06}"),
                correlation_type: "technique_cluster".to_string(),
                key: technique.clone(),
                linked_evidence: Vec::new(),
                linked_findings: ids.clone(),
                linked_behavior_events: Vec::new(),
                linked_samples: Vec::new(),
                linked_traffic: Vec::new(),
                confidence: "medium".to_string(),
                description: format!("{} findings map to technique {}", ids.len(), technique),
                chain_stage_link: None,
            });
            next_id += 1;
        }
    }

    // --- Evidence overlap correlation: findings referencing same evidence ---
    let mut evidence_map: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for finding in &findings {
        for ev_ref in &finding.evidence_refs {
            evidence_map
                .entry(ev_ref.clone())
                .or_default()
                .push(finding.finding_id.clone());
        }
    }
    for (ev_id, finding_ids) in &evidence_map {
        if finding_ids.len() >= 2 {
            correlations.push(CorrelationRecord {
                correlation_id: format!("CORR-{next_id:06}"),
                correlation_type: "evidence_overlap".to_string(),
                key: ev_id.clone(),
                linked_evidence: vec![ev_id.clone()],
                linked_findings: finding_ids.clone(),
                linked_behavior_events: Vec::new(),
                linked_samples: Vec::new(),
                linked_traffic: Vec::new(),
                confidence: "high".to_string(),
                description: format!(
                    "{} findings reference the same evidence {}",
                    finding_ids.len(),
                    ev_id
                ),
                chain_stage_link: None,
            });
            next_id += 1;
        }
    }

    // Write correlations
    vault.write_correlations(&correlations)?;

    info!("    correlations: {} generated", correlations.len());

    Ok(correlations.len())
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Finding;
    use crate::vault::CaseVault;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_ID: AtomicU64 = AtomicU64::new(0);

    fn next_test_id() -> u64 {
        TEST_ID.fetch_add(1, Ordering::SeqCst)
    }

    fn make_temp_vault_with_findings(findings: &[Finding]) -> CaseVault {
        let root = std::env::temp_dir().join(format!("aptir_corr_test_{}", next_test_id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(root.join("normalized")).unwrap();
        let mut text = String::new();
        for finding in findings {
            text.push_str(&finding.to_json_line());
            text.push('\n');
        }
        std::fs::write(root.join("normalized").join("findings.jsonl"), text).unwrap();
        CaseVault {
            case_id: "test-case".to_string(),
            root,
        }
    }

    fn cleanup_vault(vault: &CaseVault) {
        let _ = std::fs::remove_dir_all(&vault.root);
    }

    #[test]
    fn test_correlate_empty_findings() {
        let vault = make_temp_vault_with_findings(&[]);
        let count = run(&vault).unwrap();
        assert_eq!(count, 0);
        cleanup_vault(&vault);
    }

    #[test]
    fn test_correlate_by_technique() {
        let findings = vec![
            Finding {
                finding_id: "F1".to_string(),
                severity: "high".to_string(),
                title: "Test1".to_string(),
                description: "Desc1".to_string(),
                evidence_refs: vec![],
                attack_stage: "execution".to_string(),
                technique: "T1059".to_string(),
                confidence: "high".to_string(),
                chain_stage: None,
                suspected_cves: vec![],
                procedure: String::new(),
                iocs_extracted: vec![],
            },
            Finding {
                finding_id: "F2".to_string(),
                severity: "high".to_string(),
                title: "Test2".to_string(),
                description: "Desc2".to_string(),
                evidence_refs: vec![],
                attack_stage: "execution".to_string(),
                technique: "T1059".to_string(),
                confidence: "high".to_string(),
                chain_stage: None,
                suspected_cves: vec![],
                procedure: String::new(),
                iocs_extracted: vec![],
            },
        ];
        let vault = make_temp_vault_with_findings(&findings);
        let count = run(&vault).unwrap();
        assert_eq!(count, 1);
        let correlations = vault.read_correlations().unwrap();
        assert_eq!(correlations.len(), 1);
        assert_eq!(correlations[0].correlation_type, "technique_cluster");
        cleanup_vault(&vault);
    }

    #[test]
    fn test_correlate_by_evidence_overlap() {
        let findings = vec![
            Finding {
                finding_id: "F1".to_string(),
                severity: "high".to_string(),
                title: "Test1".to_string(),
                description: "Desc1".to_string(),
                evidence_refs: vec!["E1".to_string()],
                attack_stage: "execution".to_string(),
                technique: "T1059".to_string(),
                confidence: "high".to_string(),
                chain_stage: None,
                suspected_cves: vec![],
                procedure: String::new(),
                iocs_extracted: vec![],
            },
            Finding {
                finding_id: "F2".to_string(),
                severity: "high".to_string(),
                title: "Test2".to_string(),
                description: "Desc2".to_string(),
                evidence_refs: vec!["E1".to_string()],
                attack_stage: "persistence".to_string(),
                technique: "T1547".to_string(),
                confidence: "high".to_string(),
                chain_stage: None,
                suspected_cves: vec![],
                procedure: String::new(),
                iocs_extracted: vec![],
            },
        ];
        let vault = make_temp_vault_with_findings(&findings);
        let count = run(&vault).unwrap();
        assert_eq!(count, 1);
        let correlations = vault.read_correlations().unwrap();
        assert_eq!(correlations.len(), 1);
        assert_eq!(correlations[0].correlation_type, "evidence_overlap");
        cleanup_vault(&vault);
    }

    #[test]
    fn test_correlate_both_types() {
        let findings = vec![
            Finding {
                finding_id: "F1".to_string(),
                severity: "high".to_string(),
                title: "Test1".to_string(),
                description: "Desc1".to_string(),
                evidence_refs: vec!["E1".to_string()],
                attack_stage: "execution".to_string(),
                technique: "T1059".to_string(),
                confidence: "high".to_string(),
                chain_stage: None,
                suspected_cves: vec![],
                procedure: String::new(),
                iocs_extracted: vec![],
            },
            Finding {
                finding_id: "F2".to_string(),
                severity: "high".to_string(),
                title: "Test2".to_string(),
                description: "Desc2".to_string(),
                evidence_refs: vec!["E1".to_string()],
                attack_stage: "execution".to_string(),
                technique: "T1059".to_string(),
                confidence: "high".to_string(),
                chain_stage: None,
                suspected_cves: vec![],
                procedure: String::new(),
                iocs_extracted: vec![],
            },
        ];
        let vault = make_temp_vault_with_findings(&findings);
        let count = run(&vault).unwrap();
        assert_eq!(count, 2);
        let correlations = vault.read_correlations().unwrap();
        assert_eq!(correlations.len(), 2);
        cleanup_vault(&vault);
    }
}
