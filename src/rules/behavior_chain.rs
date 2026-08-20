use std::collections::HashMap;
use std::path::Path;

use serde::Deserialize;

use crate::core::{AptirError, BehaviorEvent, BehaviorType, Finding};

// ============================================================================
// Rule Definitions
// ============================================================================

#[derive(Clone, Debug, Deserialize)]
pub struct BehaviorChainRuleFile {
    #[serde(default)]
    pub rules: Vec<BehaviorChainRule>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct BehaviorChainRule {
    pub name: String,
    #[serde(default)]
    pub cves: Vec<String>,
    pub description: String,
    pub confidence: String,
    pub mitre: MitreMapping,
    pub behavior_chain: Vec<BehaviorStep>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct MitreMapping {
    pub tactic: String,
    pub technique: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub technique_name: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct BehaviorStep {
    #[serde(default)]
    pub parent_image: Vec<String>,
    #[serde(default)]
    pub child_image: Vec<String>,
}

// ============================================================================
// Rule Loading
// ============================================================================

pub fn load_rules(path: &Path) -> Result<Vec<BehaviorChainRule>, AptirError> {
    let text = std::fs::read_to_string(path)?;
    let file: BehaviorChainRuleFile = serde_yaml::from_str(&text)
        .map_err(|e| AptirError::Parse(format!("invalid behavior chain rules: {e}")))?;
    Ok(file.rules)
}

pub fn default_rules() -> Vec<BehaviorChainRule> {
    let yaml = include_str!("../../rules/behavior_chains.yml");
    let file: BehaviorChainRuleFile = serde_yaml::from_str(yaml).expect("embedded rules valid");
    file.rules
}

pub fn resolve_rules() -> Vec<BehaviorChainRule> {
    let project = Path::new("rules/behavior_chains.yml");
    if project.exists() {
        load_rules(project).unwrap_or_else(|_| default_rules())
    } else {
        default_rules()
    }
}

// ============================================================================
// Matching Engine
// ============================================================================

pub struct MatchResult {
    pub rule: BehaviorChainRule,
    pub matched_events: Vec<String>, // event_ids
    pub chain_description: String,
}

pub fn match_behavior_chains(
    events: &[BehaviorEvent],
    rules: &[BehaviorChainRule],
) -> Vec<MatchResult> {
    if events.is_empty() || rules.is_empty() {
        return Vec::new();
    }

    // Build pid → image mapping
    let mut pid_to_image: HashMap<u32, String> = HashMap::new();
    for event in events {
        if event.event_type == BehaviorType::ProcessCreated {
            pid_to_image.insert(event.process.pid, event.process.image.clone());
        }
    }

    // Build resolved process creation events
    let mut creations: Vec<(String, String, &BehaviorEvent)> = Vec::new();
    for event in events {
        if event.event_type == BehaviorType::ProcessCreated {
            let parent_image = pid_to_image
                .get(&event.process.ppid)
                .cloned()
                .unwrap_or_default();
            creations.push((parent_image, event.process.image.clone(), event));
        }
    }

    let mut results = Vec::new();
    for rule in rules {
        let chains = find_chain_matches(&creations, rule);
        for chain in chains {
            let event_ids: Vec<String> = chain.iter().map(|e| e.event_id.clone()).collect();
            let desc = build_chain_description(&chain);
            results.push(MatchResult {
                rule: rule.clone(),
                matched_events: event_ids,
                chain_description: desc,
            });
        }
    }

    results
}

pub fn matches_to_findings(
    matches: &[MatchResult],
    starting_idx: usize,
) -> Vec<Finding> {
    matches
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let sev = if m.rule.confidence == "high" {
                "critical"
            } else if m.rule.confidence == "medium" {
                "high"
            } else {
                "medium"
            };

            Finding {
                finding_id: format!("FIND-BEH-{:06}", starting_idx + i + 1),
                severity: sev.to_string(),
                title: format!("Behavior exploit chain: {}", m.rule.name),
                description: format!(
                    "{}\n\nMatched chain:\n{}\n\nEvents: {}",
                    m.rule.description,
                    m.chain_description,
                    m.matched_events.join(", ")
                ),
                evidence_refs: m.matched_events.clone(),
                attack_stage: m.rule.mitre.tactic.clone(),
                technique: m.rule.mitre.technique.clone(),
                confidence: m.rule.confidence.clone(),
                chain_stage: Some("behavior_verified".to_string()),
                suspected_cves: m.rule.cves.clone(),
                procedure: format!(
                    "Behavior chain: {}",
                    m.rule
                        .behavior_chain
                        .iter()
                        .map(|s| format!(
                            "{} → {}",
                            s.parent_image.join("|"),
                            s.child_image.join("|")
                        ))
                        .collect::<Vec<_>>()
                        .join(" → ")
                ),
                iocs_extracted: Vec::new(),
            }
        })
        .collect()
}

// ============================================================================
// Internal Helpers
// ============================================================================

fn find_chain_matches<'a>(
    creations: &[(String, String, &'a BehaviorEvent)],
    rule: &BehaviorChainRule,
) -> Vec<Vec<&'a BehaviorEvent>> {
    let mut results = Vec::new();

    for (i, (parent, child, event)) in creations.iter().enumerate() {
        if step_matches(&rule.behavior_chain[0], parent, child) {
            let mut chain = vec![*event];
            if try_match_remaining(creations, i, rule, &mut chain) {
                results.push(chain);
            }
        }
    }

    results
}

fn try_match_remaining<'a>(
    creations: &[(String, String, &'a BehaviorEvent)],
    start_idx: usize,
    rule: &BehaviorChainRule,
    chain: &mut Vec<&'a BehaviorEvent>,
) -> bool {
    if chain.len() >= rule.behavior_chain.len() {
        return true;
    }

    let Some(last_event) = chain.last() else { return false; };
    let last_child_pid = last_event.process.pid;
    let last_child_image = &last_event.process.image;

    for (i, (parent, child, event)) in creations.iter().enumerate().skip(start_idx + 1) {
        // Match if this event's parent is the last event's child
        if (event.process.ppid == last_child_pid || parent == last_child_image)
            && step_matches(&rule.behavior_chain[chain.len()], parent, child) {
                chain.push(*event);
                if try_match_remaining(creations, i, rule, chain) {
                    return true;
                }
                chain.pop();
            }
    }

    // Single-step rules are valid if step 0 matched
    rule.behavior_chain.len() == 1
}

fn step_matches(step: &BehaviorStep, parent_image: &str, child_image: &str) -> bool {
    let parent_match = step.parent_image.is_empty()
        || step
            .parent_image
            .iter()
            .any(|p| parent_image.to_ascii_lowercase().ends_with(&p.to_ascii_lowercase()));

    let child_match = step.child_image.is_empty()
        || step
            .child_image
            .iter()
            .any(|c| child_image.to_ascii_lowercase().ends_with(&c.to_ascii_lowercase()));

    parent_match && child_match
}

fn build_chain_description(chain: &[&BehaviorEvent]) -> String {
    let mut parts = Vec::new();
    for event in chain {
        parts.push(format!(
            "{} (PID {}) spawned by PPID {}",
            event.process.image, event.process.pid, event.process.ppid
        ));
    }
    parts.join("\n")
}
