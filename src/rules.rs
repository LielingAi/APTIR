pub mod behavior_chain;
pub mod exploit_chain;
pub mod yara_gen;

use std::path::Path;

use serde::Deserialize;

use crate::core::AptirError;

#[derive(Clone, Debug, Deserialize)]
#[allow(dead_code)]
pub struct HuntRule {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub needle: String,
    pub severity: String,
    pub title: String,
    pub description: String,
    pub stage: String,
    pub technique: String,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize)]
struct HuntRuleFile {
    #[serde(default)]
    rules: Vec<HuntRule>,
}

pub fn load_hunt_rules(path: &Path) -> Result<Vec<HuntRule>, AptirError> {
    let text = std::fs::read_to_string(path)?;
    let file: HuntRuleFile = serde_yaml::from_str(&text)
        .map_err(|e| AptirError::Parse(format!("invalid hunt rules file: {e}")))?;
    Ok(file.rules.into_iter().filter(|r| r.enabled).collect())
}

/// Load rules and return modification time for hot-reload tracking.
pub fn load_hunt_rules_hot(path: &Path) -> Result<(Vec<HuntRule>, Option<u64>), AptirError> {
    let meta = std::fs::metadata(path).ok();
    let mtime = meta.and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    let rules = load_hunt_rules(path)?;
    Ok((rules, mtime))
}

pub fn default_hunt_rules() -> Vec<HuntRule> {
    let yaml = include_str!("../rules/hunt.yml");
    let file: HuntRuleFile = serde_yaml::from_str(yaml).expect("embedded rules are valid");
    file.rules.into_iter().filter(|r| r.enabled).collect()
}
