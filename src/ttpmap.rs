use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TechniqueSummary {
    pub technique_id: String,
    pub tactic: String,
    pub occurrences: usize,
    pub max_severity: String,
    pub evidence_refs: Vec<String>,
    pub finding_titles: Vec<String>,
    pub description: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TtpSummary {
    pub case_id: String,
    pub generated_at: u64,
    pub techniques: Vec<TechniqueSummary>,
    pub tactics_covered: Vec<String>,
    pub tactics_missing: Vec<String>,
    pub attack_story: String,
    pub coverage_score: u8,
}
