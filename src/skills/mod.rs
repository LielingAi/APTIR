/// Reusable Skills (tools) that can be invoked by Layers or Agents.
/// Skills are deterministic wrappers around external tools or internal logic.
pub mod llm_client;
pub mod misp_client;
pub mod sandbox;
pub mod sigma_export;
pub mod stix_export;
pub mod virustotal;
pub mod volatility3;

use crate::core::AptirError;

/// Trait for a reusable skill.
#[allow(dead_code)]
pub trait Skill {
    fn name(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn run(&self, input: &serde_json::Value) -> Result<serde_json::Value, AptirError>;
}
