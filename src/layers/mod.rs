/// APTIR Analysis Layers
///
/// Each layer produces deterministic output and can optionally be enhanced by LLM.
/// Layers are not independent tools — they are stages in a unified pipeline that
/// progressively reconstructs exploit chains and attacker TTPs.
pub mod behavior;
pub mod correlate;
pub mod evidence;
pub mod evtx;
pub mod hive;
pub mod hunt;
pub mod memory;
pub mod network;
pub mod pe_cfg;
pub mod pe_iat;
pub mod reasoning;
pub mod vulnerability;

use crate::core::AptirError;
use crate::skills::llm_client::LlmClient;
use crate::vault::CaseVault;
use log::warn;

/// Trait for every analysis layer.
/// Deterministic logic runs first; LLM enhancement is optional and non-blocking.
#[allow(dead_code)]
pub trait Layer {
    type Output;

    /// Deterministic core. Must succeed without LLM.
    fn run_deterministic(vault: &CaseVault) -> Result<Self::Output, AptirError>;

    /// LLM-enhanced version. Default: deterministic + optional async enhancement.
    fn run(vault: &CaseVault, llm: Option<&LlmClient>) -> Result<Self::Output, AptirError> {
        let mut output = Self::run_deterministic(vault)?;
        if let Some(client) = llm {
            if let Err(e) = Self::enhance_with_llm(&mut output, client) {
                warn!("    [llm-enhance] warning: {e}");
            }
        }
        Ok(output)
    }

    /// Override this to add LLM reasoning on top of deterministic output.
    fn enhance_with_llm(_output: &mut Self::Output, _llm: &LlmClient) -> Result<(), AptirError> {
        Ok(())
    }
}

// Re-export layer structs for convenience
pub use behavior::BehaviorLayer;
pub use correlate::CorrelateLayer;
pub use evidence::EvidenceLayer;
pub use hive::HiveLayer;
pub use hunt::HuntLayer;
pub use reasoning::ReasoningLayer;
pub use vulnerability::VulnerabilityLayer;
