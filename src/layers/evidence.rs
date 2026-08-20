use std::fs;

use crate::core::{EvidenceRecord, ParsedSample};
use crate::skills::llm_client::LlmClient;
use crate::vault::CaseVault;
use log::warn;

pub struct EvidenceLayer;

pub struct EvidenceLayerOutput {
    pub records: Vec<EvidenceRecord>,
    pub parsed_samples: Vec<(String, ParsedSample)>, // (evidence_id, parsed)
}

impl EvidenceLayer {
    pub fn run(
        vault: &CaseVault,
        llm: Option<&LlmClient>,
    ) -> EvidenceLayerOutput {
        let records = vault.read_manifest();
        let mut parsed_samples = Vec::new();

        for record in &records {
            let path = vault.absolute_evidence_path(record);
            if let Ok(bytes) = fs::read(&path) {
                if let Some(parsed) = try_parse_sample(&bytes, &record.title) {
                    parsed_samples.push((record.evidence_id.clone(), parsed));
                }
            }
        }

        // LLM enhancement: analyze each parsed sample for malicious intent
        if let Some(client) = llm {
            for (evidence_id, parsed) in &mut parsed_samples {
                let prompt = common::build_sample_llm_prompt(parsed);
                match client.query(&prompt) {
                    Ok(response) => {
                        let trimmed = response.trim();
                        if trimmed.len() > 20 {
                            common::set_llm_assessment(parsed, trimmed.to_string());
                        }
                    }
                    Err(e) => {
                        warn!("    [evidence] LLM warning for {evidence_id}: {e}");
                    }
                }
            }
        }

        EvidenceLayerOutput {
            records,
            parsed_samples,
        }
    }
}

pub fn try_parse_sample(bytes: &[u8], title: &str) -> Option<ParsedSample> {
    let lower = title.to_ascii_lowercase();

    if lower.ends_with(".pdf") {
        return Some(pdf::parse_pdf_stub(bytes));
    }
    if lower.ends_with(".doc")
        || lower.ends_with(".docx")
        || lower.ends_with(".xls")
        || lower.ends_with(".xlsx")
        || lower.ends_with(".ppt")
        || lower.ends_with(".pptx")
        || lower.ends_with(".rtf")
    {
        return Some(office::parse_office_stub(bytes));
    }
    if lower.ends_with(".exe") || lower.ends_with(".dll") || lower.ends_with(".sys") {
        return Some(pe::parse_pe_stub(bytes));
    }
    if lower.ends_with(".elf") || lower.ends_with(".so") || lower.ends_with(".o") || lower.ends_with(".bin") {
        return Some(elf::parse_elf_stub(bytes));
    }
    if lower.ends_with(".macho") || lower.ends_with(".dylib") || lower.ends_with(".bundle") {
        return Some(macho::parse_macho_stub(bytes));
    }
    if bytes.starts_with(b"MZ") {
        return Some(pe::parse_pe_stub(bytes));
    }
    if bytes.starts_with(b"\x7fELF") {
        return Some(elf::parse_elf_stub(bytes));
    }
    if bytes.starts_with(b"\xcf\xfa\xed\xfe")
        || bytes.starts_with(b"\xca\xfe\xba\xbe")
        || bytes.starts_with(b"\xce\xfa\xed\xfe")
    {
        return Some(macho::parse_macho_stub(bytes));
    }

    None
}

pub mod common;
pub mod pdf;
pub mod office;
pub mod pe;
pub mod elf;
pub mod macho;

pub use common::*;
