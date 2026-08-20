use crate::core::{PeAnalysis, PeSection};

#[allow(dead_code)]
pub struct IatHookResult {
    pub tampered_entries: Vec<TamperedImport>,
    pub iat_redirected_to_code: Vec<IatRedirected>,
    pub ordinals_mismatch: Vec<OrdinalMismatch>,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct TamperedImport {
    pub dll: String,
    pub func: String,
    pub int_value: u64,
    pub iat_value: u64,
    pub iat_slot_rva: u64,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct IatRedirected {
    pub dll: String,
    pub func: String,
    pub iat_slot_rva: u64,
    pub target_rva: u64,
    pub target_section: String,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct OrdinalMismatch {
    pub dll: String,
    pub func: String,
    pub expected_ordinal: u16,
    pub actual_ordinal: u16,
}

pub fn analyze_iat_hooks(pe: &PeAnalysis, sections: &[PeSection]) -> IatHookResult {
    let mut result = IatHookResult {
        tampered_entries: Vec::new(),
        iat_redirected_to_code: Vec::new(),
        ordinals_mismatch: Vec::new(),
    };

    if pe.import_entries.is_empty() {
        return result;
    }

    for entry in &pe.import_entries {
        // Detection 1: INT != IAT in static file
        if entry.int_rva != entry.iat_rva && entry.iat_rva != 0 {
            result.tampered_entries.push(TamperedImport {
                dll: entry.dll_name.clone(),
                func: entry.func_name.clone(),
                int_value: entry.int_rva,
                iat_value: entry.iat_rva,
                iat_slot_rva: entry.iat_slot_rva,
            });
        }

        // Detection 2: IAT entry points into the PE's own code section
        if entry.iat_rva != 0 {
            if let Some(sec) = sections.iter().find(|s| {
                let rva = entry.iat_rva as u32;
                rva >= s.raw_addr && rva < s.raw_addr + s.raw_size
            }) {
                if sec.is_executable {
                    result.iat_redirected_to_code.push(IatRedirected {
                        dll: entry.dll_name.clone(),
                        func: entry.func_name.clone(),
                        iat_slot_rva: entry.iat_slot_rva,
                        target_rva: entry.iat_rva,
                        target_section: sec.name.clone(),
                    });
                }
            }
        }
    }

    result
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct EatAnomaly {
    pub func_name: String,
    pub ordinal: u32,
    pub anomaly_type: String,
    pub description: String,
    pub rva: u64,
}

pub fn analyze_eat_hooks(pe: &PeAnalysis) -> Vec<EatAnomaly> {
    let mut anomalies = Vec::new();

    for exp in &pe.export_entries {
        if let Some(ref fwd) = exp.forwarder {
            if !is_common_forwarder(fwd) {
                anomalies.push(EatAnomaly {
                    func_name: exp.func_name.clone(),
                    ordinal: exp.ordinal,
                    anomaly_type: "suspicious_forwarder".to_string(),
                    description: format!("Export forwards to non-standard target: {fwd}"),
                    rva: exp.rva,
                });
            }
        }
    }

    anomalies
}

fn is_common_forwarder(fwd: &str) -> bool {
    let lower = fwd.to_ascii_lowercase();
    lower.starts_with("ntdll.")
        || lower.starts_with("kernel32.")
        || lower.starts_with("kernelbase.")
        || lower.starts_with("api-ms-win-")
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{ExportEntry, ImportEntry};

    #[test]
    fn test_analyze_iat_hooks_no_hooks() {
        let pe = PeAnalysis {
            import_entries: vec![ImportEntry {
                dll_name: "kernel32.dll".to_string(),
                func_name: "CreateFileA".to_string(),
                ordinal: Some(0),
                int_rva: 0x2000,
                iat_rva: 0x2000,
                iat_slot_rva: 0x3000,
            }],
            ..Default::default()
        };
        let sections = vec![PeSection {
            name: ".text".to_string(),
            virtual_size: 0x1000,
            raw_size: 0x200,
            raw_addr: 0x200,
            entropy: 0.0,
            characteristics: 0,
            is_executable: true,
            is_writable: false,
        }];
        let result = analyze_iat_hooks(&pe, &sections);
        assert!(result.tampered_entries.is_empty());
        assert!(result.iat_redirected_to_code.is_empty());
        assert!(result.ordinals_mismatch.is_empty());
    }

    #[test]
    fn test_analyze_iat_hooks_tampered() {
        let pe = PeAnalysis {
            import_entries: vec![ImportEntry {
                dll_name: "kernel32.dll".to_string(),
                func_name: "CreateFileA".to_string(),
                ordinal: Some(0),
                int_rva: 0x2000,
                iat_rva: 0x4000,
                iat_slot_rva: 0x3000,
            }],
            ..Default::default()
        };
        let sections = vec![PeSection {
            name: ".text".to_string(),
            virtual_size: 0x1000,
            raw_size: 0x200,
            raw_addr: 0x200,
            entropy: 0.0,
            characteristics: 0,
            is_executable: true,
            is_writable: false,
        }];
        let result = analyze_iat_hooks(&pe, &sections);
        assert_eq!(result.tampered_entries.len(), 1);
        assert_eq!(result.tampered_entries[0].dll, "kernel32.dll");
    }

    #[test]
    fn test_analyze_iat_hooks_redirected_to_code() {
        let pe = PeAnalysis {
            import_entries: vec![ImportEntry {
                dll_name: "kernel32.dll".to_string(),
                func_name: "CreateFileA".to_string(),
                ordinal: Some(0),
                int_rva: 0x2000,
                iat_rva: 0x250,
                iat_slot_rva: 0x3000,
            }],
            ..Default::default()
        };
        let sections = vec![PeSection {
            name: ".text".to_string(),
            virtual_size: 0x1000,
            raw_size: 0x200,
            raw_addr: 0x200,
            entropy: 0.0,
            characteristics: 0,
            is_executable: true,
            is_writable: false,
        }];
        let result = analyze_iat_hooks(&pe, &sections);
        assert_eq!(result.iat_redirected_to_code.len(), 1);
    }

    #[test]
    fn test_analyze_eat_hooks_forwarder() {
        let pe = PeAnalysis {
            export_entries: vec![
                ExportEntry {
                    func_name: "Func1".to_string(),
                    ordinal: 1,
                    rva: 0x1000,
                    forwarder: Some("ntdll.RtlInitString".to_string()),
                },
                ExportEntry {
                    func_name: "Func2".to_string(),
                    ordinal: 2,
                    rva: 0x2000,
                    forwarder: Some("evil.dll".to_string()),
                },
            ],
            ..Default::default()
        };
        let anomalies = analyze_eat_hooks(&pe);
        assert_eq!(anomalies.len(), 1);
        assert_eq!(anomalies[0].func_name, "Func2");
    }

    #[test]
    fn test_is_common_forwarder() {
        assert!(is_common_forwarder("ntdll.RtlInitString"));
        assert!(is_common_forwarder("kernel32.CreateFileA"));
        assert!(is_common_forwarder("api-ms-win-core-file-l1-1-0.dll"));
        assert!(!is_common_forwarder("evil.dll"));
    }
}
