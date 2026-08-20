use std::fmt::Write;
use std::io::Read;

use flate2::read::ZlibDecoder;

use crate::core::{ElfAnalysis, ExtractedString, MachoAnalysis, OfficeAnalysis, ParsedSample, PeAnalysis, PdfAnalysis, StaticTtp};

pub const MAX_STRING_SCAN_SIZE: usize = 10 * 1024 * 1024; // 10 MB
pub const MAX_FULL_PARSE_SIZE: usize = 50 * 1024 * 1024;  // 50 MB

pub fn extract_urls_from_bytes(data: &[u8]) -> Vec<String> {
    let mut urls = Vec::new();
    let mut i = 0;
    while i + 7 < data.len() {
        if &data[i..i + 7] == b"http://" || (i + 8 < data.len() && &data[i..i + 8] == b"https://") {
            let start = i;
            i += if data[i + 4] == b's' { 8 } else { 7 };
            while i < data.len() && is_url_char(data[i]) {
                i += 1;
            }
            if let Ok(url) = std::str::from_utf8(&data[start..i]) {
                urls.push(url.to_string());
            }
            continue;
        }
        i += 1;
    }
    urls.sort();
    urls.dedup();
    urls.truncate(20);
    urls
}

pub fn is_url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || b == b'/'
        || b == b'.'
        || b == b'-'
        || b == b'_'
        || b == b'?'
        || b == b'='
        || b == b'&'
        || b == b'%'
        || b == b':'
        || b == b'#'
}

pub fn extract_printable_strings(data: &[u8]) -> Vec<ExtractedString> {
    let mut strings = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &b) in data.iter().enumerate() {
        if b.is_ascii_graphic() || b == b' ' {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start {
            if i - s >= 6 {
                let slice = &data[s..i];
                let cat = categorize_bytes(slice);
                strings.push(ExtractedString {
                    value: String::from_utf8_lossy(slice).into_owned(),
                    category: cat,
                });
            }
            start = None;
        }
    }
    strings.truncate(100);
    strings
}

fn categorize_bytes(slice: &[u8]) -> String {
    let s = std::str::from_utf8(slice).unwrap_or("");
    if s.starts_with("http://") || s.starts_with("https://") {
        "url".to_string()
    } else if s.starts_with("HKLM\\") || s.starts_with("HKCU\\") {
        "registry".to_string()
    } else if s.starts_with("C:\\") || s.starts_with('/') || s.starts_with("./") {
        "path".to_string()
    } else if s.contains('.')
        && s.split('.').count() == 4
        && s.chars().all(|c| c.is_ascii_digit() || c == '.')
    {
        "ip".to_string()
    } else {
        "other".to_string()
    }
}

pub fn bytes_contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if haystack.len() < needle.len() {
        return false;
    }
    (0..=haystack.len() - needle.len()).any(|i| {
        haystack[i..i + needle.len()]
            .iter()
            .zip(needle.iter())
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

pub fn find_all_bytes_ci(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut results = Vec::new();
    if needle.is_empty() || haystack.len() < needle.len() {
        return results;
    }
    for i in 0..=haystack.len() - needle.len() {
        if haystack[i..i + needle.len()]
            .iter()
            .zip(needle.iter())
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
        {
            results.push(i);
        }
    }
    results
}

pub fn extract_line_around(bytes: &[u8], pos: usize) -> &[u8] {
    let start = bytes[..pos]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |p| p + 1);
    let end = bytes[pos..]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(bytes.len(), |p| pos + p);
    &bytes[start..end]
}

pub fn bytes_starts_with_ci(bytes: &[u8], prefix: &[u8]) -> bool {
    if bytes.len() < prefix.len() {
        return false;
    }
    bytes[..prefix.len()]
        .iter()
        .zip(prefix.iter())
        .all(|(a, b)| a.to_ascii_lowercase() == *b)
}
pub fn detect_shellcode_pattern(data: &[u8]) -> bool {
    // Look for common shellcode indicators
    let patterns: &[&[u8]] = &[
        b"\x90\x90\x90\x90", // NOP sled
        b"\xcc\xcc\xcc\xcc", // INT3 sled
        b"\xfc\xe8",         // common x86 shellcode prologue
        b"\x48\x89\x5c",     // common x64 prologue
    ];
    for pat in patterns {
        if data.windows(pat.len()).any(|w| w == *pat) {
            return true;
        }
    }
    false
}
pub fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count == 0 {
            continue;
        }
        let p = count as f64 / len;
        entropy -= p * p.log2();
    }
    entropy as f32
}

pub fn decompress_flate(data: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let mut decoder = ZlibDecoder::new(data);
    let mut result = Vec::new();
    decoder.read_to_end(&mut result)?;
    Ok(result)
}
#[allow(dead_code)]
pub fn extract_static_ttps(sample: &ParsedSample) -> Vec<StaticTtp> {
    match sample {
        ParsedSample::Pe(pe) => extract_pe_ttps(pe),
        ParsedSample::Pdf(pdf) => extract_pdf_ttps(pdf),
        ParsedSample::Office(off) => extract_office_ttps(off),
        ParsedSample::Elf(elf) => extract_elf_ttps(elf),
        ParsedSample::Macho(macho) => extract_macho_ttps(macho),
        ParsedSample::Other { .. } => Vec::new(),
    }
}

pub fn extract_pe_ttps(pe: &PeAnalysis) -> Vec<StaticTtp> {
    let mut ttps = Vec::new();
    let apis_lower: Vec<String> = pe.suspicious_apis.iter().map(|a| a.to_ascii_lowercase()).collect();
    let imports_lower: Vec<String> = pe.imports.iter().map(|a| a.to_ascii_lowercase()).collect();
    let all_lower = [apis_lower.as_slice(), imports_lower.as_slice()].concat();

    if all_lower.iter().any(|a| a.contains("virtualprotectex") || a.contains("writeprocessmemory") || a.contains("createremotethread")) {
        ttps.push(StaticTtp {
            technique_id: "T1055".to_string(),
            technique_name: "Process Injection".to_string(),
            tactic: "defense-evasion".to_string(),
            source: "import_table".to_string(),
        });
    }
    if all_lower.iter().any(|a| a.contains("urldownloadtofile") || a.contains("winexec") || a.contains("shellexecute")) {
        ttps.push(StaticTtp {
            technique_id: "T1105".to_string(),
            technique_name: "Ingress Tool Transfer".to_string(),
            tactic: "command-and-control".to_string(),
            source: "import_table".to_string(),
        });
    }
    if pe.sections.iter().any(|s| s.name == ".text" && s.entropy > 7.0) {
        ttps.push(StaticTtp {
            technique_id: "T1027.002".to_string(),
            technique_name: "Software Packing".to_string(),
            tactic: "defense-evasion".to_string(),
            source: "section_entropy".to_string(),
        });
    }
    if pe.sections.iter().any(|s| s.is_writable && s.is_executable) {
        ttps.push(StaticTtp {
            technique_id: "T1055".to_string(),
            technique_name: "Process Injection".to_string(),
            tactic: "defense-evasion".to_string(),
            source: "wx_section".to_string(),
        });
    }
    if all_lower.iter().any(|a| a.contains("regsetvalueex")) && pe.strings.iter().any(|s| s.value.to_ascii_lowercase().contains("run")) {
        ttps.push(StaticTtp {
            technique_id: "T1547.001".to_string(),
            technique_name: "Registry Run Keys".to_string(),
            tactic: "persistence".to_string(),
            source: "strings".to_string(),
        });
    }
    if all_lower.iter().any(|a| a.contains("createservice") || a.contains("startservice")) {
        ttps.push(StaticTtp {
            technique_id: "T1543.003".to_string(),
            technique_name: "Windows Service".to_string(),
            tactic: "persistence".to_string(),
            source: "import_table".to_string(),
        });
    }
    if pe.suspicious_apis.iter().any(|a| a.contains("PEB traversal") || a.contains("GetPC")) {
        ttps.push(StaticTtp {
            technique_id: "T1055".to_string(),
            technique_name: "Process Injection".to_string(),
            tactic: "defense-evasion".to_string(),
            source: "shellcode_pattern".to_string(),
        });
    }
    ttps
}

pub fn extract_pdf_ttps(pdf: &PdfAnalysis) -> Vec<StaticTtp> {
    let mut ttps = Vec::new();
    if pdf.has_embedded_javascript && !pdf.open_actions.is_empty() {
        ttps.push(StaticTtp {
            technique_id: "T1203".to_string(),
            technique_name: "Exploitation for Client Execution".to_string(),
            tactic: "execution".to_string(),
            source: "javascript_openaction".to_string(),
        });
    }
    if !pdf.embedded_files.is_empty() {
        ttps.push(StaticTtp {
            technique_id: "T1204.002".to_string(),
            technique_name: "Malicious File".to_string(),
            tactic: "execution".to_string(),
            source: "embedded_executable".to_string(),
        });
    }
    if !pdf.urls.is_empty() {
        ttps.push(StaticTtp {
            technique_id: "T1071.001".to_string(),
            technique_name: "Application Layer Protocol: Web Protocols".to_string(),
            tactic: "command-and-control".to_string(),
            source: "uri".to_string(),
        });
    }
    ttps
}

pub fn extract_office_ttps(off: &OfficeAnalysis) -> Vec<StaticTtp> {
    let mut ttps = Vec::new();
    if off.vba_macros.iter().any(|m| m.is_auto_open) {
        ttps.push(StaticTtp {
            technique_id: "T1059.005".to_string(),
            technique_name: "Visual Basic".to_string(),
            tactic: "execution".to_string(),
            source: "vba_macro".to_string(),
        });
    }
    if !off.dde_fields.is_empty() {
        ttps.push(StaticTtp {
            technique_id: "T1203".to_string(),
            technique_name: "Exploitation for Client Execution".to_string(),
            tactic: "execution".to_string(),
            source: "dde_field".to_string(),
        });
    }
    if !off.remote_templates.is_empty() {
        ttps.push(StaticTtp {
            technique_id: "T1221".to_string(),
            technique_name: "Template Injection".to_string(),
            tactic: "defense-evasion".to_string(),
            source: "remote_template".to_string(),
        });
    }
    if off.equation_native_detected {
        ttps.push(StaticTtp {
            technique_id: "T1203".to_string(),
            technique_name: "Exploitation for Client Execution".to_string(),
            tactic: "execution".to_string(),
            source: "equation_native".to_string(),
        });
    }
    ttps
}

pub fn extract_elf_ttps(elf: &ElfAnalysis) -> Vec<StaticTtp> {
    let mut ttps = Vec::new();
    if elf.imported_functions.iter().any(|f| f.to_ascii_lowercase().contains("ptrace")) {
        ttps.push(StaticTtp {
            technique_id: "T1055".to_string(),
            technique_name: "Process Injection".to_string(),
            tactic: "defense-evasion".to_string(),
            source: "import_table".to_string(),
        });
    }
    if elf.imported_functions.iter().any(|f| f.to_ascii_lowercase().contains("execve"))
        && elf.imported_functions.iter().any(|f| f.to_ascii_lowercase().contains("socket")) {
        ttps.push(StaticTtp {
            technique_id: "T1059.004".to_string(),
            technique_name: "Unix Shell".to_string(),
            tactic: "execution".to_string(),
            source: "import_table".to_string(),
        });
    }
    if elf.imported_functions.iter().any(|f| f.to_ascii_lowercase().contains("dlopen"))
        && elf.imported_functions.iter().any(|f| f.to_ascii_lowercase().contains("dlsym")) {
        ttps.push(StaticTtp {
            technique_id: "T1574.006".to_string(),
            technique_name: "Dynamic Linker Hijacking".to_string(),
            tactic: "persistence".to_string(),
            source: "import_table".to_string(),
        });
    }
    if elf.has_wx_segment {
        ttps.push(StaticTtp {
            technique_id: "T1055".to_string(),
            technique_name: "Process Injection".to_string(),
            tactic: "defense-evasion".to_string(),
            source: "wx_segment".to_string(),
        });
    }
    ttps
}

pub fn extract_macho_ttps(macho: &MachoAnalysis) -> Vec<StaticTtp> {
    let mut ttps = Vec::new();
    if !macho.has_code_signature {
        ttps.push(StaticTtp {
            technique_id: "T1553.001".to_string(),
            technique_name: "Gatekeeper Bypass".to_string(),
            tactic: "defense-evasion".to_string(),
            source: "code_signature".to_string(),
        });
    }
    if macho.is_encrypted {
        ttps.push(StaticTtp {
            technique_id: "T1027".to_string(),
            technique_name: "Obfuscated Files or Information".to_string(),
            tactic: "defense-evasion".to_string(),
            source: "encrypted_segment".to_string(),
        });
    }
    if macho.suspicious_features.iter().any(|f| f.to_ascii_lowercase().contains("dyld")) {
        ttps.push(StaticTtp {
            technique_id: "T1574.006".to_string(),
            technique_name: "Dynamic Linker Hijacking".to_string(),
            tactic: "persistence".to_string(),
            source: "dyld_hijack".to_string(),
        });
    }
    ttps
}

pub fn build_sample_llm_prompt(sample: &ParsedSample) -> String {
    let mut prompt = String::new();
    prompt.push_str("Analyze this sample for malicious intent. Respond with a concise assessment (max 10 bullet points).\n\n");
    match sample {
        ParsedSample::Pe(pe) => {
            prompt.push_str("Type: PE executable\n");
            writeln!(prompt, "- Entry point: 0x{:X}", pe.entry_point).ok();
            writeln!(prompt, "- Compile time: {}", pe.compile_time).ok();
            writeln!(prompt, "- Packed: {}", pe.is_packed).ok();
            if let Some(ref hint) = pe.packer_hint {
                writeln!(prompt, "- Packer hint: {hint}").ok();
            }
            writeln!(prompt, "- Sections: {}", pe.sections.len()).ok();
            for sec in pe.sections.iter().take(5) {
                writeln!(prompt, "  * {} (entropy {:.1}, exec={}, write={})", sec.name, sec.entropy, sec.is_executable, sec.is_writable).ok();
            }
            writeln!(prompt, "- Suspicious APIs ({}): {}", pe.suspicious_apis.len(), pe.suspicious_apis.iter().take(5).cloned().collect::<Vec<_>>().join(", ")).ok();
            writeln!(prompt, "- Imports ({}): {}", pe.imports.len(), pe.imports.iter().take(5).cloned().collect::<Vec<_>>().join(", ")).ok();
            let urls: Vec<_> = pe.strings.iter().filter(|s| s.category == "url").take(5).map(|s| s.value.clone()).collect();
            if !urls.is_empty() {
                writeln!(prompt, "- URLs: {}", urls.join(", ")).ok();
            }
            let paths: Vec<_> = pe.strings.iter().filter(|s| s.category == "path" || s.category == "registry").take(5).map(|s| s.value.clone()).collect();
            if !paths.is_empty() {
                writeln!(prompt, "- Paths/Registry: {}", paths.join(", ")).ok();
            }
        }
        ParsedSample::Pdf(pdf) => {
            prompt.push_str("Type: PDF document\n");
            writeln!(prompt, "- Has embedded JavaScript: {}", pdf.has_embedded_javascript).ok();
            writeln!(prompt, "- JavaScript snippets: {}", pdf.javascript.len()).ok();
            for js in pdf.javascript.iter().take(3) {
                let snippet: String = js.chars().take(80).collect();
                writeln!(prompt, "  * {snippet}").ok();
            }
            writeln!(prompt, "- URLs: {}", pdf.urls.iter().take(5).cloned().collect::<Vec<_>>().join(", ")).ok();
            writeln!(prompt, "- OpenActions: {}", pdf.open_actions.len()).ok();
            writeln!(prompt, "- Embedded files: {}", pdf.embedded_files.len()).ok();
            writeln!(prompt, "- Suspicious streams: {}", pdf.suspicious_streams.len()).ok();
            for stream in pdf.suspicious_streams.iter().take(3) {
                writeln!(prompt, "  * id={} entropy={:.1} shellcode={}", stream.id, stream.entropy, stream.has_shellcode_pattern).ok();
            }
            writeln!(prompt, "- Object count: {}", pdf.object_count).ok();
        }
        ParsedSample::Office(off) => {
            prompt.push_str("Type: Office document\n");
            writeln!(prompt, "- Has macros: {}", off.has_macros).ok();
            writeln!(prompt, "- VBA modules: {}", off.vba_macros.len()).ok();
            for m in off.vba_macros.iter().take(3) {
                writeln!(prompt, "  * {} (auto_open={})", m.module_name, m.is_auto_open).ok();
            }
            writeln!(prompt, "- External links: {}", off.external_links.iter().take(5).cloned().collect::<Vec<_>>().join(", ")).ok();
            writeln!(prompt, "- DDE fields: {}", off.dde_fields.len()).ok();
            writeln!(prompt, "- Remote templates: {}", off.remote_templates.iter().take(5).cloned().collect::<Vec<_>>().join(", ")).ok();
            writeln!(prompt, "- Equation Native detected: {}", off.equation_native_detected).ok();
            writeln!(prompt, "- OLE streams: {}", off.ole_streams.len()).ok();
        }
        ParsedSample::Elf(elf) => {
            prompt.push_str("Type: ELF executable\n");
            writeln!(prompt, "- Architecture: {}", elf.architecture).ok();
            writeln!(prompt, "- Entry point: 0x{:X}", elf.entry_point).ok();
            writeln!(prompt, "- Stripped: {}", elf.is_stripped).ok();
            writeln!(prompt, "- Writable+Executable segment: {}", elf.has_wx_segment).ok();
            writeln!(prompt, "- High-entropy sections: {}", elf.high_entropy_sections.iter().take(5).cloned().collect::<Vec<_>>().join(", ")).ok();
            writeln!(prompt, "- Imported functions ({}): {}", elf.imported_functions.len(), elf.imported_functions.iter().take(5).cloned().collect::<Vec<_>>().join(", ")).ok();
            writeln!(prompt, "- Suspicious features: {}", elf.suspicious_features.iter().take(5).cloned().collect::<Vec<_>>().join(", ")).ok();
            let urls: Vec<_> = elf.strings.iter().filter(|s| s.category == "url").take(5).map(|s| s.value.clone()).collect();
            if !urls.is_empty() {
                writeln!(prompt, "- URLs: {}", urls.join(", ")).ok();
            }
        }
        ParsedSample::Macho(macho) => {
            prompt.push_str("Type: Mach-O executable\n");
            writeln!(prompt, "- Architecture: {}", macho.architecture).ok();
            writeln!(prompt, "- File type: {}", macho.file_type).ok();
            writeln!(prompt, "- Entry point: 0x{:X}", macho.entry_point).ok();
            writeln!(prompt, "- Code signature: {}", macho.has_code_signature).ok();
            writeln!(prompt, "- Encrypted: {}", macho.is_encrypted).ok();
            writeln!(prompt, "- Segments: {}", macho.segments.len()).ok();
            for seg in macho.segments.iter().take(5) {
                writeln!(prompt, "  * {} (exec={}, write={})", seg.name, seg.is_executable, seg.is_writable).ok();
            }
            writeln!(prompt, "- Suspicious features: {}", macho.suspicious_features.iter().take(5).cloned().collect::<Vec<_>>().join(", ")).ok();
            writeln!(prompt, "- Imported dylibs ({}): {}", macho.imported_dylibs.len(), macho.imported_dylibs.iter().take(5).cloned().collect::<Vec<_>>().join(", ")).ok();
        }
        ParsedSample::Other { file_type, note } => {
            writeln!(prompt, "Type: Other ({file_type}): {note}").ok();
        }
    }
    prompt
}

pub fn set_llm_assessment(sample: &mut ParsedSample, assessment: String) {
    match sample {
        ParsedSample::Pdf(a) => a.llm_assessment = Some(assessment),
        ParsedSample::Office(a) => a.llm_assessment = Some(assessment),
        ParsedSample::Pe(a) => a.llm_assessment = Some(assessment),
        ParsedSample::Elf(a) => a.llm_assessment = Some(assessment),
        ParsedSample::Macho(a) => a.llm_assessment = Some(assessment),
        ParsedSample::Other { .. } => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::float_cmp)]
    fn test_shannon_entropy_uniform() {
        let data = vec![0u8; 256];
        assert_eq!(shannon_entropy(&data), 0.0);
    }

    #[test]
    fn test_shannon_entropy_max() {
        let mut data = Vec::new();
        for i in 0..256u16 {
            data.push(i as u8);
        }
        let entropy = shannon_entropy(&data);
        assert!(entropy > 7.9 && entropy <= 8.0);
    }

    #[test]
    fn test_extract_urls_from_bytes() {
        let data = b"some prefix https://example.com/path?x=1 and http://test.io/page ";
        let urls = extract_urls_from_bytes(data);
        assert!(urls.contains(&"https://example.com/path?x=1".to_string()));
        assert!(urls.contains(&"http://test.io/page".to_string()));
    }
}
