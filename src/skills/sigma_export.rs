use std::fmt::Write;

use crate::core::Finding;
use crate::util;

/// Generate Sigma rules from APTIR findings
pub fn findings_to_sigma(findings: &[Finding], case_id: &str) -> String {
    let mut output = String::new();
    for (i, f) in findings.iter().enumerate() {
        let _ = writeln!(output, "{}", finding_to_sigma(f, case_id, i));
        if i < findings.len() - 1 {
            let _ = writeln!(output);
        }
    }
    output
}

fn finding_to_sigma(f: &Finding, case_id: &str, idx: usize) -> String {
    let ts = util::now_unix_secs();
    let date = format_unix_date(ts);

    let technique_tag = if !f.technique.is_empty() {
        format!("\n  - attack.{}", f.technique.replace('.', "").to_lowercase())
    } else {
        String::new()
    };

    let sigma_id = format!("aptir-{}-{:04}", &case_id[..case_id.len().min(8)], idx);
    let title = yaml_escape(&f.title);
    let description = yaml_escape(&f.description);
    let stage = yaml_escape(&f.attack_stage);

    // Map attack stage to logsource category
    let logsource = match f.attack_stage.as_str() {
        "persistence" | "privilege_escalation" =>
            "    category: process_creation\n    product: windows",
        "execution" =>
            "    category: process_creation\n    product: windows",
        "credential_access" =>
            "    category: process_access\n    product: windows",
        "defense_evasion" =>
            "    category: process_creation\n    product: windows",
        "command_and_control" =>
            "    category: network_connection\n    product: windows",
        _ =>
            "    category: process_creation\n    product: windows",
    };

    // Generate simple detection based on finding title/description keywords
    let detection_section = build_detection_section(f);

    format!(r##"title: {title}
id: {sigma_id}
status: experimental
description: {description}
references:
  - aptir://case/{case_id}
author: APTIR
date: {date}
tags:{technique_tag}
  - attack.{stage}
  - tlptlp:amber
logsource:
{logsource}
detection:
{detection_section}
falsepositives:
  - Unknown
level: {level}
"##,
        title = title,
        sigma_id = sigma_id,
        description = description,
        case_id = case_id,
        date = date,
        technique_tag = technique_tag,
        stage = stage.to_lowercase(),
        logsource = logsource,
        detection_section = detection_section,
        level = sigma_level(&f.severity),
    )
}

fn build_detection_section(f: &Finding) -> String {
    let mut det = String::new();
    let lower = f.title.to_lowercase();

    if lower.contains("mimikatz") || lower.contains("credential") {
        let _ = writeln!(det, "  selection_img:");
        let _ = writeln!(det, "    Image|endswith:");
        let _ = writeln!(det, "      - '\\\\mimikatz.exe'");
        let _ = writeln!(det, "      - '\\\\procdump.exe'");
        let _ = writeln!(det, "      - '\\\\lsass.exe'");
    } else if lower.contains("webshell") || lower.contains("php") || lower.contains("base64") {
        let _ = writeln!(det, "  selection_cmd:");
        let _ = writeln!(det, "    CommandLine|contains:");
        let _ = writeln!(det, "      - 'base64_decode'");
        let _ = writeln!(det, "      - 'eval('");
        let _ = writeln!(det, "      - 'system('");
    } else if lower.contains("powershell") {
        let _ = writeln!(det, "  selection:");
        let _ = writeln!(det, "    Image|endswith: '\\\\powershell.exe'");
        let _ = writeln!(det, "    CommandLine|contains: '-enc'");
    } else {
        let _ = writeln!(det, "  selection:");
        let _ = writeln!(det, "    CommandLine|contains:");
        let _ = writeln!(det, "      - '{}'", yaml_escape(&f.title));
    }

    let _ = writeln!(det, "  condition: selection");
    if det.contains("selection_img") {
        det = det.replace("  condition: selection", "  condition: selection_img or selection_cmd");
    }
    det
}

fn sigma_level(severity: &str) -> &str {
    match severity {
        "critical" => "critical",
        "high" => "high",
        "medium" => "medium",
        _ => "low",
    }
}

fn format_unix_date(ts: u64) -> String {
    let days = ts / 86400;
    let year = 1970 + (days as f64 / 365.25) as u64;
    let day_of_year = days - ((year - 1970) as f64 * 365.25) as u64;
    let month = (day_of_year / 31 + 1).min(12);
    let day = (day_of_year % 31 + 1).min(31);
    format!("{year:04}-{month:02}-{day:02}")
}

fn yaml_escape(s: &str) -> String {
    if s.contains(':') || s.contains('#') || s.contains('{') || s.contains('}')
        || s.contains('[') || s.contains(']') || s.contains(',') || s.contains('&')
        || s.contains('*') || s.contains('?') || s.contains('|') || s.contains('-')
        || s.contains('<') || s.contains('>') || s.contains('=') || s.contains('!')
        || s.contains('%') || s.contains('@') || s.contains('`')
        || s.starts_with(' ') || s.ends_with(' ')
    {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sigma_generation() {
        let findings = vec![
            Finding {
                finding_id: "FIND-000001".into(),
                severity: "high".into(),
                title: "Possible PHP webshell encoding".into(),
                description: "base64_decode appears in evidence and may indicate encoded PHP payloads.".into(),
                evidence_refs: vec!["EVID-000001".into()],
                attack_stage: "persistence".into(),
                technique: "T1505.003".into(),
                confidence: "medium".into(),
                chain_stage: None,
                suspected_cves: vec![],
                procedure: "".into(),
                iocs_extracted: vec![],
            },
            Finding {
                finding_id: "FIND-000002".into(),
                severity: "critical".into(),
                title: "Credential theft tool reference".into(),
                description: "Mimikatz reference observed in evidence.".into(),
                evidence_refs: vec!["EVID-000001".into()],
                attack_stage: "credential_access".into(),
                technique: "T1003".into(),
                confidence: "medium".into(),
                chain_stage: None,
                suspected_cves: vec![],
                procedure: "".into(),
                iocs_extracted: vec![],
            },
        ];

        let sigma = findings_to_sigma(&findings, "case-test-123");
        assert!(sigma.contains("title: Possible PHP webshell encoding"));
        assert!(sigma.contains("title: Credential theft tool reference"));
        assert!(sigma.contains("attack.t1505003"));
        assert!(sigma.contains("attack.t1003"));
        assert!(sigma.contains("aptir-case-tes-0000"));
    }

    #[test]
    fn test_sigma_empty() {
        let sigma = findings_to_sigma(&[], "empty");
        assert!(sigma.is_empty());
    }
}
