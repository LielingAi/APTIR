use serde_json::{json, Value};
use std::collections::HashSet;

use crate::core::{AnalysisOutput, StixBundle};

fn uuid_v4() -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        rand::random::<u32>(),
        rand::random::<u16>(),
        0x4000 | (rand::random::<u16>() & 0x0FFF),
        0x8000 | (rand::random::<u16>() & 0x3FFF),
        rand::random::<u64>() & 0xFFFF_FFFF_FFFF
    )
}

fn now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    unix_to_rfc3339(secs)
}

fn unix_to_rfc3339(secs: u64) -> String {
    const DAYS_IN_MONTH: [u64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut days = secs / 86400;
    let mut year = 1970u64;
    loop {
        let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
        let year_days = if leap { 366 } else { 365 };
        if days >= year_days {
            days -= year_days;
            year += 1;
        } else {
            break;
        }
    }
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let mut month = 0usize;
    while month < 12 {
        let dim = if month == 1 && leap { 29 } else { DAYS_IN_MONTH[month] };
        if days >= dim {
            days -= dim;
            month += 1;
        } else {
            break;
        }
    }
    let day = days + 1;
    let rem = secs % 86400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", year, month + 1, day, hour, min, sec)
}

pub fn export_to_stix(output: &AnalysisOutput) -> StixBundle {
    let mut objects: Vec<Value> = Vec::new();
    let identity_id = format!("identity--{}", uuid_v4());
    let created = now_rfc3339();

    // Identity
    objects.push(json!({
        "type": "identity",
        "spec_version": "2.1",
        "id": &identity_id,
        "name": "APTIR DFIR Workbench",
        "identity_class": "system",
        "created": &created,
        "modified": &created,
    }));

    // Collect unique IoCs
    let mut iocs: Vec<(&str, String)> = Vec::new();

    if let Some(ref net) = output.network_analysis {
        // Direct IoCs from network analysis
        for ioc in &net.iocs {
            if !ioc.value.is_empty() {
                iocs.push((&ioc.ioc_type, ioc.value.clone()));
            }
        }
        // DNS queries
        for dns in &net.dns_queries {
            if !dns.query_name.is_empty() {
                iocs.push(("domain", dns.query_name.clone()));
            }
            for ip in &dns.response_ips {
                if !ip.is_empty() {
                    iocs.push(("ip", ip.clone()));
                }
            }
        }
        // TLS SNI
        for tls in &net.tls_handshakes {
            if !tls.sni.is_empty() {
                iocs.push(("domain", tls.sni.clone()));
            }
        }
        // HTTP hosts
        for http in &net.http_requests {
            if !http.host.is_empty() {
                iocs.push(("domain", http.host.clone()));
            }
        }
    }

    if let Some(ref mem) = output.memory_analysis {
        for ioc in &mem.network_indicators {
            if !ioc.value.is_empty() {
                iocs.push((&ioc.ioc_type, ioc.value.clone()));
            }
        }
    }

    // Deduplicate
    let unique_iocs: HashSet<_> = iocs.into_iter().collect();

    let mut indicator_ids = Vec::new();
    for (ioc_type, value) in unique_iocs {
        let id = format!("indicator--{}", uuid_v4());
        let (pattern, pattern_type) = ioc_to_pattern(ioc_type, &value);
        objects.push(json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": &id,
            "created": &created,
            "modified": &created,
            "name": format!("IOC: {value}"),
            "description": format!("Detected {}: {}", ioc_type, value),
            "pattern": pattern,
            "pattern_type": pattern_type,
            "valid_from": &created,
            "labels": ["malicious-activity"],
            "created_by_ref": &identity_id,
        }));
        indicator_ids.push(id);
    }

    // Malware objects from high/critical findings
    let mut malware_ids = Vec::new();
    for finding in &output.findings {
        let sev = finding.severity.to_lowercase();
        if sev == "high" || sev == "critical" {
            let id = format!("malware--{}", uuid_v4());
            objects.push(json!({
                "type": "malware",
                "spec_version": "2.1",
                "id": &id,
                "created": &created,
                "modified": &created,
                "name": format!("Malware - {}", finding.technique),
                "description": &finding.description,
                "is_family": false,
                "malware_types": ["trojan"],
                "created_by_ref": &identity_id,
            }));
            malware_ids.push(id);
        }
    }

    // Attack patterns from techniques
    let mut technique_ids = std::collections::HashMap::new();
    for finding in &output.findings {
        if !finding.technique.is_empty() && !technique_ids.contains_key(&finding.technique) {
            let id = format!("attack-pattern--{}", uuid_v4());
            objects.push(json!({
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": &id,
                "created": &created,
                "modified": &created,
                "name": &finding.technique,
                "description": &finding.description,
                "created_by_ref": &identity_id,
            }));
            technique_ids.insert(finding.technique.clone(), id);
        }
    }

    // Relationships: indicator -> malware
    for ind_id in &indicator_ids {
        for mal_id in &malware_ids {
            objects.push(json!({
                "type": "relationship",
                "spec_version": "2.1",
                "id": format!("relationship--{}", uuid_v4()),
                "created": &created,
                "modified": &created,
                "relationship_type": "indicates",
                "source_ref": ind_id,
                "target_ref": mal_id,
            }));
        }
    }

    // Relationships: malware -> attack-pattern
    for finding in &output.findings {
        if let Some(ap_id) = technique_ids.get(&finding.technique) {
            for mal_id in &malware_ids {
                objects.push(json!({
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": format!("relationship--{}", uuid_v4()),
                    "created": &created,
                    "modified": &created,
                    "relationship_type": "uses",
                    "source_ref": mal_id,
                    "target_ref": ap_id,
                }));
            }
        }
    }

    let bundle = json!({
        "type": "bundle",
        "id": format!("bundle--{}", uuid_v4()),
        "spec_version": "2.1",
        "objects": objects,
    });

    StixBundle { bundle }
}

pub fn generate_taxii_collection_info() -> Value {
    json!({
        "id": format!("bundle--{}", uuid_v4()),
        "title": "APTIR Analysis Results",
        "description": "DFIR analysis output from APTIR workbench",
        "can_read": true,
        "can_write": false,
        "media_types": ["application/stix+json;version=2.1"],
    })
}

fn ioc_to_pattern(ioc_type: &str, value: &str) -> (String, String) {
    let pattern = match ioc_type.to_lowercase().as_str() {
        "ipv4-addr" | "ip" | "ipv4" => format!("[ipv4-addr:value = '{value}']"),
        "ipv6-addr" | "ipv6" => format!("[ipv6-addr:value = '{value}']"),
        "domain-name" | "domain" | "fqdn" => format!("[domain-name:value = '{value}']"),
        "url" => format!("[url:value = '{value}']"),
        "file:hashes.md5" | "md5" => format!("[file:hashes.MD5 = '{value}']"),
        "file:hashes.sha-256" | "sha256" | "sha-256" => format!("[file:hashes.'SHA-256' = '{value}']"),
        "email-addr" | "email" => format!("[email-addr:value = '{value}']"),
        _ => format!("[artifact:payload_bin = '{value}']"),
    };
    (pattern, "stix".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{
        AnalysisOutput, Finding, HttpRequest, IocRecord, MemoryAnalysis, NetworkAnalysis,
        TlsHandshake,
    };

    fn make_finding(severity: &str, technique: &str, description: &str) -> Finding {
        Finding {
            finding_id: "test-finding-1".to_string(),
            severity: severity.to_string(),
            title: "Test Finding".to_string(),
            description: description.to_string(),
            evidence_refs: vec![],
            attack_stage: "initial-access".to_string(),
            technique: technique.to_string(),
            confidence: "high".to_string(),
            chain_stage: None,
            suspected_cves: vec![],
            procedure: String::new(),
            iocs_extracted: vec![],
        }
    }

    #[test]
    fn test_export_basic_stix_bundle() {
        let mut output = AnalysisOutput::default();
        output.findings.push(make_finding("high", "T1055", "Process injection detected"));

        let mut net = NetworkAnalysis::default();
        net.iocs.push(IocRecord {
            ioc_type: "ip".to_string(),
            value: "192.168.1.100".to_string(),
            context: "c2 beacon".to_string(),
        });
        net.tls_handshakes.push(TlsHandshake {
            timestamp: 0,
            src_ip: "10.0.0.1".to_string(),
            dst_ip: "192.168.1.100".to_string(),
            src_port: 12345,
            dst_port: 443,
            sni: "evil.com".to_string(),
            ja3_fingerprint: String::new(),
            ja3_hash: String::new(),
            tls_version: "1.2".to_string(),
            cipher_suites: vec![],
            extensions: vec![],
            elliptic_curves: vec![],
            ec_point_formats: vec![],
        });
        net.http_requests.push(HttpRequest {
            timestamp: 0,
            method: "GET".to_string(),
            uri: "/malware.exe".to_string(),
            host: "evil.com".to_string(),
            user_agent: "Mozilla".to_string(),
            status_code: 200,
            request_body_sha256: None,
            response_body_sha256: None,
        });
        output.network_analysis = Some(net);

        let mut mem = MemoryAnalysis::default();
        mem.network_indicators.push(IocRecord {
            ioc_type: "domain".to_string(),
            value: "c2.example.com".to_string(),
            context: "injected module network ref".to_string(),
        });
        output.memory_analysis = Some(mem);

        let bundle = export_to_stix(&output);
        let obj_arr = bundle.bundle.get("objects").unwrap().as_array().unwrap();
        assert!(obj_arr.iter().any(|o| o.get("type").unwrap() == "identity"));
        assert!(obj_arr.iter().any(|o| o.get("type").unwrap() == "indicator"));
        assert!(obj_arr.iter().any(|o| o.get("type").unwrap() == "malware"));
        assert!(obj_arr.iter().any(|o| o.get("type").unwrap() == "attack-pattern"));

        // Verify deduplication: evil.com appears in TLS and HTTP but should be one indicator
        let domain_indicators: Vec<_> = obj_arr
            .iter()
            .filter(|o| {
                o.get("type").unwrap() == "indicator"
                    && o.get("pattern")
                        .and_then(|p| p.as_str())
                        .is_some_and(|p| p.contains("evil.com"))
            })
            .collect();
        assert_eq!(domain_indicators.len(), 1);
    }

    #[test]
    fn test_export_no_duplicates_without_network_or_memory() {
        let output = AnalysisOutput::default();
        let bundle = export_to_stix(&output);
        let obj_arr = bundle.bundle.get("objects").unwrap().as_array().unwrap();
        // Should still have identity
        assert!(obj_arr.iter().any(|o| o.get("type").unwrap() == "identity"));
    }

    #[test]
    fn test_ioc_to_pattern() {
        assert_eq!(
            ioc_to_pattern("ip", "1.2.3.4").0,
            "[ipv4-addr:value = '1.2.3.4']"
        );
        assert_eq!(
            ioc_to_pattern("domain", "evil.com").0,
            "[domain-name:value = 'evil.com']"
        );
        assert_eq!(
            ioc_to_pattern("sha256", "abc123").0,
            "[file:hashes.'SHA-256' = 'abc123']"
        );
        assert_eq!(
            ioc_to_pattern("md5", "d41d8cd98f00b204e9800998ecf8427e").0,
            "[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']"
        );
        assert_eq!(
            ioc_to_pattern("url", "http://evil.com/malware.exe").0,
            "[url:value = 'http://evil.com/malware.exe']"
        );
        assert_eq!(
            ioc_to_pattern("email", "attacker@evil.com").0,
            "[email-addr:value = 'attacker@evil.com']"
        );
    }

    #[test]
    fn test_taxii_collection_info() {
        let info = generate_taxii_collection_info();
        assert_eq!(info.get("title").unwrap(), "APTIR Analysis Results");
        assert_eq!(info.get("can_read").unwrap(), true);
        assert_eq!(info.get("can_write").unwrap(), false);
    }

    #[test]
    fn test_unix_to_rfc3339_format() {
        let ts = unix_to_rfc3339(0);
        assert!(ts.contains('T'));
        assert!(ts.ends_with('Z'));
        assert_eq!(ts, "1970-01-01T00:00:00Z");

        let ts2 = unix_to_rfc3339(86400);
        assert_eq!(ts2, "1970-01-02T00:00:00Z");
    }
}
