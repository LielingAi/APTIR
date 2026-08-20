use std::collections::{HashMap, HashSet};
use std::fs;
use std::fmt::Write;

use crate::core::{AptirError, DnsQuery, HttpRequest, IocRecord, NetworkAnalysis, NetworkFlow, TlsHandshake, TlsServerResponse};
use crate::layers::evidence::shannon_entropy;
use crate::skills::llm_client::LlmClient;
use crate::vault::CaseVault;

pub struct NetworkLayer;

impl NetworkLayer {
    pub fn run(vault: &CaseVault, llm: Option<&LlmClient>) -> Result<NetworkAnalysis, AptirError> {
        let mut analysis = NetworkAnalysis::default();
        let net_dir = vault.root.join("network");
        if !net_dir.exists() {
            return Ok(analysis);
        }

        for entry in fs::read_dir(&net_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file() {
                if let Ok(bytes) = fs::read(&path) {
                    if is_pcap(&bytes) {
                        parse_pcap(&bytes, &mut analysis);
                    } else if is_pcapng(&bytes) {
                        analysis.suspicious_features.push(format!(
                            "PCAP-NG not fully supported: {}",
                            path.display()
                        ));
                    } else {
                        // Try raw text logs (CSV/JSONL)
                        if let Ok(text) = String::from_utf8(bytes.clone()) {
                            parse_text_logs(&text, &mut analysis);
                        }
                    }
                }
            }
        }

        // DGA detection heuristics
        detect_dga(&mut analysis);

        // Suspicious feature detection
        detect_network_anomalies(&mut analysis);

        // Extract IOCs from parsed data
        extract_iocs(&mut analysis);

        // LLM enhancement
        if let Some(client) = llm {
            if !analysis.flows.is_empty() {
                let prompt = build_network_llm_prompt(&analysis);
                if let Ok(response) = client.query(&prompt) {
                    if response.trim().len() > 30 {
                        analysis.llm_narrative = Some(response.trim().to_string());
                    }
                }
            }
        }

        Ok(analysis)
    }
}

// ============================================================================
// PCAP detection
// ============================================================================

fn is_pcap(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    magic == 0xa1b2_c3d4 || magic == 0xd4c3_b2a1
}

fn is_pcapng(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    magic == 0x0a0d_0d0a
}

// ============================================================================
// PCAP parsing
// ============================================================================

fn parse_pcap(bytes: &[u8], analysis: &mut NetworkAnalysis) {
    if bytes.len() < 24 {
        return;
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let swap = if magic == 0xa1b2_c3d4 {
        false
    } else if magic == 0xd4c3_b2a1 {
        true
    } else {
        return;
    };

    let mut flow_timestamps: HashMap<String, Vec<u64>> = HashMap::new();

    let mut offset = 24;
    while offset + 16 <= bytes.len() {
        let ts_sec = u64::from(read_u32(bytes, offset, swap));
        let _ts_usec = u64::from(read_u32(bytes, offset + 4, swap));
        let timestamp = ts_sec;
        let incl_len = read_u32(bytes, offset + 8, swap) as usize;

        let data_start = offset + 16;
        let data_end = data_start + incl_len;
        if data_end > bytes.len() {
            break;
        }

        parse_packet(timestamp, &bytes[data_start..data_end], analysis, &mut flow_timestamps);
        offset = data_end;
    }

    // Beaconing detection
    for (key, timestamps) in &flow_timestamps {
        if timestamps.len() >= 5 {
            let mut intervals = Vec::new();
            for window in timestamps.windows(2) {
                intervals.push(window[1].saturating_sub(window[0]));
            }
            if intervals.is_empty() {
                continue;
            }
            let avg = intervals.iter().sum::<u64>() / intervals.len() as u64;
            let variance = intervals
                .iter()
                .map(|&i| {
                    let diff = i.abs_diff(avg);
                    diff * diff
                })
                .sum::<u64>() as f64
                / intervals.len() as f64;
            let stddev = variance.sqrt();
            if stddev < 1.0 {
                analysis.suspicious_features.push(format!(
                    "Beaconing detected: {} ({} packets, stddev={:.2}s)",
                    key,
                    timestamps.len(),
                    stddev
                ));
            }
        }
    }
}

fn read_u32(bytes: &[u8], offset: usize, swap: bool) -> u32 {
    let b = [bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]];
    if swap {
        u32::from_be_bytes(b)
    } else {
        u32::from_le_bytes(b)
    }
}

#[allow(dead_code)]
fn read_u16(bytes: &[u8], offset: usize, swap: bool) -> u16 {
    let b = [bytes[offset], bytes[offset + 1]];
    if swap {
        u16::from_be_bytes(b)
    } else {
        u16::from_le_bytes(b)
    }
}

// ============================================================================
// TLS parsing
// ============================================================================

fn fnv1a_32(data: &[u8]) -> u32 {
    const FNV_PRIME: u32 = 16_777_619;
    const FNV_OFFSET: u32 = 2_166_136_261;
    let mut hash = FNV_OFFSET;
    for byte in data {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Parse a TLS `ClientHello` from a TCP payload.
/// Returns None if the payload does not contain a valid `ClientHello`.
fn parse_tls_client_hello(
    tcp_payload: &[u8],
    timestamp: u64,
    src_ip: &str,
    dst_ip: &str,
    src_port: u16,
    dst_port: u16,
) -> Option<TlsHandshake> {
    // Need at least TLS record header (5 bytes)
    if tcp_payload.len() < 5 {
        return None;
    }

    // ContentType must be Handshake (0x16)
    if tcp_payload[0] != 0x16 {
        return None;
    }

    // Record version (2 bytes, big-endian)
    let _record_version = u16::from_be_bytes([tcp_payload[1], tcp_payload[2]]);

    // Record length (2 bytes, big-endian)
    let record_len = u16::from_be_bytes([tcp_payload[3], tcp_payload[4]]) as usize;

    // Ensure we have enough bytes for the full record
    if tcp_payload.len() < 5 + record_len {
        return None;
    }

    let record_data = &tcp_payload[5..5 + record_len];

    // Handshake header: 1 byte type + 3 bytes length
    if record_data.len() < 4 {
        return None;
    }

    // Handshake type must be ClientHello (0x01)
    if record_data[0] != 0x01 {
        return None;
    }

    let hello_len = ((record_data[1] as usize) << 16)
        | ((record_data[2] as usize) << 8)
        | (record_data[3] as usize);

    if record_data.len() < 4 + hello_len {
        return None;
    }

    let mut pos = 4;
    let hello_end = 4 + hello_len;

    // ClientHello version (2 bytes)
    if pos + 2 > hello_end {
        return None;
    }
    let client_version = u16::from_be_bytes([record_data[pos], record_data[pos + 1]]);
    pos += 2;

    // Random (32 bytes)
    if pos + 32 > hello_end {
        return None;
    }
    pos += 32;

    // Session ID length (1 byte)
    if pos + 1 > hello_end {
        return None;
    }
    let session_id_len = record_data[pos] as usize;
    pos += 1;
    if pos + session_id_len > hello_end {
        return None;
    }
    pos += session_id_len;

    // Cipher suites length (2 bytes)
    if pos + 2 > hello_end {
        return None;
    }
    let cipher_suites_len = u16::from_be_bytes([record_data[pos], record_data[pos + 1]]) as usize;
    pos += 2;
    if pos + cipher_suites_len > hello_end {
        return None;
    }

    let mut cipher_suites = Vec::new();
    for i in 0..cipher_suites_len / 2 {
        let suite = u16::from_be_bytes([
            record_data[pos + i * 2],
            record_data[pos + i * 2 + 1],
        ]);
        cipher_suites.push(suite);
    }
    pos += cipher_suites_len;

    // Compression methods length (1 byte)
    if pos + 1 > hello_end {
        return None;
    }
    let compression_len = record_data[pos] as usize;
    pos += 1;
    if pos + compression_len > hello_end {
        return None;
    }
    pos += compression_len;

    // Extensions length (2 bytes)
    if pos + 2 > hello_end {
        return None;
    }
    let extensions_len = u16::from_be_bytes([record_data[pos], record_data[pos + 1]]) as usize;
    pos += 2;
    if pos + extensions_len > hello_end {
        return None;
    }

    let extensions_end = pos + extensions_len;
    let mut sni = String::new();
    let mut extensions = Vec::new();
    let mut elliptic_curves = Vec::new();
    let mut ec_point_formats = Vec::new();
    let mut tls_version = client_version;

    while pos + 4 <= extensions_end {
        let ext_type = u16::from_be_bytes([record_data[pos], record_data[pos + 1]]);
        let ext_len = u16::from_be_bytes([record_data[pos + 2], record_data[pos + 3]]) as usize;
        pos += 4;

        if pos + ext_len > extensions_end {
            return None;
        }

        extensions.push(ext_type);

        match ext_type {
            0x0000 => {
                // SNI extension
                if ext_len >= 2 {
                    let sni_list_len =
                        u16::from_be_bytes([record_data[pos], record_data[pos + 1]]) as usize;
                    let mut sni_pos = pos + 2;
                    let sni_list_end = (sni_pos + sni_list_len).min(pos + ext_len);

                    while sni_pos + 3 <= sni_list_end {
                        let name_type = record_data[sni_pos];
                        let name_len = u16::from_be_bytes([
                            record_data[sni_pos + 1],
                            record_data[sni_pos + 2],
                        ]) as usize;
                        sni_pos += 3;

                        if sni_pos + name_len > sni_list_end {
                            break;
                        }

                        if name_type == 0 {
                            // hostname
                            sni = String::from_utf8_lossy(
                                &record_data[sni_pos..sni_pos + name_len],
                            )
                            .to_string();
                            break;
                        }
                        sni_pos += name_len;
                    }
                }
            }
            0x000a => {
                // supported_groups / elliptic_curves
                if ext_len >= 2 {
                    let list_len =
                        u16::from_be_bytes([record_data[pos], record_data[pos + 1]]) as usize;
                    let mut curve_pos = pos + 2;
                    let curve_end = (curve_pos + list_len).min(pos + ext_len);
                    while curve_pos + 2 <= curve_end {
                        let curve = u16::from_be_bytes([
                            record_data[curve_pos],
                            record_data[curve_pos + 1],
                        ]);
                        elliptic_curves.push(curve);
                        curve_pos += 2;
                    }
                }
            }
            0x000b => {
                // ec_point_formats
                if ext_len >= 1 {
                    let list_len = record_data[pos] as usize;
                    let mut fmt_pos = pos + 1;
                    let fmt_end = (fmt_pos + list_len).min(pos + ext_len);
                    while fmt_pos < fmt_end {
                        ec_point_formats.push(record_data[fmt_pos]);
                        fmt_pos += 1;
                    }
                }
            }
            0x002b => {
                // supported_versions
                if ext_len >= 3 {
                    let list_len = record_data[pos] as usize;
                    let mut ver_pos = pos + 1;
                    let ver_end = (ver_pos + list_len).min(pos + ext_len);
                    while ver_pos + 2 <= ver_end {
                        let ver = u16::from_be_bytes([
                            record_data[ver_pos],
                            record_data[ver_pos + 1],
                        ]);
                        if ver == 0x0304 {
                            tls_version = 0x0304;
                        }
                        ver_pos += 2;
                    }
                }
            }
            _ => {}
        }

        pos += ext_len;
    }

    // Build JA3 fingerprint string
    let version_str = client_version.to_string();

    let cipher_str = cipher_suites
        .iter()
        .map(std::string::ToString::to_string)
        .collect::<Vec<_>>()
        .join("-");

    let ext_str = extensions
        .iter()
        .map(std::string::ToString::to_string)
        .collect::<Vec<_>>()
        .join("-");

    let curve_str = elliptic_curves
        .iter()
        .map(std::string::ToString::to_string)
        .collect::<Vec<_>>()
        .join("-");

    let ec_fmt_str = ec_point_formats
        .iter()
        .map(std::string::ToString::to_string)
        .collect::<Vec<_>>()
        .join("-");

    let ja3_fingerprint = format!(
        "{version_str},{cipher_str},{ext_str},{curve_str},{ec_fmt_str}"
    );

    let ja3_hash = format!("{:08x}", fnv1a_32(ja3_fingerprint.as_bytes()));

    let tls_version_str = match tls_version {
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        _ => "Unknown",
    }
    .to_string();

    Some(TlsHandshake {
        timestamp,
        src_ip: src_ip.to_string(),
        dst_ip: dst_ip.to_string(),
        src_port,
        dst_port,
        sni,
        ja3_fingerprint,
        ja3_hash,
        tls_version: tls_version_str,
        cipher_suites,
        extensions,
        elliptic_curves,
        ec_point_formats,
    })
}

/// Parse a TLS `ServerHello` from a TLS record (including 5-byte record header).
fn parse_tls_server_hello(
    record: &[u8],
    timestamp: u64,
    src_ip: &str,
    dst_ip: &str,
    src_port: u16,
    dst_port: u16,
) -> Option<TlsServerResponse> {
    // Need at least TLS record header (5 bytes)
    if record.len() < 5 {
        return None;
    }

    // ContentType must be Handshake (0x16)
    if record[0] != 0x16 {
        return None;
    }

    let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() < 5 + record_len {
        return None;
    }

    let handshake_data = &record[5..5 + record_len];

    // Handshake header: 1 byte type + 3 bytes length
    if handshake_data.len() < 4 || handshake_data[0] != 0x02 {
        return None;
    }

    let hello_len = ((handshake_data[1] as usize) << 16)
        | ((handshake_data[2] as usize) << 8)
        | (handshake_data[3] as usize);
    if handshake_data.len() < 4 + hello_len {
        return None;
    }

    let mut pos = 4;
    let hello_end = 4 + hello_len;

    // ServerHello version (2 bytes)
    if pos + 2 > hello_end {
        return None;
    }
    let version = u16::from_be_bytes([handshake_data[pos], handshake_data[pos + 1]]);
    pos += 2;

    // Random (32 bytes)
    if pos + 32 > hello_end {
        return None;
    }
    pos += 32;

    // Session ID length (1 byte)
    if pos + 1 > hello_end {
        return None;
    }
    let session_id_len = handshake_data[pos] as usize;
    pos += 1;
    if pos + session_id_len > hello_end {
        return None;
    }
    pos += session_id_len;

    // Cipher Suite (2 bytes)
    if pos + 2 > hello_end {
        return None;
    }
    let cipher_suite = u16::from_be_bytes([handshake_data[pos], handshake_data[pos + 1]]);
    pos += 2;

    // Compression Method (1 byte)
    if pos + 1 > hello_end {
        return None;
    }
    pos += 1;

    // Extensions length (2 bytes)
    if pos + 2 > hello_end {
        // No extensions; that's allowed
    }

    let mut extensions = Vec::new();
    if pos + 2 <= hello_end {
        let extensions_len = u16::from_be_bytes([handshake_data[pos], handshake_data[pos + 1]]) as usize;
        pos += 2;
        if pos + extensions_len <= hello_end {
            let extensions_end = pos + extensions_len;
            while pos + 4 <= extensions_end {
                let ext_type = u16::from_be_bytes([handshake_data[pos], handshake_data[pos + 1]]);
                let ext_len = u16::from_be_bytes([handshake_data[pos + 2], handshake_data[pos + 3]]) as usize;
                pos += 4;
                if pos + ext_len > extensions_end {
                    break;
                }
                extensions.push(ext_type);
                pos += ext_len;
            }
        }
    }

    let tls_version_str = match version {
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        _ => "Unknown",
    }
    .to_string();

    let ext_str = extensions
        .iter()
        .map(std::string::ToString::to_string)
        .collect::<Vec<_>>()
        .join("-");

    let ja3s_input = format!("{version},{cipher_suite},{ext_str}");
    let ja3s_hash = format!("{:08x}", fnv1a_32(ja3s_input.as_bytes()));

    Some(TlsServerResponse {
        timestamp,
        src_ip: src_ip.to_string(),
        dst_ip: dst_ip.to_string(),
        src_port,
        dst_port,
        tls_version: tls_version_str,
        cipher_suite,
        certificate_subjects: Vec::new(),
        certificate_issuers: Vec::new(),
        is_self_signed: false,
        has_expired_cert: false,
        ja3s_fingerprint: ja3s_hash,
    })
}

/// Lightweight DER scanner for X.509 Common Name extraction.
///
/// ⚠️ LIMITATION: This is NOT a full ASN.1/X.509 parser. It scans for the
/// OID 2.5.4.3 (Common Name) byte pattern and extracts the following string
/// value using short definite length encoding only. It will fail on:
/// - Certificates with long definite length (>127 bytes) CN values
/// - Complex ASN.1 structures with nested contexts
/// - Non-UTF8/PrintableString/IA5String CN encodings
/// - Proper Subject/Issuer distinction (uses heuristic: first CN=Subject, second=Issuer)
///
/// For production-grade certificate parsing, consider integrating `rasn` or `x509-parser`.
/// OID 2.5.4.3 = [0x06, 0x03, 0x55, 0x04, 0x03]
fn extract_x509_cn_heuristic(cert_der: &[u8]) -> Vec<String> {
    let mut cns = Vec::new();
    let oid = [0x06, 0x03, 0x55, 0x04, 0x03]; // OID for Common Name
    for i in 0..cert_der.len().saturating_sub(oid.len() + 2) {
        if cert_der[i..i + oid.len()] == oid {
            let tag = cert_der[i + oid.len()];
            if tag == 0x0C || tag == 0x13 || tag == 0x16 {
                let len_byte = cert_der[i + oid.len() + 1];
                let len = if len_byte < 0x80 { len_byte as usize } else { 0 };
                let start = i + oid.len() + 2;
                let end = start + len;
                if end <= cert_der.len() && len > 0 && len < 256 {
                    if let Ok(s) = std::str::from_utf8(&cert_der[start..end]) {
                        cns.push(s.to_string());
                    }
                }
            }
        }
    }
    cns
}

/// Parse TLS Certificate handshake message from a TLS record.
fn parse_tls_certificates(
    record: &[u8],
    timestamp: u64,
    src_ip: &str,
    dst_ip: &str,
    src_port: u16,
    dst_port: u16,
    analysis: &mut NetworkAnalysis,
) {
    if record.len() < 5 || record[0] != 0x16 {
        return;
    }
    let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() < 5 + record_len {
        return;
    }
    let handshake_data = &record[5..5 + record_len];
    if handshake_data.len() < 4 || handshake_data[0] != 0x0b {
        return;
    }

    let certs_len = ((handshake_data[1] as usize) << 16)
        | ((handshake_data[2] as usize) << 8)
        | (handshake_data[3] as usize);
    if handshake_data.len() < 4 + certs_len {
        return;
    }

    let mut pos = 4;
    let certs_end = 4 + certs_len;

    let mut all_subjects = Vec::new();
    let mut all_issuers = Vec::new();

    while pos + 3 <= certs_end {
        let certificate_len = ((handshake_data[pos] as usize) << 16)
            | ((handshake_data[pos + 1] as usize) << 8)
            | (handshake_data[pos + 2] as usize);
        pos += 3;
        if pos + certificate_len > certs_end || certificate_len == 0 {
            break;
        }
        let cert_der = &handshake_data[pos..pos + certificate_len];
        let cns = extract_x509_cn_heuristic(cert_der);
        if !cns.is_empty() {
            all_subjects.push(cns[0].clone());
            if cns.len() > 1 {
                all_issuers.push(cns[1].clone());
            } else {
                all_issuers.push(cns[0].clone());
            }
        }
        pos += certificate_len;
    }

    if all_subjects.is_empty() {
        return;
    }

    // Update the most recent matching TlsServerResponse for this flow
    let mut updated = false;
    for srv in analysis.tls_servers.iter_mut().rev() {
        if srv.src_ip == src_ip
            && srv.dst_ip == dst_ip
            && srv.src_port == src_port
            && srv.dst_port == dst_port
        {
            srv.certificate_subjects.extend(all_subjects.clone());
            srv.certificate_issuers.extend(all_issuers.clone());
            for subj in &srv.certificate_subjects {
                if srv.certificate_issuers.iter().any(|iss| iss == subj) {
                    srv.is_self_signed = true;
                }
            }
            updated = true;
            break;
        }
    }

    // If no matching server response, create a placeholder entry
    if !updated {
        let is_self_signed = all_subjects.iter().any(|s| all_issuers.iter().any(|i| i == s));
        analysis.tls_servers.push(TlsServerResponse {
            timestamp,
            src_ip: src_ip.to_string(),
            dst_ip: dst_ip.to_string(),
            src_port,
            dst_port,
            tls_version: String::new(),
            cipher_suite: 0,
            certificate_subjects: all_subjects,
            certificate_issuers: all_issuers,
            is_self_signed,
            has_expired_cert: false,
            ja3s_fingerprint: String::new(),
        });
    }
}

/// Walk through a TCP payload and parse all TLS records contained within.
fn parse_tls_records(
    data: &[u8],
    timestamp: u64,
    src_ip: &str,
    dst_ip: &str,
    src_port: u16,
    dst_port: u16,
    analysis: &mut NetworkAnalysis,
) {
    let mut offset = 0;
    while offset + 5 <= data.len() {
        if data[offset] != 0x16 {
            break;
        }
        let record_len = u16::from_be_bytes([data[offset + 3], data[offset + 4]]) as usize;
        let record_end = offset + 5 + record_len;
        if record_end > data.len() {
            break;
        }

        if let Some(tls) = parse_tls_client_hello(
            &data[offset..record_end],
            timestamp,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
        ) {
            analysis.tls_handshakes.push(tls);
        }

        if let Some(srv) = parse_tls_server_hello(
            &data[offset..record_end],
            timestamp,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
        ) {
            analysis.tls_servers.push(srv);
        }

        parse_tls_certificates(
            &data[offset..record_end],
            timestamp,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            analysis,
        );

        offset = record_end;
    }
}

/// Check if a string looks like an IP address.
fn looks_like_ip(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

fn parse_packet(
    timestamp: u64,
    data: &[u8],
    analysis: &mut NetworkAnalysis,
    flow_timestamps: &mut HashMap<String, Vec<u64>>,
) {
    if data.len() < 14 {
        return;
    }
    let eth_type = u16::from_be_bytes([data[12], data[13]]);
    if eth_type != 0x0800 {
        return;
    }

    // IPv4 header
    if data.len() < 14 + 20 {
        return;
    }
    let ip_start = 14;
    let version_ihl = data[ip_start];
    let ihl = (version_ihl & 0x0F) as usize * 4;
    if data.len() < ip_start + ihl {
        return;
    }

    let protocol = data[ip_start + 9];
    let src_ip = format!(
        "{}.{}.{}.{}",
        data[ip_start + 12],
        data[ip_start + 13],
        data[ip_start + 14],
        data[ip_start + 15]
    );
    let dst_ip = format!(
        "{}.{}.{}.{}",
        data[ip_start + 16],
        data[ip_start + 17],
        data[ip_start + 18],
        data[ip_start + 19]
    );

    let transport_start = ip_start + ihl;
    if data.len() < transport_start + 8 {
        return;
    }

    match protocol {
        6 => {
            // TCP
            if data.len() < transport_start + 20 {
                return;
            }
            let src_port =
                u16::from_be_bytes([data[transport_start], data[transport_start + 1]]);
            let dst_port =
                u16::from_be_bytes([data[transport_start + 2], data[transport_start + 3]]);
            let data_offset = ((data[transport_start + 12] >> 4) & 0x0F) as usize * 4;
            let payload_start = transport_start + data_offset;

            let flow_key = format!("{src_ip}:{src_port} -> {dst_ip}:{dst_port} TCP");
            flow_timestamps.entry(flow_key).or_default().push(timestamp);

            update_flow(
                analysis,
                timestamp,
                &src_ip,
                &dst_ip,
                src_port,
                dst_port,
                "TCP",
                data.len() as u64,
            );

            if payload_start < data.len() {
                extract_http(
                    timestamp,
                    &data[payload_start..],
                    &src_ip,
                    src_port,
                    &dst_ip,
                    dst_port,
                    analysis,
                );

                // Try TLS records (ClientHello, ServerHello, Certificates)
                parse_tls_records(
                    &data[payload_start..],
                    timestamp,
                    &src_ip,
                    &dst_ip,
                    src_port,
                    dst_port,
                    analysis,
                );
            }
        }
        17 => {
            // UDP
            let src_port =
                u16::from_be_bytes([data[transport_start], data[transport_start + 1]]);
            let dst_port =
                u16::from_be_bytes([data[transport_start + 2], data[transport_start + 3]]);
            let udp_len =
                u16::from_be_bytes([data[transport_start + 4], data[transport_start + 5]]) as usize;
            let payload_start = transport_start + 8;
            let payload_end = (transport_start + udp_len).min(data.len());

            let flow_key = format!("{src_ip}:{src_port} -> {dst_ip}:{dst_port} UDP");
            flow_timestamps.entry(flow_key).or_default().push(timestamp);

            let payload_len = payload_end.saturating_sub(payload_start);
            update_flow(
                analysis,
                timestamp,
                &src_ip,
                &dst_ip,
                src_port,
                dst_port,
                "UDP",
                (payload_len) as u64,
            );

            if (dst_port == 53 || src_port == 53) && payload_start < payload_end {
                extract_dns(timestamp, &data[payload_start..payload_end], analysis);
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn update_flow(
    analysis: &mut NetworkAnalysis,
    timestamp: u64,
    src_ip: &str,
    dst_ip: &str,
    src_port: u16,
    dst_port: u16,
    protocol: &str,
    bytes: u64,
) {
    if let Some(flow) = analysis.flows.iter_mut().find(|f| {
        f.src_ip == src_ip
            && f.dst_ip == dst_ip
            && f.src_port == src_port
            && f.dst_port == dst_port
            && f.protocol == protocol
    }) {
        flow.byte_count += bytes;
        flow.packet_count += 1;
        if timestamp < flow.timestamp_start {
            flow.timestamp_start = timestamp;
        }
        if timestamp > flow.timestamp_end {
            flow.timestamp_end = timestamp;
        }
    } else {
        analysis.flows.push(NetworkFlow {
            src_ip: src_ip.to_string(),
            dst_ip: dst_ip.to_string(),
            src_port,
            dst_port,
            protocol: protocol.to_string(),
            byte_count: bytes,
            packet_count: 1,
            timestamp_start: timestamp,
            timestamp_end: timestamp,
        });
    }
}

// ============================================================================
// HTTP extraction
// ============================================================================

fn extract_http(
    timestamp: u64,
    payload: &[u8],
    src_ip: &str,
    _src_port: u16,
    dst_ip: &str,
    dst_port: u16,
    analysis: &mut NetworkAnalysis,
) {
    let Ok(payload_str) = std::str::from_utf8(payload) else { return };

    let methods = ["GET ", "POST ", "PUT ", "HEAD "];
    let mut found = false;
    let mut method = "";
    for m in &methods {
        if payload_str.starts_with(m) {
            found = true;
            method = *m;
            break;
        }
    }
    if !found {
        return;
    }

    let mut lines = payload_str.lines();
    let first_line = lines.next().unwrap_or("");
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let uri = parts[1].to_string();

    let mut host = String::new();
    let mut user_agent = String::new();

    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.starts_with("Host:") {
            host = line.trim_start_matches("Host:").trim().to_string();
        } else if line.starts_with("User-Agent:") {
            user_agent = line.trim_start_matches("User-Agent:").trim().to_string();
        }
    }

    // Suspicious features
    if dst_port != 80 && dst_port != 443 && dst_port != 8080 {
        analysis.suspicious_features.push(format!(
            "C2 over HTTP: {} {} to non-standard port {} on {}",
            method.trim(),
            uri,
            dst_port,
            dst_ip
        ));
    }

    let ua_lower = user_agent.to_lowercase();
    if ua_lower.contains("powershell")
        || ua_lower.contains("wget")
        || ua_lower.contains("curl")
        || ua_lower.contains("python")
    {
        analysis.suspicious_features.push(format!(
            "Suspicious User-Agent from {src_ip}: {user_agent}"
        ));
    }

    analysis.http_requests.push(HttpRequest {
        timestamp,
        method: method.trim().to_string(),
        uri,
        host,
        user_agent,
        status_code: 0,
        request_body_sha256: None,
        response_body_sha256: None,
    });
}

// ============================================================================
// DNS extraction
// ============================================================================

fn extract_dns(timestamp: u64, payload: &[u8], analysis: &mut NetworkAnalysis) {
    if payload.len() < 12 {
        return;
    }
    let questions = u16::from_be_bytes([payload[4], payload[5]]);
    if questions == 0 {
        return;
    }

    let mut offset = 12;
    for _ in 0..questions {
        if offset >= payload.len() {
            return;
        }
        let (name, new_offset) = parse_dns_name(payload, offset);
        if new_offset + 2 > payload.len() {
            return;
        }
        let qtype = u16::from_be_bytes([payload[new_offset], payload[new_offset + 1]]);
        offset = new_offset + 4; // QTYPE + QCLASS

        let qtype_str = match qtype {
            1 => "A",
            5 => "CNAME",
            15 => "MX",
            16 => "TXT",
            28 => "AAAA",
            _ => "OTHER",
        };

        analysis.dns_queries.push(DnsQuery {
            timestamp,
            query_name: name,
            query_type: qtype_str.to_string(),
            response_ips: Vec::new(),
            is_dga: false,
        });
    }
}

fn parse_dns_name(packet: &[u8], mut offset: usize) -> (String, usize) {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut jump_offset = 0;

    loop {
        if offset >= packet.len() {
            break;
        }
        let len = packet[offset];
        if len == 0 {
            if !jumped {
                offset += 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            // Compression pointer
            if offset + 1 >= packet.len() {
                break;
            }
            let ptr = ((u16::from(len) & 0x3F) << 8) | u16::from(packet[offset + 1]);
            if !jumped {
                jump_offset = offset + 2;
                jumped = true;
            }
            offset = ptr as usize;
            continue;
        }
        offset += 1;
        if offset + len as usize > packet.len() {
            break;
        }
        labels.push(String::from_utf8_lossy(&packet[offset..offset + len as usize]).to_string());
        offset += len as usize;
    }

    let final_offset = if jumped { jump_offset } else { offset };
    (labels.join("."), final_offset)
}

// ============================================================================
// Text log parsing
// ============================================================================

fn parse_text_logs(text: &str, analysis: &mut NetworkAnalysis) {
    let first_line = text.lines().next().unwrap_or("");
    if first_line.contains("timestamp") && first_line.contains("src_ip") {
        parse_csv_logs(text, analysis);
    } else {
        parse_jsonl_logs(text, analysis);
    }
}

fn parse_csv_logs(text: &str, analysis: &mut NetworkAnalysis) {
    let mut lines = text.lines();
    let Some(header) = lines.next() else { return };
    let cols: Vec<&str> = header.split(',').map(|s| s.trim_matches('"')).collect();

    let src_ip_idx = cols.iter().position(|&c| c == "src_ip");
    let dst_ip_idx = cols.iter().position(|&c| c == "dst_ip");
    let src_port_idx = cols.iter().position(|&c| c == "src_port");
    let dst_port_idx = cols.iter().position(|&c| c == "dst_port");
    let protocol_idx = cols.iter().position(|&c| c == "protocol");
    let timestamp_idx = cols.iter().position(|&c| c == "timestamp");

    for line in lines {
        let parts: Vec<&str> = line.split(',').map(|s| s.trim_matches('"')).collect();
        if parts.len() < cols.len() {
            continue;
        }
        let src_ip = src_ip_idx.map(|i| parts[i].to_string()).unwrap_or_default();
        let dst_ip = dst_ip_idx.map(|i| parts[i].to_string()).unwrap_or_default();
        let src_port = src_port_idx.and_then(|i| parts[i].parse().ok()).unwrap_or(0);
        let dst_port = dst_port_idx.and_then(|i| parts[i].parse().ok()).unwrap_or(0);
        let protocol = protocol_idx.map_or_else(|| "TCP".to_string(), |i| parts[i].to_string());
        let timestamp = timestamp_idx.and_then(|i| parts[i].parse().ok()).unwrap_or(0);

        if !src_ip.is_empty() && !dst_ip.is_empty() {
            update_flow(
                analysis, timestamp, &src_ip, &dst_ip, src_port, dst_port, &protocol, 0,
            );
        }
    }
}

fn parse_jsonl_logs(text: &str, analysis: &mut NetworkAnalysis) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
            let src_ip = val.get("src_ip").and_then(|v| v.as_str()).unwrap_or("");
            let dst_ip = val.get("dst_ip").and_then(|v| v.as_str()).unwrap_or("");
            let src_port = val.get("src_port").and_then(serde_json::Value::as_u64).unwrap_or(0) as u16;
            let dst_port = val.get("dst_port").and_then(serde_json::Value::as_u64).unwrap_or(0) as u16;
            let protocol = val.get("protocol").and_then(|v| v.as_str()).unwrap_or("TCP");
            let timestamp = val.get("timestamp").and_then(serde_json::Value::as_u64).unwrap_or(0);

            if !src_ip.is_empty() && !dst_ip.is_empty() {
                update_flow(
                    analysis, timestamp, src_ip, dst_ip, src_port, dst_port, protocol, 0,
                );
            }
        }
    }
}

// ============================================================================
// DGA detection
// ============================================================================

fn detect_dga(analysis: &mut NetworkAnalysis) {
    for dns in &mut analysis.dns_queries {
        let name = &dns.query_name;
        let domain_part = name.rsplit_once('.').map_or(name.as_str(), |x| x.0);
        if domain_part.len() > 20 {
            let digit_count = domain_part.chars().filter(char::is_ascii_digit).count();
            let digit_ratio = digit_count as f64 / domain_part.len() as f64;
            let entropy = shannon_entropy(domain_part.as_bytes());
            if digit_ratio > 0.6 || entropy > 3.5 {
                dns.is_dga = true;
            }
        }
    }
}

// ============================================================================
// Anomaly detection
// ============================================================================

fn detect_network_anomalies(analysis: &mut NetworkAnalysis) {
    // Large outbound transfer
    for flow in &analysis.flows {
        if flow.byte_count > 10_000_000 {
            analysis.suspicious_features.push(format!(
                "Large outbound transfer: {} -> {} ({} bytes)",
                flow.src_ip, flow.dst_ip, flow.byte_count
            ));
        }
    }

    // DNS tunneling candidate
    let mut domain_subdomains: HashMap<String, Vec<String>> = HashMap::new();
    for dns in &analysis.dns_queries {
        let parts: Vec<&str> = dns.query_name.rsplitn(2, '.').collect();
        if parts.len() == 2 {
            let domain = parts[0].to_string();
            let subdomain = parts[1].to_string();
            domain_subdomains.entry(domain).or_default().push(subdomain);
        }
    }
    for (domain, subdomains) in &domain_subdomains {
        if subdomains.len() > 10 {
            let long_random = subdomains.iter().filter(|s| s.len() > 20).count();
            if long_random > 5 {
                analysis.suspicious_features.push(format!(
                    "DNS tunneling candidate: {} queries to {} with long subdomains",
                    subdomains.len(),
                    domain
                ));
            }
        }
    }

    // C2 over HTTP via high-entropy URI
    for http in &analysis.http_requests {
        if http.uri.len() > 100 {
            let path_entropy = shannon_entropy(http.uri.as_bytes());
            if path_entropy > 4.5 {
                analysis.suspicious_features.push(format!(
                    "C2 over HTTP candidate: {} {} (entropy: {:.2})",
                    http.method, http.uri, path_entropy
                ));
            }
        }
    }

    // Suspicious TLS indicators
    for tls in &analysis.tls_handshakes {
        if tls.sni.is_empty() {
            analysis.suspicious_features.push(format!(
                "TLS with no SNI: {}:{} -> {}:{}",
                tls.src_ip, tls.src_port, tls.dst_ip, tls.dst_port
            ));
        }

        if tls.dst_port != 443 && tls.dst_port != 8443 {
            analysis.suspicious_features.push(format!(
                "TLS to non-standard port: {}:{} -> {}:{} (SNI: {})",
                tls.src_ip, tls.src_port, tls.dst_ip, tls.dst_port, tls.sni
            ));
        }

        if !tls.sni.is_empty() && looks_like_ip(&tls.sni) {
            analysis.suspicious_features.push(format!(
                "Self-signed certificate indicator: TLS SNI is IP address {} in {}:{} -> {}:{}",
                tls.sni, tls.src_ip, tls.src_port, tls.dst_ip, tls.dst_port
            ));
        }
    }

    // Suspicious TLS server indicators
    for srv in &analysis.tls_servers {
        if srv.is_self_signed {
            analysis.suspicious_features.push(format!(
                "Self-signed TLS certificate: {}:{} -> {}:{}",
                srv.src_ip, srv.src_port, srv.dst_ip, srv.dst_port
            ));
        }

        if srv.tls_version == "TLS 1.0" || srv.tls_version == "TLS 1.1" {
            analysis.suspicious_features.push(format!(
                "TLS 1.0/1.1 downgrade: {}:{} -> {}:{}",
                srv.src_ip, srv.src_port, srv.dst_ip, srv.dst_port
            ));
        }
    }

    // TLS certificate subject mismatch
    for tls in &analysis.tls_handshakes {
        if tls.sni.is_empty() {
            continue;
        }
        for srv in &analysis.tls_servers {
            if srv.src_ip == tls.dst_ip
                && srv.dst_ip == tls.src_ip
                && srv.src_port == tls.dst_port
                && srv.dst_port == tls.src_port
            {
                if !srv.certificate_subjects.iter().any(|subj| {
                    subj == &tls.sni
                        || tls.sni.ends_with(subj)
                        || subj.ends_with(&tls.sni)
                }) {
                    analysis.suspicious_features.push(format!(
                        "TLS certificate subject mismatch: SNI={} but cert={:?} for {}:{} -> {}:{}",
                        tls.sni,
                        srv.certificate_subjects,
                        tls.src_ip,
                        tls.src_port,
                        tls.dst_ip,
                        tls.dst_port
                    ));
                }
                break;
            }
        }
    }
}

// ============================================================================
// IOC extraction
// ============================================================================

fn extract_iocs(analysis: &mut NetworkAnalysis) {
    let mut seen = HashSet::new();
    for flow in &analysis.flows {
        // Skip RFC 1918 addresses for IOC extraction
        let is_private = flow.dst_ip.starts_with("192.168.")
            || flow.dst_ip.starts_with("10.")
            || (flow.dst_ip.starts_with("172.") && {
                if let Some(second) = flow.dst_ip.split('.').nth(1) {
                    if let Ok(n) = second.parse::<u8>() {
                        (16..=31).contains(&n)
                    } else {
                        false
                    }
                } else {
                    false
                }
            });
        if !is_private && seen.insert(flow.dst_ip.clone()) {
            analysis.iocs.push(IocRecord {
                ioc_type: "ip".to_string(),
                value: flow.dst_ip.clone(),
                context: format!("Network flow destination ({}:{})", flow.protocol, flow.dst_port),
            });
        }
    }
    for dns in &analysis.dns_queries {
        if seen.insert(dns.query_name.clone()) {
            analysis.iocs.push(IocRecord {
                ioc_type: "domain".to_string(),
                value: dns.query_name.clone(),
                context: format!("DNS query (type {})", dns.query_type),
            });
        }
    }
    for http in &analysis.http_requests {
        if !http.host.is_empty() && seen.insert(http.host.clone()) {
            analysis.iocs.push(IocRecord {
                ioc_type: "domain".to_string(),
                value: http.host.clone(),
                context: format!("HTTP {} {}", http.method, http.uri),
            });
        }
    }
}

// ============================================================================
// LLM prompt builder
// ============================================================================

fn build_network_llm_prompt(analysis: &NetworkAnalysis) -> String {
    let mut prompt = String::from(
        "You are a network forensics analyst. Review the following network telemetry and identify suspicious patterns, C2 channels, and data exfiltration.\n\n",
    );
    writeln!(prompt, "Flows: {}", analysis.flows.len()).ok();
    writeln!(prompt, "DNS queries: {}", analysis.dns_queries.len()).ok();
    writeln!(prompt, "HTTP requests: {}", analysis.http_requests.len()).ok();

    prompt.push_str("\n## Top Destinations\n");
    for flow in analysis.flows.iter().take(10) {
        writeln!(prompt, "- {}:{} -> {}:{} ({} bytes, {} packets)",
            flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port, flow.byte_count, flow.packet_count
        ).ok();
    }

    prompt.push_str("\n## DNS Queries\n");
    for dns in analysis.dns_queries.iter().take(10) {
        writeln!(prompt, "- {} (type: {}) DGA={}",
            dns.query_name, dns.query_type, dns.is_dga
        ).ok();
    }

    prompt.push_str("\n## HTTP Requests\n");
    for http in analysis.http_requests.iter().take(10) {
        writeln!(prompt, "- {} {} (Host: {})",
            http.method, http.uri, http.host
        ).ok();
    }

    prompt.push_str("\n## TLS ClientHellos\n");
    for tls in analysis.tls_handshakes.iter().take(10) {
        writeln!(prompt, "- {} -> {} (SNI: {}, JA3: {}, Version: {})",
            tls.src_ip, tls.dst_ip, tls.sni, tls.ja3_hash, tls.tls_version
        ).ok();
    }

    prompt.push_str("\n## TLS Server Responses\n");
    for srv in analysis.tls_servers.iter().take(10) {
        writeln!(prompt, "- {} -> {} (cipher: 0x{:04x}, JA3S: {}, self-signed: {})",
            srv.src_ip, srv.dst_ip, srv.cipher_suite, srv.ja3s_fingerprint, srv.is_self_signed
        ).ok();
        for subj in &srv.certificate_subjects {
            writeln!(prompt, "  Cert Subject: {subj}").ok();
        }
    }

    prompt.push_str("\n## Suspicious Features\n");
    for feat in &analysis.suspicious_features {
        writeln!(prompt, "- {feat}").ok();
    }

    prompt.push_str("\nProvide: 1) Attack narrative based on network traffic. 2) Likely C2 channels. 3) Recommended network containment actions.");
    prompt
}

// ============================================================================
// Unit tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_pcap() {
        let mut pcap = Vec::new();
        pcap.extend_from_slice(&0xa1b2_c3d4_u32.to_le_bytes());
        assert!(is_pcap(&pcap));

        let mut pcap_be = Vec::new();
        pcap_be.extend_from_slice(&0xd4c3_b2a1_u32.to_le_bytes());
        assert!(is_pcap(&pcap_be));

        let not_pcap = b"hello world";
        assert!(!is_pcap(not_pcap));
    }

    #[test]
    fn test_pcap_parsing() {
        // Build a minimal PCAP with 1 packet
        let mut pcap = Vec::new();
        // Global header (little-endian)
        pcap.extend_from_slice(&0xa1b2_c3d4_u32.to_le_bytes()); // magic
        pcap.extend_from_slice(&2u16.to_le_bytes()); // major
        pcap.extend_from_slice(&4u16.to_le_bytes()); // minor
        pcap.extend_from_slice(&0i32.to_le_bytes()); // thiszone
        pcap.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
        pcap.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
        pcap.extend_from_slice(&1u32.to_le_bytes()); // linktype Ethernet

        // Build a minimal Ethernet + IP + UDP + DNS packet
        let mut pkt = Vec::new();
        // Ethernet header (14 bytes)
        pkt.extend_from_slice(&[0x00; 6]); // dst MAC
        pkt.extend_from_slice(&[0x00; 6]); // src MAC
        pkt.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4

        // Minimal DNS payload (header 12 + QNAME 10 + QTYPE 2 + QCLASS 2 = 26 bytes)
        let mut dns = Vec::new();
        dns.extend_from_slice(&0u16.to_be_bytes()); // txid
        dns.extend_from_slice(&0x0100u16.to_be_bytes()); // flags: standard query
        dns.extend_from_slice(&1u16.to_be_bytes()); // questions
        dns.extend_from_slice(&0u16.to_be_bytes()); // answer RRs
        dns.extend_from_slice(&0u16.to_be_bytes()); // authority RRs
        dns.extend_from_slice(&0u16.to_be_bytes()); // additional RRs
        dns.push(4);
        dns.extend_from_slice(b"test");
        dns.push(3);
        dns.extend_from_slice(b"com");
        dns.push(0); // end of name
        dns.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
        dns.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN

        let ip_total_len = 20 + 8 + dns.len();
        let udp_len = 8 + dns.len();

        // IPv4 header (20 bytes, no options)
        pkt.push(0x45); // version 4, IHL 5
        pkt.push(0x00); // DSCP/ECN
        pkt.extend_from_slice(&(ip_total_len as u16).to_be_bytes()); // total length
        pkt.extend_from_slice(&0u16.to_be_bytes()); // identification
        pkt.extend_from_slice(&0u16.to_be_bytes()); // flags/fragment
        pkt.push(64); // TTL
        pkt.push(17); // protocol = UDP
        pkt.extend_from_slice(&0u16.to_be_bytes()); // checksum (ignored)
        pkt.extend_from_slice(&[192, 168, 1, 1]); // src IP
        pkt.extend_from_slice(&[8, 8, 8, 8]); // dst IP

        // UDP header (8 bytes)
        pkt.extend_from_slice(&12345u16.to_be_bytes()); // src port
        pkt.extend_from_slice(&53u16.to_be_bytes()); // dst port
        pkt.extend_from_slice(&(udp_len as u16).to_be_bytes()); // length
        pkt.extend_from_slice(&0u16.to_be_bytes()); // checksum

        pkt.extend_from_slice(&dns);

        // Packet header
        pcap.extend_from_slice(&1000u32.to_le_bytes()); // ts_sec
        pcap.extend_from_slice(&0u32.to_le_bytes()); // ts_usec
        pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes()); // incl_len
        pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes()); // orig_len
        pcap.extend_from_slice(&pkt);

        let mut analysis = NetworkAnalysis::default();
        parse_pcap(&pcap, &mut analysis);
        assert!(!analysis.dns_queries.is_empty(), "Expected at least one DNS query");
        assert_eq!(analysis.dns_queries[0].query_name, "test.com");
    }

    #[test]
    fn test_tls_clienthello_parsing() {
        // Build a minimal TLS 1.2 ClientHello
        let mut tls = Vec::new();
        // Record layer
        tls.push(0x16); // Handshake
        tls.extend_from_slice(&0x0303u16.to_be_bytes()); // TLS 1.2

        // We'll compute the handshake length later
        let handshake_start = tls.len();
        tls.extend_from_slice(&0u16.to_be_bytes()); // placeholder for length

        // Handshake header
        tls.push(0x01); // ClientHello
        let hello_len_pos = tls.len();
        tls.extend_from_slice(&[0u8; 3]); // placeholder for hello length

        let hello_start = tls.len();
        tls.extend_from_slice(&0x0303u16.to_be_bytes()); // version TLS 1.2
        tls.extend_from_slice(&[0u8; 32]); // random
        tls.push(0); // session ID length
        tls.extend_from_slice(&2u16.to_be_bytes()); // cipher suites length
        tls.extend_from_slice(&0x002fu16.to_be_bytes()); // TLS_RSA_WITH_AES_128_CBC_SHA
        tls.push(1); // compression methods length
        tls.push(0); // null compression

        // Extensions
        let ext_len_pos = tls.len();
        tls.extend_from_slice(&0u16.to_be_bytes()); // placeholder
        let ext_start = tls.len();

        // SNI extension
        tls.extend_from_slice(&0x0000u16.to_be_bytes()); // ext type = server_name
        tls.extend_from_slice(&0u16.to_be_bytes()); // placeholder length
        let sni_ext_start = tls.len();
        tls.extend_from_slice(&0u16.to_be_bytes()); // SNI list length
        let sni_list_start = tls.len();
        tls.push(0); // name type = hostname
        tls.extend_from_slice(&0u16.to_be_bytes()); // name length placeholder
        let name_start = tls.len();
        tls.extend_from_slice(b"example.com");
        let name_len = tls.len() - name_start;
        tls[sni_list_start - 2..sni_list_start]
            .copy_from_slice(&(name_len as u16 + 3).to_be_bytes());
        tls[sni_list_start + 1..sni_list_start + 3]
            .copy_from_slice(&(name_len as u16).to_be_bytes());
        let sni_ext_len = tls.len() - sni_ext_start;
        tls[sni_ext_start - 2..sni_ext_start]
            .copy_from_slice(&(sni_ext_len as u16).to_be_bytes());

        let ext_len = tls.len() - ext_start;
        tls[ext_len_pos..ext_len_pos + 2].copy_from_slice(&(ext_len as u16).to_be_bytes());

        let hello_len = tls.len() - hello_start;
        let hello_len_bytes = [
            ((hello_len >> 16) & 0xFF) as u8,
            ((hello_len >> 8) & 0xFF) as u8,
            (hello_len & 0xFF) as u8,
        ];
        tls[hello_len_pos..hello_len_pos + 3].copy_from_slice(&hello_len_bytes);

        let handshake_len = tls.len() - handshake_start - 2;
        tls[handshake_start..handshake_start + 2]
            .copy_from_slice(&(handshake_len as u16).to_be_bytes());

        if let Some(hs) = parse_tls_client_hello(&tls, 1000, "192.168.1.1", "10.0.0.1", 54321, 443)
        {
            assert_eq!(hs.sni, "example.com");
            assert_eq!(hs.tls_version, "TLS 1.2");
            assert!(!hs.ja3_fingerprint.is_empty());
            assert!(!hs.ja3_hash.is_empty());
        } else {
            panic!("Failed to parse TLS ClientHello");
        }
    }

    #[test]
    fn test_tls_server_hello_parsing() {
        let mut record = Vec::new();
        record.push(0x16); // Handshake
        record.extend_from_slice(&0x0303u16.to_be_bytes()); // TLS 1.2

        let handshake_start = record.len();
        record.extend_from_slice(&0u16.to_be_bytes()); // placeholder length

        record.push(0x02); // ServerHello
        let hello_len_pos = record.len();
        record.extend_from_slice(&[0u8; 3]);

        let hello_start = record.len();
        record.extend_from_slice(&0x0303u16.to_be_bytes()); // version
        record.extend_from_slice(&[0u8; 32]); // random
        record.push(0); // session ID length
        record.extend_from_slice(&0x002fu16.to_be_bytes()); // cipher suite RSA_AES_128_CBC_SHA
        record.push(0); // compression method
        record.extend_from_slice(&0u16.to_be_bytes()); // extensions length

        let hello_len = record.len() - hello_start;
        let hello_len_bytes = [
            ((hello_len >> 16) & 0xFF) as u8,
            ((hello_len >> 8) & 0xFF) as u8,
            (hello_len & 0xFF) as u8,
        ];
        record[hello_len_pos..hello_len_pos + 3].copy_from_slice(&hello_len_bytes);

        let handshake_len = record.len() - handshake_start - 2;
        record[handshake_start..handshake_start + 2]
            .copy_from_slice(&(handshake_len as u16).to_be_bytes());

        // Test parse_tls_server_hello
        let srv = parse_tls_server_hello(&record, 1000, "10.0.0.1", "192.168.1.1", 443, 54321).unwrap();
        assert_eq!(srv.tls_version, "TLS 1.2");
        assert_eq!(srv.cipher_suite, 0x002f);
        assert!(!srv.ja3s_fingerprint.is_empty());
    }

    #[test]
    fn test_x509_cn_extraction() {
        // Build a minimal DER sequence with a Common Name
        let mut der = Vec::new();
        der.push(0x30); // SEQUENCE
        der.push(20);   // length
        der.extend_from_slice(&[
            0x06, 0x03, 0x55, 0x04, 0x03, // OID commonName
            0x0C, 0x0B, // UTF8String, length 11
        ]);
        der.extend_from_slice(b"example.com");

        let cns = extract_x509_cn_heuristic(&der);
        assert_eq!(cns, vec!["example.com"]);
    }
}
