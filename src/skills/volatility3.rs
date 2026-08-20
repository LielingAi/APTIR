use crate::core::{
    AptirError, IocRecord, MemProcess, MemRegion, MemoryAnalysis, Volatility3Report, VolCmdline,
    VolDllInfo, VolMalfindHit, VolNetConn, VolProcInfo,
};

#[allow(dead_code)]
fn get_u32(val: &serde_json::Value, key: &str) -> u32 {
    val.get(key)
        .and_then(|v| v.as_u64().map(|n| n as u32))
        .unwrap_or(0)
}

#[allow(dead_code)]
fn get_u64_from_hex_or_num(val: &serde_json::Value, key: &str) -> u64 {
    val.get(key)
        .map_or(0, |v| {
            if let Some(s) = v.as_str() {
                if s.starts_with("0x") || s.starts_with("0X") {
                    u64::from_str_radix(&s[2..], 16).unwrap_or(0)
                } else {
                    s.parse::<u64>().unwrap_or(0)
                }
            } else {
                v.as_u64().unwrap_or(0)
            }
        })
}

#[allow(dead_code)]
fn get_string(val: &serde_json::Value, key: &str) -> String {
    val.get(key).and_then(|v| v.as_str()).unwrap_or("").to_string()
}

#[allow(dead_code)]
fn get_opt_string(val: &serde_json::Value, key: &str) -> Option<String> {
    val.get(key).and_then(|v| v.as_str()).map(std::string::ToString::to_string)
}

#[allow(dead_code)]
fn detect_plugin_type(record: &serde_json::Value) -> Option<&'static str> {
    if record.get("PID").is_some() && record.get("ImageFileName").is_some() {
        Some("windows.pslist")
    } else if record.get("PID").is_some() && record.get("HexDump").is_some() {
        Some("windows.malfind")
    } else if record.get("Proto").is_some() && record.get("LocalAddr").is_some() {
        Some("windows.netscan")
    } else if record.get("PID").is_some()
        && record.get("Base").is_some()
        && record.get("Path").is_some()
    {
        Some("windows.dlllist")
    } else if record.get("PID").is_some() && record.get("Args").is_some() {
        Some("windows.cmdline")
    } else {
        None
    }
}

#[allow(dead_code)]
pub fn parse_volatility3_json(data: &[u8]) -> Result<Vec<Volatility3Report>, AptirError> {
    let records: Vec<serde_json::Value> = serde_json::from_slice(data)?;
    if records.is_empty() {
        return Ok(Vec::new());
    }

    let plugin = detect_plugin_type(&records[0])
        .ok_or_else(|| AptirError::Parse("unknown Volatility3 plugin type".to_string()))?;

    let mut report = Volatility3Report {
        plugin_name: plugin.to_string(),
        ..Default::default()
    };

    for record in records {
        match plugin {
            "windows.pslist" => {
                report.processes.push(VolProcInfo {
                    pid: get_u32(&record, "PID"),
                    ppid: get_u32(&record, "PPID"),
                    image: get_string(&record, "ImageFileName"),
                    offset: get_u64_from_hex_or_num(&record, "Offset"),
                    create_time: get_opt_string(&record, "CreateTime"),
                    exit_time: get_opt_string(&record, "ExitTime"),
                    wow64: record
                        .get("Wow64")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false),
                });
            }
            "windows.malfind" => {
                let start = get_u64_from_hex_or_num(&record, "Start");
                let end = get_u64_from_hex_or_num(&record, "End");
                report.malfind_hits.push(VolMalfindHit {
                    pid: get_u32(&record, "PID"),
                    process_name: get_string(&record, "Process"),
                    start_va: start,
                    size: end.saturating_sub(start) as usize,
                    protection: get_string(&record, "Protection"),
                    tag: get_string(&record, "Tag"),
                    hex_dump: get_string(&record, "HexDump"),
                });
            }
            "windows.netscan" => {
                report.net_connections.push(VolNetConn {
                    offset: get_u64_from_hex_or_num(&record, "Offset"),
                    pid: get_u32(&record, "PID"),
                    local_addr: get_string(&record, "LocalAddr"),
                    local_port: get_u32(&record, "LocalPort") as u16,
                    remote_addr: get_string(&record, "ForeignAddr"),
                    remote_port: get_u32(&record, "ForeignPort") as u16,
                    state: get_string(&record, "State"),
                    protocol: get_string(&record, "Proto"),
                    owner: get_string(&record, "Owner"),
                });
            }
            "windows.dlllist" => {
                report.dlls.push(VolDllInfo {
                    pid: get_u32(&record, "PID"),
                    process_name: get_string(&record, "Process"),
                    base: get_u64_from_hex_or_num(&record, "Base"),
                    size: get_u64_from_hex_or_num(&record, "Size") as usize,
                    name: get_string(&record, "Name"),
                    path: get_string(&record, "Path"),
                });
            }
            "windows.cmdline" => {
                report.cmdlines.push(VolCmdline {
                    pid: get_u32(&record, "PID"),
                    process_name: get_string(&record, "Process"),
                    args: get_string(&record, "Args"),
                });
            }
            _ => {}
        }
    }

    Ok(vec![report])
}

#[allow(dead_code)]
pub fn merge_volatility3_into_memory_analysis(
    reports: &[Volatility3Report],
    analysis: &mut MemoryAnalysis,
) {
    for report in reports {
        match report.plugin_name.as_str() {
            "windows.pslist" => {
                for proc in &report.processes {
                    analysis.processes.push(MemProcess {
                        pid: proc.pid,
                        name: proc.image.clone(),
                        path: String::new(),
                        cmdline: String::new(),
                        ppid: proc.ppid,
                        base_addr: proc.offset,
                        memory_size: 0,
                        is_injected: false,
                        has_hollowed_process: false,
                    });
                }
            }
            "windows.malfind" => {
                for hit in &report.malfind_hits {
                    analysis.suspicious_regions.push(MemRegion {
                        base_addr: hit.start_va,
                        size: (hit.size) as u64,
                        protection: hit.protection.clone(),
                        state: "COMMIT".to_string(),
                        entropy: 0.0,
                        has_pe_header: false,
                        has_shellcode_pattern: false,
                    });
                }
            }
            "windows.netscan" => {
                for conn in &report.net_connections {
                    analysis.network_indicators.push(IocRecord {
                        ioc_type: "network-connection".to_string(),
                        value: format!(
                            "{}:{} -> {}:{}",
                            conn.local_addr, conn.local_port, conn.remote_addr, conn.remote_port
                        ),
                        context: format!(
                            "pid={} proto={} state={} source=volatility3.netscan confidence=0.9",
                            conn.pid, conn.protocol, conn.state
                        ),
                    });
                }
            }
            "windows.dlllist" => {
                for dll in &report.dlls {
                    analysis
                        .injected_modules
                        .push(format!("[{}] {} @ {:x}", dll.pid, dll.name, dll.base));
                }
            }
            "windows.cmdline" => {
                for cmd in &report.cmdlines {
                    if let Some(proc) = analysis.processes.iter_mut().find(|p| p.pid == cmd.pid) {
                        proc.cmdline.clone_from(&cmd.args);
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_pslist_json() {
        let json = br#"[
            {"PID": 4, "PPID": 0, "ImageFileName": "System", "Offset": 184466, "Threads": 100, "Handles": 500, "SessionId": 0, "Wow64": false, "CreateTime": "2024-01-01T00:00:00", "ExitTime": null},
            {"PID": 1234, "PPID": 4, "ImageFileName": "svchost.exe", "Offset": 184467, "Threads": 10, "Handles": 50, "SessionId": 0, "Wow64": false, "CreateTime": null, "ExitTime": null}
        ]"#;
        let reports = parse_volatility3_json(json).unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].plugin_name, "windows.pslist");
        assert_eq!(reports[0].processes.len(), 2);
        assert_eq!(reports[0].processes[0].pid, 4);
        assert_eq!(reports[0].processes[1].ppid, 4);
    }

    #[test]
    fn test_parse_malfind_json() {
        let json = br#"[
            {"PID": 1234, "Process": "notepad.exe", "Start": "0x7ff00000", "End": "0x7ff01000", "Tag": "VadS", "Protection": "PAGE_EXECUTE_READWRITE", "CommitCharge": 1, "PrivateMemory": true, "HexDump": "4d5a", "Disassembly": "mov eax"}
        ]"#;
        let reports = parse_volatility3_json(json).unwrap();
        assert_eq!(reports[0].plugin_name, "windows.malfind");
        assert_eq!(
            reports[0].malfind_hits[0].protection,
            "PAGE_EXECUTE_READWRITE"
        );
        assert_eq!(reports[0].malfind_hits[0].start_va, 0x7ff0_0000);
        assert_eq!(reports[0].malfind_hits[0].size, 0x1000);
    }

    #[test]
    fn test_parse_netscan_json() {
        let json = br#"[
            {"Offset": 1234, "Proto": "TCPv4", "LocalAddr": "192.168.1.1", "LocalPort": 443, "ForeignAddr": "10.0.0.1", "ForeignPort": 12345, "State": "ESTABLISHED", "PID": 1234, "Owner": "svchost.exe"}
        ]"#;
        let reports = parse_volatility3_json(json).unwrap();
        assert_eq!(reports[0].plugin_name, "windows.netscan");
        assert_eq!(reports[0].net_connections[0].remote_addr, "10.0.0.1");
    }

    #[test]
    fn test_merge_into_analysis() {
        let reports = vec![Volatility3Report {
            plugin_name: "windows.pslist".to_string(),
            processes: vec![VolProcInfo {
                pid: 4,
                ppid: 0,
                image: "System".to_string(),
                offset: 0,
                create_time: None,
                exit_time: None,
                wow64: false,
            }],
            ..Default::default()
        }];
        let mut analysis = MemoryAnalysis::default();
        merge_volatility3_into_memory_analysis(&reports, &mut analysis);
        assert_eq!(analysis.processes.len(), 1);
        assert_eq!(analysis.processes[0].pid, 4);
        assert_eq!(analysis.processes[0].name, "System");
    }
}
