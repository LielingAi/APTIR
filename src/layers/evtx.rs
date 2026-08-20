use std::path::Path;

use crate::core::{AptirError, BehaviorEvent, BehaviorType, EvtxEventRecord, ProcessInfo, StaticTtp, TimelineEvent};
use crate::vault::CaseVault;
use log::info;

/// Parse a single EVTX file into `EvtxEventRecord`s.
pub fn parse_evtx_file(path: &Path) -> Result<Vec<EvtxEventRecord>, AptirError> {
    let mut parser = evtx::EvtxParser::from_path(path).map_err(|e| AptirError::Parse(format!("evtx: {e}")))?;
    let mut records = Vec::new();
    for record in parser.records_json_value() {
        let record = record.map_err(|e| AptirError::Parse(format!("evtx: {e}")))?;
        let event_id = extract_event_id(&record.data);
        let timestamp = record.timestamp.as_second().to_string();
        let channel = extract_string(&record.data, "Event.System.Channel");
        let level = extract_string(&record.data, "Event.System.Level");
        let computer = extract_string(&record.data, "Event.System.Computer");
        let parsed_message = format_event_message(event_id, &record.data);

        records.push(EvtxEventRecord {
            event_id,
            timestamp,
            channel,
            level,
            computer,
            raw_data: record.data.clone(),
            parsed_message,
        });
    }
    Ok(records)
}

fn extract_event_id(data: &serde_json::Value) -> u32 {
    let system = data.get("Event").and_then(|e| e.get("System"));
    if let Some(id) = system.and_then(|s| s.get("EventID")) {
        if let Some(n) = id.as_u64() {
            return n as u32;
        }
        if let Some(obj) = id.as_object() {
            if let Some(n) = obj.get("#text").and_then(serde_json::Value::as_u64) {
                return n as u32;
            }
        }
    }
    0
}

fn extract_string(data: &serde_json::Value, dot_path: &str) -> String {
    let mut current = data;
    for part in dot_path.split('.') {
        current = current.get(part).unwrap_or(&serde_json::Value::Null);
    }
    current.as_str().unwrap_or("").to_string()
}

fn extract_event_data(data: &serde_json::Value, name: &str) -> String {
    data.get("Event")
        .and_then(|e| e.get("EventData"))
        .and_then(|ed| ed.get(name))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

fn format_event_message(event_id: u32, data: &serde_json::Value) -> String {
    let mut msg = match event_id {
        4688 => "A new process has been created".to_string(),
        4689 => "A process has exited".to_string(),
        4624 => "An account was successfully logged on".to_string(),
        4625 => "An account failed to log on".to_string(),
        4656 => "A handle to an object was requested".to_string(),
        4663 => "An attempt was made to access an object".to_string(),
        5140 => "A network share object was accessed".to_string(),
        7045 => "A service was installed in the system".to_string(),
        7040 => "The start type of a service was changed".to_string(),
        4672 => "Special privileges assigned to new logon".to_string(),
        1102 => "The audit log was cleared".to_string(),
        1116 => "Defender detected malware".to_string(),
        4104 => "PowerShell script block logging".to_string(),
        4103 => "PowerShell pipeline execution".to_string(),
        _ => format!("Event ID {event_id}"),
    };
    if let Some(target) = data
        .get("Event")
        .and_then(|e| e.get("EventData"))
        .and_then(|ed| ed.get("TargetUserName"))
        .and_then(|v| v.as_str())
    {
        msg.push_str(" | User: ");
        msg.push_str(target);
    }
    msg
}

fn rfc3339_to_unix(ts: &str) -> u64 {
    // The timestamp string from evtx via jiff is already a simple numeric string of seconds,
    // because we used `record.timestamp.as_second().to_string()` above.
    ts.parse::<i64>().unwrap_or(0) as u64
}

fn parse_hex_u32(s: &str) -> u32 {
    if s.starts_with("0x") || s.starts_with("0X") {
        u32::from_str_radix(&s[2..], 16).unwrap_or(0)
    } else {
        s.parse::<u32>().unwrap_or(0)
    }
}

fn basename(path: &str) -> String {
    std::path::Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path)
        .to_string()
}

#[allow(clippy::similar_names)]
fn map_single_event(rec: &EvtxEventRecord) -> Option<BehaviorEvent> {
    let ts = rfc3339_to_unix(&rec.timestamp);
    let ts_ms = ts * 1000;

    match rec.event_id {
        4688 => {
            let user = extract_event_data(&rec.raw_data, "SubjectUserName");
            let image = extract_event_data(&rec.raw_data, "NewProcessName");
            let cmdline = extract_event_data(&rec.raw_data, "CommandLine");
            let pid = parse_hex_u32(&extract_event_data(&rec.raw_data, "NewProcessId"));
            let ppid = parse_hex_u32(&extract_event_data(&rec.raw_data, "ParentProcessId"));
            let parent_name = extract_event_data(&rec.raw_data, "ParentProcessName");
            let details = serde_json::json!({
                "parent_process_name": parent_name,
                "channel": rec.channel,
                "computer": rec.computer,
                "event_id": rec.event_id,
                "source": "evtx",
            });
            Some(BehaviorEvent {
                event_id: format!("EVTX-{}-{}", rec.event_id, ts),
                timestamp_ms: ts_ms,
                event_type: BehaviorType::ProcessCreated,
                process: ProcessInfo {
                    pid,
                    ppid,
                    image: basename(&image),
                    cmdline,
                    integrity: String::new(),
                    user,
                },
                details,
                llm_technique: None,
                static_ttps: vec![StaticTtp {
                    technique_id: "T1059".to_string(),
                    technique_name: "Command and Scripting Interpreter".to_string(),
                    tactic: "execution".to_string(),
                    source: "evtx".to_string(),
                }],
            })
        }
        4689 => {
            let user = extract_event_data(&rec.raw_data, "SubjectUserName");
            let image = extract_event_data(&rec.raw_data, "ProcessName");
            let pid = parse_hex_u32(&extract_event_data(&rec.raw_data, "ProcessId"));
            let status = extract_event_data(&rec.raw_data, "Status");
            let details = serde_json::json!({
                "status": status,
                "channel": rec.channel,
                "computer": rec.computer,
                "event_id": rec.event_id,
                "source": "evtx",
            });
            Some(BehaviorEvent {
                event_id: format!("EVTX-{}-{}", rec.event_id, ts),
                timestamp_ms: ts_ms,
                event_type: BehaviorType::ProcessTerminated,
                process: ProcessInfo {
                    pid,
                    ppid: 0,
                    image: basename(&image),
                    cmdline: String::new(),
                    integrity: String::new(),
                    user,
                },
                details,
                llm_technique: None,
                static_ttps: Vec::new(),
            })
        }
        4624 => {
            let user = extract_event_data(&rec.raw_data, "TargetUserName");
            let ip = extract_event_data(&rec.raw_data, "IpAddress");
            let logon_type = extract_event_data(&rec.raw_data, "LogonType");
            let details = serde_json::json!({
                "ip_address": ip,
                "logon_type": logon_type,
                "channel": rec.channel,
                "computer": rec.computer,
                "event_id": rec.event_id,
                "source": "evtx",
            });
            Some(BehaviorEvent {
                event_id: format!("EVTX-{}-{}", rec.event_id, ts),
                timestamp_ms: ts_ms,
                event_type: BehaviorType::Other,
                process: ProcessInfo {
                    pid: 0,
                    ppid: 0,
                    image: String::new(),
                    cmdline: String::new(),
                    integrity: String::new(),
                    user,
                },
                details,
                llm_technique: None,
                static_ttps: vec![StaticTtp {
                    technique_id: "T1078".to_string(),
                    technique_name: "Valid Accounts".to_string(),
                    tactic: "initial-access".to_string(),
                    source: "evtx".to_string(),
                }],
            })
        }
        4625 => {
            let user = extract_event_data(&rec.raw_data, "TargetUserName");
            let ip = extract_event_data(&rec.raw_data, "IpAddress");
            let logon_type = extract_event_data(&rec.raw_data, "LogonType");
            let details = serde_json::json!({
                "ip_address": ip,
                "logon_type": logon_type,
                "channel": rec.channel,
                "computer": rec.computer,
                "event_id": rec.event_id,
                "source": "evtx",
            });
            Some(BehaviorEvent {
                event_id: format!("EVTX-{}-{}", rec.event_id, ts),
                timestamp_ms: ts_ms,
                event_type: BehaviorType::Other,
                process: ProcessInfo {
                    pid: 0,
                    ppid: 0,
                    image: String::new(),
                    cmdline: String::new(),
                    integrity: String::new(),
                    user,
                },
                details,
                llm_technique: None,
                static_ttps: vec![StaticTtp {
                    technique_id: "T1110".to_string(),
                    technique_name: "Brute Force".to_string(),
                    tactic: "credential-access".to_string(),
                    source: "evtx".to_string(),
                }],
            })
        }
        4672 => {
            let user = extract_event_data(&rec.raw_data, "SubjectUserName");
            let privs = extract_event_data(&rec.raw_data, "PrivilegeList");
            let details = serde_json::json!({
                "privilege_list": privs,
                "channel": rec.channel,
                "computer": rec.computer,
                "event_id": rec.event_id,
                "source": "evtx",
            });
            Some(BehaviorEvent {
                event_id: format!("EVTX-{}-{}", rec.event_id, ts),
                timestamp_ms: ts_ms,
                event_type: BehaviorType::PrivilegeChanged,
                process: ProcessInfo {
                    pid: 0,
                    ppid: 0,
                    image: String::new(),
                    cmdline: String::new(),
                    integrity: String::new(),
                    user,
                },
                details,
                llm_technique: None,
                static_ttps: vec![StaticTtp {
                    technique_id: "T1078".to_string(),
                    technique_name: "Valid Accounts".to_string(),
                    tactic: "privilege-escalation".to_string(),
                    source: "evtx".to_string(),
                }],
            })
        }
        7045 => {
            let service_name = extract_event_data(&rec.raw_data, "ServiceName");
            let image_path = extract_event_data(&rec.raw_data, "ImagePath");
            let service_type = extract_event_data(&rec.raw_data, "ServiceType");
            let start_type = extract_event_data(&rec.raw_data, "StartType");
            let details = serde_json::json!({
                "service_name": service_name,
                "image_path": image_path,
                "service_type": service_type,
                "start_type": start_type,
                "channel": rec.channel,
                "computer": rec.computer,
                "event_id": rec.event_id,
                "source": "evtx",
            });
            Some(BehaviorEvent {
                event_id: format!("EVTX-{}-{}", rec.event_id, ts),
                timestamp_ms: ts_ms,
                event_type: BehaviorType::Other,
                process: ProcessInfo {
                    pid: 0,
                    ppid: 0,
                    image: String::new(),
                    cmdline: image_path,
                    integrity: String::new(),
                    user: String::new(),
                },
                details,
                llm_technique: None,
                static_ttps: vec![StaticTtp {
                    technique_id: "T1543.003".to_string(),
                    technique_name: "Windows Service".to_string(),
                    tactic: "persistence".to_string(),
                    source: "evtx".to_string(),
                }],
            })
        }
        4104 | 4103 => {
            let script = extract_event_data(&rec.raw_data, "ScriptBlockText");
            let path = extract_event_data(&rec.raw_data, "Path");
            let details = serde_json::json!({
                "script_block_text": script,
                "path": path,
                "channel": rec.channel,
                "computer": rec.computer,
                "event_id": rec.event_id,
                "source": "evtx",
            });
            Some(BehaviorEvent {
                event_id: format!("EVTX-{}-{}", rec.event_id, ts),
                timestamp_ms: ts_ms,
                event_type: BehaviorType::Other,
                process: ProcessInfo {
                    pid: 0,
                    ppid: 0,
                    image: path,
                    cmdline: script.clone(),
                    integrity: String::new(),
                    user: String::new(),
                },
                details,
                llm_technique: None,
                static_ttps: vec![StaticTtp {
                    technique_id: "T1059.001".to_string(),
                    technique_name: "PowerShell".to_string(),
                    tactic: "execution".to_string(),
                    source: "evtx".to_string(),
                }],
            })
        }
        1102 => {
            let user = extract_event_data(&rec.raw_data, "SubjectUserName");
            let details = serde_json::json!({
                "channel": rec.channel,
                "computer": rec.computer,
                "event_id": rec.event_id,
                "source": "evtx",
            });
            Some(BehaviorEvent {
                event_id: format!("EVTX-{}-{}", rec.event_id, ts),
                timestamp_ms: ts_ms,
                event_type: BehaviorType::Other,
                process: ProcessInfo {
                    pid: 0,
                    ppid: 0,
                    image: String::new(),
                    cmdline: String::new(),
                    integrity: String::new(),
                    user,
                },
                details,
                llm_technique: None,
                static_ttps: vec![StaticTtp {
                    technique_id: "T1070.001".to_string(),
                    technique_name: "Clear Windows Event Logs".to_string(),
                    tactic: "defense-evasion".to_string(),
                    source: "evtx".to_string(),
                }],
            })
        }
        4656 | 4663 => {
            let object_name = extract_event_data(&rec.raw_data, "ObjectName");
            let object_type = extract_event_data(&rec.raw_data, "ObjectType");
            let access_mask = extract_event_data(&rec.raw_data, "AccessMask");
            let details = serde_json::json!({
                "object_name": object_name,
                "object_type": object_type,
                "access_mask": access_mask,
                "channel": rec.channel,
                "computer": rec.computer,
                "event_id": rec.event_id,
                "source": "evtx",
            });
            Some(BehaviorEvent {
                event_id: format!("EVTX-{}-{}", rec.event_id, ts),
                timestamp_ms: ts_ms,
                event_type: BehaviorType::Other,
                process: ProcessInfo {
                    pid: 0,
                    ppid: 0,
                    image: String::new(),
                    cmdline: String::new(),
                    integrity: String::new(),
                    user: String::new(),
                },
                details,
                llm_technique: None,
                static_ttps: Vec::new(),
            })
        }
        5140 => {
            let share_name = extract_event_data(&rec.raw_data, "ShareName");
            let share_local_path = extract_event_data(&rec.raw_data, "ShareLocalPath");
            let details = serde_json::json!({
                "share_name": share_name,
                "share_local_path": share_local_path,
                "channel": rec.channel,
                "computer": rec.computer,
                "event_id": rec.event_id,
                "source": "evtx",
            });
            Some(BehaviorEvent {
                event_id: format!("EVTX-{}-{}", rec.event_id, ts),
                timestamp_ms: ts_ms,
                event_type: BehaviorType::Other,
                process: ProcessInfo {
                    pid: 0,
                    ppid: 0,
                    image: String::new(),
                    cmdline: String::new(),
                    integrity: String::new(),
                    user: String::new(),
                },
                details,
                llm_technique: None,
                static_ttps: Vec::new(),
            })
        }
        1116 => {
            let threat_name = extract_event_data(&rec.raw_data, "ThreatName");
            let severity = extract_event_data(&rec.raw_data, "SeverityID");
            let details = serde_json::json!({
                "threat_name": threat_name,
                "severity": severity,
                "channel": rec.channel,
                "computer": rec.computer,
                "event_id": rec.event_id,
                "source": "evtx",
            });
            Some(BehaviorEvent {
                event_id: format!("EVTX-{}-{}", rec.event_id, ts),
                timestamp_ms: ts_ms,
                event_type: BehaviorType::Other,
                process: ProcessInfo {
                    pid: 0,
                    ppid: 0,
                    image: String::new(),
                    cmdline: String::new(),
                    integrity: String::new(),
                    user: String::new(),
                },
                details,
                llm_technique: None,
                static_ttps: Vec::new(),
            })
        }
        _ => None,
    }
}

pub fn evtx_to_behavior_events(records: &[EvtxEventRecord]) -> Vec<BehaviorEvent> {
    let mut events = Vec::new();
    for rec in records {
        if let Some(be) = map_single_event(rec) {
            events.push(be);
        }
    }
    events
}

#[allow(dead_code)]
pub fn evtx_to_timeline_events(records: &[EvtxEventRecord]) -> Vec<TimelineEvent> {
    let mut out = Vec::new();
    let mut next_id = 1usize;
    for rec in records {
        let ts = rfc3339_to_unix(&rec.timestamp);
        let technique = match rec.event_id {
            4688 => "T1059",
            4624 | 4625 | 4672 => "T1078",
            7045 => "T1543.003",
            1102 => "T1070.001",
            4104 | 4103 => "T1059.001",
            _ => "",
        };
        out.push(TimelineEvent {
            event_id: format!("EVTX-TL-{next_id:06}"),
            timestamp: ts,
            event_type: format!("evtx-{}", rec.event_id),
            title: rec.parsed_message.clone(),
            evidence_refs: Vec::new(),
            confidence: if technique.is_empty() { "medium" } else { "high" }.to_string(),
        });
        next_id += 1;
    }
    out
}

pub struct EvtxLayer;

impl EvtxLayer {
    pub fn run(vault: &CaseVault) -> Result<Vec<BehaviorEvent>, AptirError> {
        let mut all_events = Vec::new();
        let manifest = vault.read_manifest();
        for record in &manifest {
            let path = vault.absolute_evidence_path(record);
            if path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("evtx")) {
                info!("    evtx: parsing {}", path.display());
                let records = parse_evtx_file(&path)?;
                let events = evtx_to_behavior_events(&records);
                info!("    evtx: {} records, {} behavior events", records.len(), events.len());
                all_events.extend(events);
            }
        }
        Ok(all_events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_event_id() {
        let data = serde_json::json!({
            "Event": {
                "System": {
                    "EventID": { "#text": 4688, "Qualifiers": 16384 }
                }
            }
        });
        assert_eq!(extract_event_id(&data), 4688);

        let data2 = serde_json::json!({
            "Event": {
                "System": {
                    "EventID": 4624
                }
            }
        });
        assert_eq!(extract_event_id(&data2), 4624);
    }

    #[test]
    fn test_extract_event_data() {
        let data = serde_json::json!({
            "Event": {
                "EventData": {
                    "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
                    "CommandLine": "cmd.exe /c dir"
                }
            }
        });
        assert_eq!(
            extract_event_data(&data, "NewProcessName"),
            "C:\\Windows\\System32\\cmd.exe"
        );
    }

    #[test]
    fn test_map_event_4688() {
        let rec = EvtxEventRecord {
            event_id: 4688,
            timestamp: "1704110400".to_string(),
            channel: "Security".to_string(),
            level: "0".to_string(),
            computer: "DESKTOP-TEST".to_string(),
            raw_data: serde_json::json!({
                "Event": {
                    "EventData": {
                        "SubjectUserName": "testuser",
                        "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
                        "CommandLine": "cmd.exe /c dir",
                        "NewProcessId": "0x1234",
                        "ParentProcessName": "C:\\Windows\\explorer.exe",
                        "ParentProcessId": "0x1a2b"
                    }
                }
            }),
            parsed_message: "A new process has been created".to_string(),
        };
        let be = map_single_event(&rec).unwrap();
        assert_eq!(be.event_type, BehaviorType::ProcessCreated);
        assert_eq!(be.process.image, "cmd.exe");
        assert_eq!(be.process.pid, 0x1234);
        assert_eq!(be.process.ppid, 0x1a2b);
        assert_eq!(be.process.user, "testuser");
        assert_eq!(be.process.cmdline, "cmd.exe /c dir");
    }

    #[test]
    fn test_map_event_7045() {
        let rec = EvtxEventRecord {
            event_id: 7045,
            timestamp: "1704110400".to_string(),
            channel: "System".to_string(),
            level: "0".to_string(),
            computer: "DESKTOP-TEST".to_string(),
            raw_data: serde_json::json!({
                "Event": {
                    "EventData": {
                        "ServiceName": "MalSvc",
                        "ImagePath": "C:\\malware.exe",
                        "ServiceType": "user mode service",
                        "StartType": "auto start"
                    }
                }
            }),
            parsed_message: "A service was installed in the system".to_string(),
        };
        let be = map_single_event(&rec).unwrap();
        assert_eq!(be.event_type, BehaviorType::Other);
        assert!(!be.static_ttps.is_empty());
        assert_eq!(be.static_ttps[0].technique_id, "T1543.003");
    }

    #[test]
    fn test_evtx_to_timeline_events() {
        let rec = EvtxEventRecord {
            event_id: 4688,
            timestamp: "1704110400".to_string(),
            channel: "Security".to_string(),
            level: "0".to_string(),
            computer: "DESKTOP-TEST".to_string(),
            raw_data: serde_json::Value::Null,
            parsed_message: "A new process has been created".to_string(),
        };
        let tl = evtx_to_timeline_events(&[rec]);
        assert_eq!(tl.len(), 1);
        assert_eq!(tl[0].event_type, "evtx-4688");
        assert_eq!(tl[0].timestamp, 1_704_110_400);
        assert_eq!(tl[0].confidence, "high");
    }
}
