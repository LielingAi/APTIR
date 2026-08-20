use crate::core::{AptirError, BehaviorEvent, BehaviorType, ProcessInfo};
use log::info;
use std::time::Duration;

// ============================================================================
// Configuration (via environment variables)
// ============================================================================

#[derive(Clone)]
pub struct SandboxConfig {
    pub cape_url: String,
    pub cape_api_key: Option<String>,
    pub ha_api_key: Option<String>,
    pub timeout_secs: u64,
    pub auto_submit: bool,
}

impl SandboxConfig {
    pub fn from_env() -> Self {
        use std::env;
        Self {
            cape_url: env::var("APTIR_CAPE_URL")
                .unwrap_or_else(|_| "http://localhost:8000".to_string()),
            cape_api_key: env::var("APTIR_CAPE_API_KEY").ok(),
            ha_api_key: env::var("APTIR_HA_API_KEY").ok(),
            timeout_secs: env::var("APTIR_SANDBOX_TIMEOUT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(300),
            auto_submit: env::var("APTIR_AUTO_SANDBOX")
                .map(|s| s == "1")
                .unwrap_or(false),
        }
    }

    pub fn any_enabled(&self) -> bool {
        self.auto_submit && (self.cape_api_key.is_some() || self.ha_api_key.is_some())
    }
}

// ============================================================================
// Multipart helper
// ============================================================================

fn build_multipart_body(boundary: &str, file_name: &str, file_data: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        format!(
            "Content-Disposition: form-data; name=\"file\"; filename=\"{file_name}\"\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
    body.extend_from_slice(file_data);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

// ============================================================================
// Cape Sandbox client
// ============================================================================

pub struct CapeClient {
    config: SandboxConfig,
}

impl CapeClient {
    pub fn new(config: SandboxConfig) -> Self {
        Self { config }
    }

    pub fn submit_and_wait(
        &self,
        file_name: &str,
        file_data: &[u8],
    ) -> Result<Vec<BehaviorEvent>, AptirError> {
        let boundary = format!("----APTIRBoundary{}", rand::random::<u64>());
        let body = build_multipart_body(&boundary, file_name, file_data);
        let content_type = format!("multipart/form-data; boundary={boundary}");

        // 1. Submit file
        let submit_url = format!(
            "{}/apiv2/tasks/create/file/",
            self.config.cape_url.trim_end_matches('/')
        );
        let mut resp = ureq::post(&submit_url)
            .config()
            .timeout_global(Some(Duration::from_secs(60)))
            .build()
            .header("Content-Type", &content_type)
            .send(&body)
            .map_err(|e| AptirError::Command(format!("Cape submit error: {e}")))?;

        let submit_json: serde_json::Value = resp
            .body_mut()
            .read_json()
            .map_err(|e| AptirError::Command(format!("Cape submit JSON error: {e}")))?;

        let task_id = submit_json
            .get("data")
            .and_then(|d| d.get("task_id"))
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| AptirError::Command("Cape response missing task_id".to_string()))?;

        info!("    cape: submitted task {task_id}");

        // 2. Poll for completion
        let start = std::time::Instant::now();
        let timeout = Duration::from_secs(self.config.timeout_secs);
        let status_url = format!(
            "{}/apiv2/tasks/view/{}/",
            self.config.cape_url.trim_end_matches('/'),
            task_id
        );

        loop {
            if start.elapsed() > timeout {
                return Err(AptirError::Command(format!(
                    "Cape task {} timed out after {}s",
                    task_id, self.config.timeout_secs
                )));
            }

            std::thread::sleep(Duration::from_secs(15));

            let mut status_resp = ureq::get(&status_url)
                .config()
                .timeout_global(Some(Duration::from_secs(60)))
                .build()
                .call()
                .map_err(|e| AptirError::Command(format!("Cape status error: {e}")))?;

            let status_json: serde_json::Value = status_resp
                .body_mut()
                .read_json()
                .map_err(|e| AptirError::Command(format!("Cape status JSON error: {e}")))?;

            let status = status_json
                .get("data")
                .and_then(|d| d.get("status"))
                .and_then(|s| s.as_str())
                .unwrap_or("unknown");

            if status == "reported" {
                info!("    cape: task {task_id} completed");
                break;
            } else if status == "failed" || status == "error" {
                return Err(AptirError::Command(format!(
                    "Cape task {task_id} failed with status: {status}"
                )));
            }
        }

        // 3. Fetch report
        let report_url = format!(
            "{}/apiv2/tasks/get/report/{}/json/",
            self.config.cape_url.trim_end_matches('/'),
            task_id
        );
        let mut report_resp = ureq::get(&report_url)
            .config()
            .timeout_global(Some(Duration::from_secs(60)))
            .build()
            .call()
            .map_err(|e| AptirError::Command(format!("Cape report error: {e}")))?;

        let report: serde_json::Value = report_resp
            .body_mut()
            .read_json()
            .map_err(|e| AptirError::Command(format!("Cape report JSON error: {e}")))?;

        // 4. Parse report
        let events = parse_cape_report(&report);
        Ok(events)
    }
}

#[allow(clippy::similar_names)]
fn parse_cape_report(report: &serde_json::Value) -> Vec<BehaviorEvent> {
    let mut events = Vec::new();

    // Processes
    if let Some(processes) = report
        .get("behavior")
        .and_then(|b| b.get("processes"))
        .and_then(|p| p.as_array())
    {
        for proc in processes {
            let pid = proc.get("process_id").and_then(serde_json::Value::as_u64).unwrap_or(0) as u32;
            let ppid = proc.get("ppid").and_then(serde_json::Value::as_u64).unwrap_or(0) as u32;
            let image = proc
                .get("process_name")
                .and_then(|p| p.as_str())
                .unwrap_or("unknown")
                .to_string();
            let cmdline = proc
                .get("command_line")
                .and_then(|p| p.as_str())
                .unwrap_or("")
                .to_string();

            events.push(BehaviorEvent {
                event_id: format!("CAPE-PROC-{pid}"),
                timestamp_ms: 0,
                event_type: BehaviorType::ProcessCreated,
                process: ProcessInfo {
                    pid,
                    ppid,
                    image: image.clone(),
                    cmdline: cmdline.clone(),
                    integrity: String::new(),
                    user: String::new(),
                },
                details: serde_json::json!({
                    "source": "cape",
                    "process_name": image,
                    "command_line": cmdline
                }),
                llm_technique: None,
                static_ttps: Vec::new(),
            });

            if let Some(calls) = proc.get("calls").and_then(|c| c.as_array()) {
                for call in calls {
                    if let Some(event) = cape_call_to_behavior_event(pid, call) {
                        events.push(event);
                    }
                }
            }
        }
    }

    // Network DNS
    if let Some(dns_queries) = report
        .get("network")
        .and_then(|n| n.get("dns"))
        .and_then(|d| d.as_array())
    {
        for dns in dns_queries {
            if let Some(query) = dns.get("request").and_then(|q| q.as_str()) {
                events.push(BehaviorEvent {
                    event_id: format!("CAPE-DNS-{}", events.len()),
                    timestamp_ms: 0,
                    event_type: BehaviorType::DnsQuery,
                    process: ProcessInfo::default(),
                    details: serde_json::json!({"query": query, "source": "cape"}),
                    llm_technique: None,
                    static_ttps: Vec::new(),
                });
            }
        }
    }

    // Network hosts
    if let Some(hosts) = report
        .get("network")
        .and_then(|n| n.get("hosts"))
        .and_then(|h| h.as_array())
    {
        for host in hosts {
            if let Some(ip) = host.as_str() {
                events.push(BehaviorEvent {
                    event_id: format!("CAPE-HOST-{}", events.len()),
                    timestamp_ms: 0,
                    event_type: BehaviorType::NetworkConnect,
                    process: ProcessInfo::default(),
                    details: serde_json::json!({"ip": ip, "source": "cape"}),
                    llm_technique: None,
                    static_ttps: Vec::new(),
                });
            }
        }
    }

    events
}

fn cape_call_to_behavior_event(pid: u32, call: &serde_json::Value) -> Option<BehaviorEvent> {
    let api = call.get("api")?.as_str()?;
    let timestamp = call.get("time")?.as_f64()? as u64 * 1000; // ms
    let (event_type, details) = match api {
        "RegOpenKeyExW" | "RegSetValueExW" | "RegCreateKeyExW" | "RegOpenKeyExA"
        | "RegSetValueExA" | "RegCreateKeyExA" => {
            let key = call
                .get("arguments")?
                .get("regkey")?
                .as_str()?
                .to_string();
            (BehaviorType::RegistrySet, serde_json::json!({"key": key, "value": ""}))
        }
        "CreateFileW" | "CreateFileA" | "NtCreateFile" => {
            let path = call
                .get("arguments")?
                .get("filepath")?
                .as_str()?
                .to_string();
            (BehaviorType::FileCreated, serde_json::json!({"path": path}))
        }
        "WriteFile" | "NtWriteFile" => {
            let path = call
                .get("arguments")?
                .get("filepath")?
                .as_str()?
                .to_string();
            (BehaviorType::FileModified, serde_json::json!({"path": path}))
        }
        "socket" | "connect" | "WSAConnect" => {
            let ip = call
                .get("arguments")?
                .get("ip")?
                .as_str()?
                .to_string();
            let port = call.get("arguments")?.get("port")?.as_u64()? as u32;
            (
                BehaviorType::NetworkConnect,
                serde_json::json!({"ip": ip, "port": port}),
            )
        }
        "DnsQuery_A" | "DnsQuery_W" | "DnsQueryEx" | "DnsQuery_UTF8" => {
            let query = call
                .get("arguments")?
                .get("hostname")?
                .as_str()?
                .to_string();
            (BehaviorType::DnsQuery, serde_json::json!({"query": query}))
        }
        "LdrLoadDll" | "LoadLibraryA" | "LoadLibraryW" | "LoadLibraryExW"
        | "LoadLibraryExA" => {
            let dll = call
                .get("arguments")?
                .get("module_name")?
                .as_str()?
                .to_string();
            (BehaviorType::DllLoaded, serde_json::json!({"dll": dll}))
        }
        _ => return None,
    };
    Some(BehaviorEvent {
        event_id: format!("CAPE-{pid}-{timestamp}"),
        timestamp_ms: timestamp,
        event_type,
        process: ProcessInfo {
            pid,
            ppid: 0,
            image: "unknown".to_string(),
            cmdline: String::new(),
            integrity: String::new(),
            user: String::new(),
        },
        details,
        llm_technique: None,
        static_ttps: Vec::new(),
    })
}

// ============================================================================
// Hybrid Analysis client
// ============================================================================

pub struct HybridAnalysisClient {
    config: SandboxConfig,
}

impl HybridAnalysisClient {
    pub fn new(config: SandboxConfig) -> Self {
        Self { config }
    }

    pub fn submit_and_wait(
        &self,
        file_name: &str,
        file_data: &[u8],
    ) -> Result<Vec<BehaviorEvent>, AptirError> {
        let api_key = self
            .config
            .ha_api_key
            .as_ref()
            .ok_or_else(|| AptirError::Command("APTIR_HA_API_KEY not set".to_string()))?;

        let boundary = format!("----APTIRBoundary{}", rand::random::<u64>());
        let body = build_multipart_body(&boundary, file_name, file_data);
        let content_type = format!("multipart/form-data; boundary={boundary}");

        // 1. Submit file
        let submit_url = "https://www.hybrid-analysis.com/api/v2/submit/file";
        let mut resp = ureq::post(submit_url)
            .config()
            .timeout_global(Some(Duration::from_secs(60)))
            .build()
            .header("api-key", api_key)
            .header("user-agent", "Falcon Sandbox")
            .header("Content-Type", &content_type)
            .send(&body)
            .map_err(|e| AptirError::Command(format!("HA submit error: {e}")))?;

        let submit_json: serde_json::Value = resp
            .body_mut()
            .read_json()
            .map_err(|e| AptirError::Command(format!("HA submit JSON error: {e}")))?;

        let job_id = submit_json
            .get("job_id")
            .and_then(|j| j.as_str())
            .ok_or_else(|| AptirError::Command("HA response missing job_id".to_string()))?;

        info!("    ha: submitted job {job_id}");

        // 2. Poll for completion
        let start = std::time::Instant::now();
        let timeout = Duration::from_secs(self.config.timeout_secs);
        let state_url = format!(
            "https://www.hybrid-analysis.com/api/v2/report/{job_id}/state"
        );

        loop {
            if start.elapsed() > timeout {
                return Err(AptirError::Command(format!(
                    "HA job {} timed out after {}s",
                    job_id, self.config.timeout_secs
                )));
            }

            std::thread::sleep(Duration::from_secs(15));

            let mut state_resp = ureq::get(&state_url)
                .config()
                .timeout_global(Some(Duration::from_secs(60)))
                .build()
                .header("api-key", api_key)
                .header("user-agent", "Falcon Sandbox")
                .call()
                .map_err(|e| AptirError::Command(format!("HA state error: {e}")))?;

            let state_json: serde_json::Value = state_resp
                .body_mut()
                .read_json()
                .map_err(|e| AptirError::Command(format!("HA state JSON error: {e}")))?;

            let state = state_json
                .get("state")
                .and_then(|s| s.as_str())
                .unwrap_or("UNKNOWN");

            if state == "SUCCESS" {
                info!("    ha: job {job_id} completed");
                break;
            } else if state == "ERROR" {
                return Err(AptirError::Command(format!("HA job {job_id} failed")));
            }
        }

        // 3. Fetch summary report
        let report_url = format!(
            "https://www.hybrid-analysis.com/api/v2/report/{job_id}/summary"
        );
        let mut report_resp = ureq::get(&report_url)
            .config()
            .timeout_global(Some(Duration::from_secs(60)))
            .build()
            .header("api-key", api_key)
            .header("user-agent", "Falcon Sandbox")
            .call()
            .map_err(|e| AptirError::Command(format!("HA report error: {e}")))?;

        let report: serde_json::Value = report_resp
            .body_mut()
            .read_json()
            .map_err(|e| AptirError::Command(format!("HA report JSON error: {e}")))?;

        // 4. Parse report
        let events = parse_ha_report(&report);
        Ok(events)
    }
}

fn parse_ha_report(report: &serde_json::Value) -> Vec<BehaviorEvent> {
    let mut events = Vec::new();

    // Processes
    if let Some(processes) = report.get("processes").and_then(|p| p.as_array()) {
        for proc in processes {
            let name = proc
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("unknown")
                .to_string();
            let uid = proc
                .get("uid")
                .and_then(|u| u.as_str())
                .unwrap_or("")
                .to_string();
            let parent_uid = proc
                .get("parent_uid")
                .and_then(|u| u.as_str())
                .unwrap_or("")
                .to_string();
            let cmdline = proc
                .get("command_line")
                .and_then(|c| c.as_str())
                .unwrap_or("")
                .to_string();

            events.push(BehaviorEvent {
                event_id: format!("HA-PROC-{uid}"),
                timestamp_ms: 0,
                event_type: BehaviorType::ProcessCreated,
                process: ProcessInfo {
                    pid: 0,
                    ppid: 0,
                    image: name.clone(),
                    cmdline: cmdline.clone(),
                    integrity: String::new(),
                    user: String::new(),
                },
                details: serde_json::json!({
                    "source": "ha",
                    "process_name": name,
                    "command_line": cmdline,
                    "parent_uid": parent_uid
                }),
                llm_technique: None,
                static_ttps: Vec::new(),
            });
        }
    }

    // Domains
    if let Some(domains) = report.get("domains").and_then(|d| d.as_array()) {
        for domain in domains {
            if let Some(d) = domain.as_str() {
                events.push(BehaviorEvent {
                    event_id: format!("HA-DNS-{}", events.len()),
                    timestamp_ms: 0,
                    event_type: BehaviorType::DnsQuery,
                    process: ProcessInfo::default(),
                    details: serde_json::json!({"query": d, "source": "ha"}),
                    llm_technique: None,
                    static_ttps: Vec::new(),
                });
            }
        }
    }

    // Hosts
    if let Some(hosts) = report.get("hosts").and_then(|h| h.as_array()) {
        for host in hosts {
            if let Some(ip) = host.as_str() {
                events.push(BehaviorEvent {
                    event_id: format!("HA-HOST-{}", events.len()),
                    timestamp_ms: 0,
                    event_type: BehaviorType::NetworkConnect,
                    process: ProcessInfo::default(),
                    details: serde_json::json!({"ip": ip, "source": "ha"}),
                    llm_technique: None,
                    static_ttps: Vec::new(),
                });
            }
        }
    }

    // MITRE ATT&CK techniques as behavior events (Other type with technique info)
    if let Some(mitre) = report.get("mitre_attcks").and_then(|m| m.as_array()) {
        for entry in mitre {
            if let Some(technique) = entry.get("technique").and_then(|t| t.as_str()) {
                let tactic = entry.get("tactic").and_then(|t| t.as_str()).unwrap_or("");
                let count = entry
                    .get("malicious_identifiers_count")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                events.push(BehaviorEvent {
                    event_id: format!("HA-MITRE-{}", events.len()),
                    timestamp_ms: 0,
                    event_type: BehaviorType::Other,
                    process: ProcessInfo::default(),
                    details: serde_json::json!({
                        "technique": technique,
                        "tactic": tactic,
                        "malicious_identifiers_count": count,
                        "source": "ha"
                    }),
                    llm_technique: None,
                    static_ttps: Vec::new(),
                });
            }
        }
    }

    events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cape_call_parsing() {
        let call = serde_json::json!({
            "api": "RegSetValueExW",
            "time": 1.5,
            "arguments": {
                "regkey": "HKCU\\Software\\Malware",
                "value": "persist"
            }
        });
        let event = cape_call_to_behavior_event(1234, &call).unwrap();
        assert!(matches!(event.event_type, BehaviorType::RegistrySet));
        assert_eq!(event.process.pid, 1234);
    }

    #[test]
    fn test_multipart_body_building() {
        let body = build_multipart_body("boundary123", "test.exe", b"MZ\x90\x00");
        let body_str = String::from_utf8_lossy(&body);
        assert!(body_str.contains("boundary123"));
        assert!(body_str.contains("test.exe"));
        assert!(body_str.contains("MZ"));
    }

    #[test]
    fn test_ha_report_parsing() {
        let report = serde_json::json!({
            "processes": [
                {"name": "evil.exe", "uid": "p1", "parent_uid": "p0", "command_line": "evil.exe -payload"}
            ],
            "domains": ["evil.com"],
            "hosts": ["1.2.3.4"],
            "mitre_attcks": [
                {"technique": "T1055", "tactic": "Defense Evasion", "malicious_identifiers_count": 3}
            ]
        });
        let events = parse_ha_report(&report);
        assert_eq!(events.len(), 4);
        assert!(matches!(events[0].event_type, BehaviorType::ProcessCreated));
        assert!(matches!(events[1].event_type, BehaviorType::DnsQuery));
        assert!(matches!(events[2].event_type, BehaviorType::NetworkConnect));
        assert!(matches!(events[3].event_type, BehaviorType::Other));
    }
}
