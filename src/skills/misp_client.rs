use std::env;
use std::time::Duration;

use crate::core::{AptirError, Finding};

/// MISP client for threat intelligence platform integration
pub struct MispClient {
    base_url: String,
    api_key: String,
    timeout: u64,
}

impl MispClient {
    pub fn from_env() -> Result<Self, AptirError> {
        let base_url = env::var("MISP_URL")
            .map_err(|_| AptirError::usage("MISP_URL not set (e.g., https://misp.example.com)"))?;
        let api_key = env::var("MISP_API_KEY")
            .map_err(|_| AptirError::usage("MISP_API_KEY not set"))?;
        let timeout = env::var("MISP_TIMEOUT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(30);
        Ok(Self { base_url: base_url.trim_end_matches('/').to_string(), api_key, timeout })
    }

    pub fn is_available() -> bool {
        env::var("MISP_URL").is_ok() && env::var("MISP_API_KEY").is_ok()
    }

    /// Search for an IOC by type and value
    pub fn search_ioc(&self, ioc_type: &str, value: &str) -> Result<Vec<MispAttribute>, AptirError> {
        let url = format!("{}/attributes/restSearch/json", self.base_url);
        let body = serde_json::json!({
            "returnFormat": "json",
            "type": ioc_type,
            "value": value,
            "limit": 10,
        });

        let resp = self.post(&url, &body)?;
        let attrs = parse_misp_search_response(&resp);
        Ok(attrs)
    }

    /// Query if a hash is known to MISP
    pub fn check_hash(&self, hash: &str) -> Result<Vec<MispAttribute>, AptirError> {
        self.search_ioc("sha256", hash)
    }

    /// Create a MISP event from APTIR findings
    pub fn create_event(
        &self,
        info: &str,
        findings: &[Finding],
        threat_level: &str,
    ) -> Result<String, AptirError> {
        let mut event = serde_json::json!({
            "Event": {
                "info": info,
                "distribution": "1", // This community only
                "threat_level_id": threat_level_to_id(threat_level),
                "analysis": "2", // Completed
                "published": false,
                "Attribute": []
            }
        });

        let attrs: Vec<serde_json::Value> = findings_to_misp_attrs(findings);
        if let Some(ev) = event.get_mut("Event") {
            ev["Attribute"] = serde_json::json!(attrs);
        }

        let url = format!("{}/events/add", self.base_url);
        let resp = self.post(&url, &event)?;

        let event_id = resp["Event"]["id"]
            .as_u64()
            .map(|id| id.to_string())
            .unwrap_or_else(|| "unknown".to_string());

        Ok(event_id)
    }

    fn post(&self, url: &str, body: &serde_json::Value) -> Result<serde_json::Value, AptirError> {
        let mut resp = ureq::post(url)
            .config()
            .timeout_global(Some(Duration::from_secs(self.timeout)))
            .build()
            .header("Authorization", &self.api_key)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .send_json(body.clone())
            .map_err(|e| AptirError::Command(format!("MISP error: {e}")))?;

        resp.body_mut()
            .read_json()
            .map_err(|e| AptirError::Command(format!("MISP JSON error: {e}")))
    }
}

/// MISP attribute returned from search
#[derive(Debug, Clone, serde::Serialize)]
pub struct MispAttribute {
    pub id: Option<String>,
    pub category: String,
    pub attr_type: String,
    pub value: String,
    pub comment: Option<String>,
    pub event_id: Option<String>,
}

fn parse_misp_search_response(resp: &serde_json::Value) -> Vec<MispAttribute> {
    let mut attrs = Vec::new();
    let arr = resp["response"]["Attribute"]
        .as_array()
        .or_else(|| resp["Attribute"].as_array());

    if let Some(arr) = arr {
        for attr in arr {
            attrs.push(MispAttribute {
                id: attr["id"].as_str().map(|s| s.to_string()),
                category: attr["category"].as_str().unwrap_or("").into(),
                attr_type: attr["type"].as_str().unwrap_or("").into(),
                value: attr["value"].as_str().unwrap_or("").into(),
                comment: attr["comment"].as_str().map(|s| s.to_string()),
                event_id: attr["event_id"].as_str().map(|s| s.to_string()),
            });
        }
    }

    attrs
}

fn findings_to_misp_attrs(findings: &[Finding]) -> Vec<serde_json::Value> {
    let mut attrs = Vec::new();
    for f in findings {
        // Add technique as MISP attribute
        if !f.technique.is_empty() {
            attrs.push(serde_json::json!({
                "type": "mitre-attack-pattern",
                "category": "External analysis",
                "value": f.technique,
                "to_ids": false,
                "comment": f.title,
            }));
        }
        // Add severity as comment
        attrs.push(serde_json::json!({
            "type": "comment",
            "category": "External analysis",
            "value": format!("[{}] {}: {}", f.severity.to_uppercase(), f.attack_stage, f.description),
            "to_ids": false,
        }));
    }
    attrs
}

fn threat_level_to_id(level: &str) -> &str {
    match level {
        "critical" => "1",  // High
        "high" => "2",      // Medium
        _ => "3",           // Low
    }
}
