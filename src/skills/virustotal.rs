use std::env;
use std::time::Duration;

use crate::core::AptirError;

/// VirusTotal file hash lookup result
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct VtReport {
    pub hash: String,
    pub malicious: u64,
    pub suspicious: u64,
    pub harmless: u64,
    pub undetected: u64,
    pub total: u64,
    pub meaningful_name: Option<String>,
    pub popular_threat_classification: Option<String>,
    pub first_submission: Option<String>,
    pub last_analysis: Option<String>,
}

/// Check a SHA-256 hash against VirusTotal API v3
pub fn check_hash(hash: &str, timeout_secs: u64) -> Result<VtReport, AptirError> {
    let api_key = env::var("VT_API_KEY")
        .or_else(|_| env::var("VIRUSTOTAL_API_KEY"))
        .map_err(|_| AptirError::usage("VT_API_KEY not set; get a free key at https://www.virustotal.com"))?;

    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AptirError::usage("invalid SHA-256 hash"));
    }

    let url = format!("https://www.virustotal.com/api/v3/files/{hash}");
    let body: serde_json::Value = ureq::get(&url)
        .config()
        .timeout_global(Some(Duration::from_secs(timeout_secs)))
        .build()
        .header("x-apikey", &api_key)
        .header("Accept", "application/json")
        .call()
        .map_err(|e| AptirError::Command(format!("VT API error: {e}")))?
        .body_mut()
        .read_json()
        .map_err(|e| AptirError::Command(format!("VT JSON error: {e}")))?;

    let data = &body["data"]["attributes"];
    let stats = &data["last_analysis_stats"];

    let name = data["meaningful_name"]
        .as_str()
        .map(std::string::ToString::to_string);

    let threat = data["popular_threat_classification"]["suggested_threat_label"]
        .as_str()
        .map(std::string::ToString::to_string);

    Ok(VtReport {
        hash: hash.to_string(),
        malicious: stats["malicious"].as_u64().unwrap_or(0),
        suspicious: stats["suspicious"].as_u64().unwrap_or(0),
        harmless: stats["harmless"].as_u64().unwrap_or(0),
        undetected: stats["undetected"].as_u64().unwrap_or(0),
        total: stats.as_object().map(|m| m.values().filter_map(|v| v.as_u64()).sum()).unwrap_or(0),
        meaningful_name: name,
        popular_threat_classification: threat,
        first_submission: None,
        last_analysis: data["last_analysis_date"].as_u64()
            .map(|ts| format_unix_ts(ts)),
    })
}

/// Check multiple hashes efficiently (sequential for free-tier VT API)
pub fn check_hashes(hashes: &[String], timeout_secs: u64) -> Vec<Result<VtReport, AptirError>> {
    hashes.iter().map(|h| check_hash(h, timeout_secs)).collect()
}

fn format_unix_ts(ts: u64) -> String {
    // Simple unix timestamp -> ISO date
    let secs = ts % 86400;
    let days = ts / 86400;
    // Approximate date from epoch
    let year = 1970 + (days as f64 / 365.25) as u64;
    let day_of_year = days - ((year - 1970) as f64 * 365.25) as u64;
    let month = (day_of_year / 31 + 1).min(12);
    let day = (day_of_year % 31 + 1).min(31);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", secs / 3600, (secs % 3600) / 60, secs % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_unix_ts() {
        let result = format_unix_ts(1700000000);
        assert!(result.starts_with("202"));
        assert_eq!(result.len(), 20);
    }

    #[test]
    fn test_vt_mock_no_key() {
        let result = check_hash("a".repeat(64).as_str(), 5);
        assert!(result.is_err());
    }
}
