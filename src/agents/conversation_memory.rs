use crate::skills::llm_client::ChatMessage;

/// Manages conversation history for an Agent, with sliding-window trimming
/// to keep context within LLM token limits.
pub struct ConversationMemory {
    messages: Vec<ChatMessage>,
    max_messages: usize,
}

impl ConversationMemory {
    pub fn new(max_messages: usize) -> Self {
        Self { messages: Vec::new(), max_messages }
    }

    pub fn add(&mut self, msg: ChatMessage) {
        self.messages.push(msg);
    }

    pub fn count(&self) -> usize { self.messages.len() }
    pub fn get(&self) -> &[ChatMessage] {
        &self.messages
    }

    /// Trim old messages while preserving context.
    /// 
    /// Strategy: summarize old tool results instead of deleting them.
    /// Keeps: system prompt (0), user goal (1), and recent messages.
    /// Compresses: old tool results (2..drain_end) into a single summary.
    pub fn trim(&mut self) {
        if self.messages.len() <= self.max_messages {
            return;
        }

        let overflow = self.messages.len() - self.max_messages;
        let drain_end = 2 + overflow;
        if drain_end >= self.messages.len() {
            return;
        }

        // Collect facts from messages being removed
        let drained: Vec<&ChatMessage> = self.messages[2..drain_end].iter().collect();
        let summary = summarize_drained(&drained);

        // Replace drained messages with summary or just drain
        self.messages.drain(2..drain_end);
        if !summary.is_empty() {
            self.messages.insert(2, ChatMessage::user(summary));
        }
    }
}

/// Build a structured summary of tool outputs being trimmed from context.
/// Groups by tool type, preserves severity/CVE/MITRE/IOC.
fn summarize_drained(messages: &[&ChatMessage]) -> String {
    use std::collections::{HashMap, HashSet};

    let mut tool_summaries: HashMap<String, Vec<String>> = HashMap::new();
    let mut iocs: Vec<String> = Vec::new();
    let mut mitre_ids: HashSet<String> = HashSet::new();
    let mut cves: HashSet<String> = HashSet::new();
    let mut severities: Vec<String> = Vec::new();

    for msg in messages {
        if msg.role != "tool" { continue; }
        let content = msg.content.as_deref().unwrap_or("");

        // Classify what tool produced this
        let tool_category = classify_tool(content);

        // Extract finding details
        let details = extract_finding_details(content);
        if !details.is_empty() {
            tool_summaries.entry(tool_category).or_default().push(details);
        }

        // Extract MITRE techniques (Txxxx or Txxxx.xxx)
        for word in content.split(|c: char| !c.is_alphanumeric() && c != '.') {
            if word.len() >= 5 && word.starts_with('T') && word[1..].chars().all(|c| c.is_ascii_digit() || c == '.') {
                mitre_ids.insert(word.to_string());
            }
        }

        // Extract CVEs
        for word in content.split_whitespace() {
            if word.starts_with("CVE-") && word.len() > 4 {
                cves.insert(word.trim_matches(|c: char| !c.is_alphanumeric() && c != '-').to_string());
            }
        }

        // Extract severity
        for sev in &["critical", "high", "medium"] {
            if content.to_lowercase().contains(sev) {
                severities.push(sev.to_string());
                break;
            }
        }

        // Extract URLs and IPs
        for word in content.split_whitespace() {
            let w = word.trim_matches(|c: char| c == '"' || c == ',' || c == ']' || c == '}');
            if w.starts_with("http://") || w.starts_with("https://") {
                iocs.push(format!("url:{}", w));
            } else if w.split('.').count() == 4 && w.chars().all(|c| c.is_ascii_digit() || c == '.') {
                iocs.push(format!("ip:{}", w));
            }
        }
    }

    if tool_summaries.is_empty() && iocs.is_empty() && mitre_ids.is_empty() {
        return String::new();
    }

    let mut summary = String::from("[Compressed from earlier iterations]\n");

    // Severity summary
    if !severities.is_empty() {
        severities.sort();
        severities.dedup();
        summary.push_str(&format!("Max severity: {}\n", severities.last().unwrap()));
    }

    // Tool-by-tool findings
    if !tool_summaries.is_empty() {
        summary.push_str("Key findings by tool:\n");
        let mut tools: Vec<_> = tool_summaries.iter().collect();
        tools.sort_by_key(|(k, _)| k.as_str());
        for (tool, findings) in tools {
            let mut uniq: Vec<&str> = findings.iter().map(|s| s.as_str()).collect();
            uniq.dedup();
            uniq.truncate(3);
            summary.push_str(&format!("  {}: {}\n", tool, uniq.join("; ")));
        }
    }

    // MITRE techniques
    if !mitre_ids.is_empty() {
        let mut sorted: Vec<_> = mitre_ids.into_iter().collect();
        sorted.sort();
        summary.push_str(&format!("MITRE: {}\n", sorted.join(", ")));
    }

    // CVEs
    if !cves.is_empty() {
        let mut sorted: Vec<_> = cves.into_iter().collect();
        sorted.sort();
        summary.push_str(&format!("CVE: {}\n", sorted.join(", ")));
    }

    // IOCs
    if !iocs.is_empty() {
        iocs.dedup();
        iocs.truncate(10);
        summary.push_str(&format!("IOCs ({}): {}\n", iocs.len(), iocs.join(", ")));
    }

    summary
}

/// Classify a tool output into a category based on its content
fn classify_tool(content: &str) -> String {
    if content.contains("\"sha256\"") || content.contains("\"urls\"") || content.contains("evidence_extract") {
        "IOC extraction".into()
    } else if content.contains("is_injected") || content.contains("hollowed") || content.contains("VAD") {
        "Memory analysis".into()
    } else if content.contains("DNS") || content.contains("HTTP") || content.contains("TLS") || content.contains("flows") {
        "Network analysis".into()
    } else if content.contains("correlation_type") || content.contains("corr-") {
        "Correlation".into()
    } else if content.contains("finding_id") || content.contains("FIND-") {
        "Hunt rules".into()
    } else if content.contains("keyword") || content.contains("Plugin") || content.contains("plugin") {
        "Plugin output".into()
    } else if content.contains("technique") || content.contains("T1") {
        "Threat mapping".into()
    } else {
        "General".into()
    }
}

/// Extract a concise finding summary from tool output.
/// First attempts JSON structural parsing, falls back to text heuristics.
fn extract_finding_details(content: &str) -> String {
    // Attempt JSON-aware extraction for structured tool outputs
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(content) {
        if let Some(structured) = extract_from_json(&val) {
            return structured;
        }
    }

    // Heuristic fallback
    for keyword in &["title", "description", "summary", "output"] {
        if let Some(idx) = content.to_lowercase().find(keyword) {
            let snippet = &content[idx..];
            let end = snippet.len().min(120);
            let clean = &snippet[..end].replace('\n', " ").replace('"', "'");
            if clean.len() > 20 {
                return clean.trim().to_string();
            }
        }
    }
    for line in content.lines().take(5) {
        let line = line.trim();
        if line.len() > 10 && !line.starts_with('{') && !line.starts_with('[') {
            return line[..line.len().min(100)].to_string();
        }
    }
    String::new()
}

/// JSON-aware extraction: parse structured fields from tool output JSON
fn extract_from_json(val: &serde_json::Value) -> Option<String> {
    // Case 1: findings array with severity/technique/title
    if let Some(obj) = val.as_object() {
        // Evidence extractor: sha256 + urls
        if obj.contains_key("sha256") {
            let hash = obj["sha256"].as_str().unwrap_or("");
            let urls = obj["urls"].as_array().map(|a| a.len()).unwrap_or(0);
            return Some(format!("sha256:{:.16}... urls:{}", hash, urls));
        }
        // Memory analysis: injection + process counts
        if obj.contains_key("count") && obj.contains_key("processes") {
            let count = obj["count"].as_u64().unwrap_or(0);
            let injected = obj["processes"].as_array()
                .map(|a| a.iter().filter(|p| p.get("is_injected").and_then(|v| v.as_bool()).unwrap_or(false)).count())
                .unwrap_or(0);
            return Some(format!("processes:{}, injected:{}", count, injected));
        }
        // Plugin output
        if let (Some(name), Some(out)) = (obj.get("plugin").and_then(|v| v.as_str()), obj.get("output").and_then(|v| v.as_str())) {
            let steps = obj.get("steps_executed").and_then(|v| v.as_u64()).unwrap_or(0);
            return Some(format!("{}: {} ({} steps)", name, out, steps));
        }
        // Sandbox output
        if let Some(evt_count) = obj.get("events_count").and_then(|v| v.as_u64()) {
            return Some(format!("sandbox: {} events", evt_count));
        }
        // Hunt/rule findings
        if let Some(arr) = obj.get("findings").or_else(|| obj.get("records")).and_then(|v| v.as_array()) {
            let count = arr.len();
            let sevs: Vec<&str> = arr.iter().filter_map(|f| f.get("severity").and_then(|s| s.as_str())).collect();
            let crit = sevs.iter().filter(|s| **s == "critical").count();
            let high = sevs.iter().filter(|s| **s == "high").count();
            return Some(format!("{} records ({} critical, {} high)", count, crit, high));
        }
        // Network analysis
        if let Some(flows) = obj.get("flows").and_then(|v| v.as_array()) {
            return Some(format!("{} network flows", flows.len()));
        }
    }
    // Case 2: findings array
    if let Some(arr) = val.as_array() {
        if !arr.is_empty() {
            if let Some(finding_id) = arr[0].get("finding_id").and_then(|v| v.as_str()) {
                return Some(format!("{} findings (first: {})", arr.len(), finding_id));
            }
        }
    }
    None
}

impl Default for ConversationMemory {
    fn default() -> Self {
        Self::new(50)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_memory_add_and_get() {
        let mut mem = ConversationMemory::new(10);
        mem.add(ChatMessage::system("sys"));
        mem.add(ChatMessage::user("goal"));
        assert_eq!(mem.get().len(), 2);
    }

    #[test]
    fn test_memory_trim_preserves_system_and_goal() {
        let mut mem = ConversationMemory::new(5);
        mem.add(ChatMessage::system("sys"));
        mem.add(ChatMessage::user("goal"));
        for i in 0..10 {
            mem.add(ChatMessage::user(format!("msg {i}")));
        }
        mem.trim();
        let msgs = mem.get();
        assert_eq!(msgs.len(), 5);
        assert_eq!(msgs[0].role, "system");
        assert_eq!(msgs[1].role, "user");
        assert_eq!(msgs[1].content.as_deref(), Some("goal"));
    }

    #[test]
    fn test_memory_no_trim_when_under_limit() {
        let mut mem = ConversationMemory::new(20);
        mem.add(ChatMessage::system("sys"));
        mem.add(ChatMessage::user("goal"));
        for i in 0..5 {
            mem.add(ChatMessage::user(format!("msg {i}")));
        }
        mem.trim();
        assert_eq!(mem.get().len(), 7);
    }
}
