use std::fs;

use crate::core::{AptirError, TimelineEvent};
use crate::vault::CaseVault;

pub fn build(vault: &CaseVault) -> Result<usize, AptirError> {
    let manifest = vault.read_manifest();
    let mut events = Vec::new();

    for record in manifest {
        events.push(TimelineEvent {
            event_id: format!("EVT-{:06}", events.len() + 1),
            timestamp: record.collected_at,
            event_type: "evidence_collected".to_string(),
            title: format!("Collected {}", record.title),
            evidence_refs: vec![record.evidence_id],
            confidence: "high".to_string(),
        });
    }

    if let Ok(findings) = vault.read_findings() {
        for finding in findings {
            events.push(TimelineEvent {
                event_id: format!("EVT-{:06}", events.len() + 1),
                timestamp: 0,
                event_type: "finding".to_string(),
                title: finding.title,
                evidence_refs: finding.evidence_refs,
                confidence: finding.confidence,
            });
        }
    }

    // Preserve watch events that were appended outside of timeline::build
    let existing = read_existing_timeline(vault).unwrap_or_default();
    for event in existing {
        if event.event_type == "watch_event" {
            events.push(event);
        }
    }

    events.sort_by(|a, b| {
        match (a.timestamp, b.timestamp) {
            (0, 0) => std::cmp::Ordering::Equal,
            (0, _) => std::cmp::Ordering::Greater,
            (_, 0) => std::cmp::Ordering::Less,
            (ta, tb) => ta.cmp(&tb),
        }
    });
    let mut text = String::new();
    for event in &events {
        text.push_str(&event.to_json_line());
        text.push('\n');
    }
    fs::write(vault.normalized_dir().join("timeline.jsonl"), text)?;
    Ok(events.len())
}

fn read_existing_timeline(vault: &CaseVault) -> Result<Vec<TimelineEvent>, AptirError> {
    let path = vault.normalized_dir().join("timeline.jsonl");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path)?;
    Ok(text.lines().filter_map(|line| serde_json::from_str(line).ok()).collect())
}
