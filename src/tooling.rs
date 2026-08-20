use crate::core::ToolCall;
use crate::vault::CaseVault;
use serde_json::json;
use std::fmt::Write;

pub fn print_tool_catalog() {
    println!("APTIR tool catalog");
    for tool in tool_catalog() {
        println!("- {}: {}", tool.name, tool.description);
    }
}

pub fn build_default_plan(vault: &CaseVault) -> Vec<ToolCall> {
    let findings = vault.read_findings().unwrap_or_default();
    let case_arg = json!({ "case_id": vault.case_id });
    let mut calls = vec![
        ToolCall {
            tool_call_id: "TOOLCALL-000001".to_string(),
            tool: "timeline.build".to_string(),
            args: case_arg.clone(),
            reason: "Rebuild evidence-backed timeline from collected artifacts."
                .to_string(),
            requires_confirmation: false,
            evidence_refs: Vec::new(),
        },
    ];

    if findings
        .iter()
        .any(|finding| finding.attack_stage == "persistence")
    {
        calls.push(ToolCall {
            tool_call_id: format!("TOOLCALL-{:06}", calls.len() + 1),
            tool: "persistence.review".to_string(),
            args: case_arg.clone(),
            reason: "Persistence evidence was observed; review services, scheduled tasks, run keys, shell profiles, and SSH keys."
                .to_string(),
            requires_confirmation: false,
            evidence_refs: findings
                .iter()
                .filter(|finding| finding.attack_stage == "persistence")
                .flat_map(|finding| finding.evidence_refs.clone())
                .collect(),
        });
    }

    calls
}

pub fn tool_catalog_text() -> String {
    let mut text = String::new();
    for tool in tool_catalog() {
        writeln!(text, "- {}: {} confirmation_required={}",
            tool.name, tool.description, tool.requires_confirmation
        ).ok();
    }
    text
}

struct ToolDefinition {
    name: &'static str,
    description: &'static str,
    requires_confirmation: bool,
}

fn tool_catalog() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "collect.run",
            description: "Run low-disturbance live triage collection on the current host.",
            requires_confirmation: false,
        },
        ToolDefinition {
            name: "hunt_run",
            description: "Run deterministic IOC, behavior, and ATT&CK-oriented hunting rules.",
            requires_confirmation: false,
        },
        ToolDefinition {
            name: "sample.capture",
            description: "Capture and classify malicious sample candidates from case evidence.",
            requires_confirmation: false,
        },
        ToolDefinition {
            name: "vuln.analyze",
            description:
                "Analyze collected evidence for exploit traces and candidate entry vulnerabilities.",
            requires_confirmation: false,
        },
        ToolDefinition {
            name: "timeline.build",
            description: "Build the evidence-backed incident timeline.",
            requires_confirmation: false,
        },
        ToolDefinition {
            name: "traffic.analyze",
            description:
                "Analyze traffic evidence for DNS, HTTP, TLS, C2, downloads, and exfiltration.",
            requires_confirmation: false,
        },
        ToolDefinition {
            name: "persistence.review",
            description: "Review persistence-related evidence and produce remediation targets.",
            requires_confirmation: false,
        },
        ToolDefinition {
            name: "exploit.replay.prepare",
            description:
                "Prepare isolated exploit replay package from candidate initial access evidence.",
            requires_confirmation: true,
        },
        ToolDefinition {
            name: "lab.export",
            description:
                "Export samples and environment profile for isolated infected-clone analysis.",
            requires_confirmation: true,
        },
    ]
}

