use std::env;
use std::fs::{self, OpenOptions};
use std::process::{Command, Stdio};

use serde::Serialize;
use std::fmt::Write as _;
use std::io::Write;

use crate::core::{AptirError, Finding};
use crate::tooling;
use crate::util::now_unix_secs;
use crate::vault::CaseVault;

#[derive(Serialize)]
struct LlmSessionRecord {
    timestamp: u64,
    mode: String,
    prompt: String,
    output: String,
}

pub fn run(vault: &CaseVault) -> Result<String, AptirError> {
    let planned_calls = tooling::build_default_plan(vault);
    vault.write_tool_calls(&planned_calls)?;
    let prompt = build_prompt(vault);
    if let Ok(command_line) = env::var("APTIR_LLM_CMD") {
        match run_llm_command(&command_line, &prompt) {
            Ok(output) => {
                persist_llm_session(vault, "llm_command", &prompt, &output)?;
                fs::write(vault.normalized_dir().join("investigation.md"), output)?;
                return Ok("LLM investigator".to_string());
            }
            Err(err) => {
                persist_llm_session(
                    vault,
                    "llm_command_failed",
                    &prompt,
                    &format!("LLM command failed: {err}"),
                )?;
            }
        }
    }

    let output = run_fallback(vault);
    persist_llm_session(vault, "offline_fallback", &prompt, &output)?;
    fs::write(vault.normalized_dir().join("investigation.md"), output)?;
    Ok("offline fallback investigator".to_string())
}

fn build_prompt(vault: &CaseVault) -> String {
    let evidence = vault.read_manifest();
    let findings = vault.read_findings().unwrap_or_default();
    let tool_calls = vault.read_tool_calls().unwrap_or_default();
    let mut prompt = String::new();
    prompt.push_str("You are the investigation core for an APT-grade DFIR workbench.\n");
    prompt.push_str(
        "Use only evidence-backed conclusions. Every conclusion must cite evidence IDs.\n\n",
    );
    write!(prompt, "Case ID: {}\n\n", vault.case_id).ok();
    prompt.push_str("Available tools:\n");
    prompt.push_str(&tooling::tool_catalog_text());
    prompt.push('\n');
    prompt.push_str("Evidence records:\n");
    for record in evidence.iter().take(200) {
        writeln!(prompt, "- {} [{}] {} source={} sha256={}",
            record.evidence_id, record.evidence_type, record.title, record.source, record.sha256
        ).ok();
    }
    prompt.push_str("\nFindings:\n");
    for finding in &findings {
        writeln!(prompt, "- {} severity={} stage={} technique={} evidence={:?} title={}",
            finding.finding_id,
            finding.severity,
            finding.attack_stage,
            finding.technique,
            finding.evidence_refs,
            finding.title
        ).ok();
    }
    prompt.push_str("\nSuggested tool calls:\n");
    for call in &tool_calls {
        writeln!(prompt, "- {} tool={} args={} confirmation={} evidence={:?} reason={}",
            call.tool_call_id,
            call.tool,
            call.args,
            call.requires_confirmation,
            call.evidence_refs,
            call.reason
        ).ok();
    }
    prompt.push_str(
        "\nReturn: case assessment, hypotheses, attack chain, evidence gaps, next tool calls, and report-ready conclusions.\n",
    );
    prompt
}

fn run_llm_command(command_line: &str, prompt: &str) -> Result<String, AptirError> {
    let mut parts = command_line.split_whitespace();
    let program = parts
        .next()
        .ok_or_else(|| AptirError::Command("APTIR_LLM_CMD is empty".to_string()))?;
    let args: Vec<&str> = parts.collect();
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| AptirError::Command(format!("failed to start LLM command: {err}")))?;

    let mut stdin = child.stdin.take().ok_or_else(|| {
        AptirError::Command("failed to open stdin for LLM command".to_string())
    })?;
    let prompt_owned = prompt.to_string();
    std::thread::spawn(move || {
        let _ = std::io::Write::write_all(&mut stdin, prompt_owned.as_bytes());
    });

    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(AptirError::Command(format!(
            "LLM command exited with {}; stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn run_fallback(vault: &CaseVault) -> String {
    let evidence = vault.read_manifest();
    let findings = vault.read_findings().unwrap_or_default();
    let tool_calls = vault.read_tool_calls().unwrap_or_default();
    let ttp_story = std::fs::read_to_string(vault.normalized_dir().join("ttp_summary.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<crate::ttpmap::TtpSummary>(&text).ok());
    let mut output = String::new();
    output.push_str("# Offline Fallback Investigation\n\n");
    output.push_str("Mode: Offline Fallback\n\n");
    output.push_str(
        "This result was produced by deterministic playbooks because no LLM was available.\n\n",
    );
    output.push_str("## Case Assessment\n\n");
    writeln!(output, "- Case ID: {}", vault.case_id).ok();
    writeln!(output, "- Evidence records: {}", evidence.len()).ok();
    writeln!(output, "- Findings: {}", findings.len()).ok();
    output.push_str("\n## High Risk Findings\n\n");

    if findings.is_empty() {
        output.push_str("- No built-in high-risk patterns were detected. Continue manual review of timeline and raw evidence.\n");
    } else {
        for finding in &findings {
            output.push_str(&finding_line(finding));
        }
    }

    if let Some(ref ttp) = ttp_story {
        output.push_str("\n## ATT&CK TTP Summary\n\n");
        writeln!(output, "- Coverage Score: {}% ({} / 12 tactics)", ttp.coverage_score, ttp.tactics_covered.len()).ok();
        writeln!(output, "- Techniques Observed: {}", ttp.techniques.len()).ok();
        if !ttp.tactics_missing.is_empty() {
            writeln!(output, "- Potential Gaps: {}", ttp.tactics_missing.join(", ")).ok();
        }
        output.push('\n');
        output.push_str(&ttp.attack_story);
        output.push('\n');
    }

    output.push_str("\n## Attack Chain Draft\n\n");
    for stage in [
        "initial_access",
        "execution",
        "persistence",
        "privilege_escalation",
        "defense_evasion",
        "credential_access",
        "discovery",
        "lateral_movement",
        "collection",
        "command_and_control",
        "exfiltration",
        "impact",
    ] {
        let stage_findings: Vec<&Finding> = findings
            .iter()
            .filter(|finding| finding.attack_stage == stage)
            .collect();
        if !stage_findings.is_empty() {
            write!(output, "### {stage}\n\n").ok();
            for finding in stage_findings {
                writeln!(output, "- {} ({}) evidence={:?} confidence={}",
                    finding.title, finding.technique, finding.evidence_refs, finding.confidence
                ).ok();
            }
            output.push('\n');
        }
    }

    output.push_str("## Evidence Gaps\n\n");
    output.push_str("- Validate initial access using web, VPN, RDP, SSH, or application logs.\n");
    output.push_str(
        "- Review suspicious process parents and command lines around finding timestamps.\n",
    );
    output.push_str(
        "- Correlate external IP/domain evidence with packet captures or firewall/proxy logs.\n",
    );
    output.push_str(
        "- If safe, export relevant samples to an isolated clone lab for behavior reproduction.\n",
    );

    output.push_str("\n## Suggested Tool Calls\n\n");
    for call in &tool_calls {
        writeln!(output, "- {} tool={} confirmation_required={} evidence={:?} reason={}",
            call.tool_call_id,
            call.tool,
            call.requires_confirmation,
            call.evidence_refs,
            call.reason
        ).ok();
    }

    output
}

fn finding_line(finding: &Finding) -> String {
    format!(
        "- [{}] {}: {} evidence={:?} stage={} technique={} confidence={}\n",
        finding.severity,
        finding.finding_id,
        finding.title,
        finding.evidence_refs,
        finding.attack_stage,
        finding.technique,
        finding.confidence
    )
}

fn persist_llm_session(
    vault: &CaseVault,
    mode: &str,
    prompt: &str,
    output: &str,
) -> Result<(), AptirError> {
    fs::create_dir_all(vault.llm_dir())?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(vault.llm_dir().join("sessions.jsonl"))?;
    let record = LlmSessionRecord {
        timestamp: now_unix_secs(),
        mode: mode.to_string(),
        prompt: prompt.to_string(),
        output: output.to_string(),
    };
    writeln!(file, "{}", serde_json::to_string(&record).map_err(AptirError::Json)?)?;
    Ok(())
}
