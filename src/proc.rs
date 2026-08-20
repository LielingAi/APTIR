use sysinfo::{Process, System};

use crate::core::{AptirError, Finding};
use crate::vault::CaseVault;
use log::info;

#[derive(Clone, Debug)]
struct ProcessInfo {
    pid: u32,
    ppid: Option<u32>,
    name: String,
    cmdline: String,
    exe_path: String,
    memory_kb: u64,
    status: String,
    risk_flags: Vec<String>,
}

pub fn scan(vault: &CaseVault) -> Result<usize, AptirError> {
    let mut sys = System::new_all();
    sys.refresh_all();

    let mut infos: Vec<ProcessInfo> = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut existing = vault.read_findings().unwrap_or_default();

    for (pid, process) in sys.processes() {
        let info = analyze_process(pid.as_u32(), process);
        if !info.risk_flags.is_empty() {
            let finding = process_to_finding(&info, existing.len() + 1);
            findings.push(finding.clone());
            existing.push(finding);
        }
        infos.push(info);
    }

    // Register process snapshot as evidence
    let snapshot = format_process_snapshot(&infos);
    vault.register_bytes(
        "process_snapshot",
        "running-processes",
        "sysinfo",
        snapshot.as_bytes(),
    )?;

    vault.write_findings(&existing)?;

    info!("    processes: {} scanned, {} suspicious", infos.len(), infos.iter().filter(|i| !i.risk_flags.is_empty()).count());

    Ok(infos.len())
}

#[allow(clippy::similar_names)]
fn analyze_process(pid: u32, process: &Process) -> ProcessInfo {
    let name = process.name().to_string_lossy().to_string();
    let ppid = process.parent().map(sysinfo::Pid::as_u32);
    let cmdline = process
        .cmd()
        .iter()
        .map(|s| s.to_string_lossy().to_string())
        .collect::<Vec<_>>()
        .join(" ");
    let exe_path = process
        .exe()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let memory_bytes = process.memory();
    let memory_kb = memory_bytes / 1024;
    let status = format!("{:?}", process.status());

    let mut risk_flags = Vec::new();
    let lower_name = name.to_ascii_lowercase();
    let lower_cmd = cmdline.to_ascii_lowercase();
    let lower_exe = exe_path.to_ascii_lowercase();

    // LOLBin detection
    let lolbins = [
        "rundll32.exe", "rundll32",
        "mshta.exe", "mshta",
        "regsvr32.exe", "regsvr32",
        "certutil.exe", "certutil",
        "powershell.exe", "powershell",
        "pwsh.exe", "pwsh",
        "wscript.exe", "wscript",
        "cscript.exe", "cscript",
        "bitsadmin.exe", "bitsadmin",
    ];
    for lolbin in &lolbins {
        if lower_name == *lolbin {
            risk_flags.push(format!("lolbin:{lolbin}"));
            break;
        }
    }

    // Suspicious command-line indicators (only for LOLBin / scripting processes)
    let is_scripting_process = lower_name.ends_with("powershell.exe")
        || lower_name.ends_with("pwsh.exe")
        || lower_name.ends_with("cmd.exe")
        || lower_name.ends_with("wscript.exe")
        || lower_name.ends_with("cscript.exe")
        || lower_name.ends_with("mshta.exe")
        || lower_name.ends_with("rundll32.exe")
        || lower_name.ends_with("regsvr32.exe")
        || lower_name.ends_with("bash.exe")
        || lower_name.ends_with("sh.exe");

    if is_scripting_process {
        let suspicious_patterns = [
            ("-enc", "encoded_command"),
            ("-encodedcommand", "encoded_command"),
            ("-nop", "no_profile"),
            ("-noprofile", "no_profile"),
            ("invoke-expression", "invoke_expression"),
            ("iex", "invoke_expression_short"),
            ("-windowstyle hidden", "hidden_window"),
            ("-w hidden", "hidden_window"),
            ("/i:http", "http_url"),
            ("javascript:", "javascript_payload"),
            ("vbscript:", "vbscript_payload"),
            ("eval(", "eval_call"),
            ("downloadstring", "download_string"),
            ("downloadfile", "download_file"),
            ("frombase64string", "base64_decode"),
            ("start-process", "start_process"),
            ("new-object", "new_object"),
            ("net.webclient", "webclient"),
        ];
        for (pattern, flag) in &suspicious_patterns {
            if lower_cmd.contains(pattern) {
                risk_flags.push(format!("cmd:{flag}"));
            }
        }
    }

    // Executable in temp directory
    if lower_exe.contains("\\temp\\")
        || lower_exe.contains("\\tmp\\")
        || lower_exe.contains("/tmp/")
        || lower_exe.contains("/temp/")
    {
        risk_flags.push("exe_in_temp".to_string());
    }

    // Executable in downloads
    if lower_exe.contains("\\downloads\\") || lower_exe.contains("/downloads/") {
        risk_flags.push("exe_in_downloads".to_string());
    }

    // Running from AppData / Local / Roaming (common for malware persistence)
    if lower_exe.contains("\\appdata\\")
        || lower_exe.contains("\\local\\")
        || lower_exe.contains("\\roaming\\")
    {
        risk_flags.push("exe_in_appdata".to_string());
    }

    // Network utilities with suspicious arguments
    if (lower_name == "curl.exe" || lower_name == "curl")
        && (lower_cmd.contains("-o") || lower_cmd.contains("--output") || lower_cmd.contains("http"))
    {
        risk_flags.push("curl_download".to_string());
    }
    if (lower_name == "wget.exe" || lower_name == "wget") && lower_cmd.contains("http") {
        risk_flags.push("wget_download".to_string());
    }

    // Memory anomaly: very small or very large
    if memory_kb > 0 && memory_kb < 256 {
        risk_flags.push("tiny_memory".to_string());
    }
    if memory_kb > 2 * 1024 * 1024 {
        // > 2GB
        risk_flags.push("huge_memory".to_string());
    }

    ProcessInfo {
        pid,
        ppid,
        name,
        cmdline,
        exe_path,
        memory_kb,
        status,
        risk_flags,
    }
}

fn process_to_finding(info: &ProcessInfo, idx: usize) -> Finding {
    let severity = if info.risk_flags.iter().any(|f| f.starts_with("lolbin:"))
        || info.risk_flags.iter().any(|f| f.starts_with("cmd:"))
    {
        "high"
    } else if info.risk_flags.len() >= 2 {
        "medium"
    } else {
        "low"
    };

    Finding {
        finding_id: format!("FIND-PROC-{idx:06}"),
        severity: severity.to_string(),
        title: format!("Suspicious process: {} (PID {})", info.name, info.pid),
        description: format!(
            "PID: {}\nPPID: {:?}\nPath: {}\nCmdLine: {}\nMemory: {} KB\nFlags: {}",
            info.pid,
            info.ppid,
            info.exe_path,
            info.cmdline,
            info.memory_kb,
            info.risk_flags.join(", ")
        ),
        evidence_refs: Vec::new(),
        attack_stage: "execution".to_string(),
        technique: "T1059".to_string(),
        confidence: "medium".to_string(),
        chain_stage: None,
        suspected_cves: Vec::new(),
        procedure: String::new(),
        iocs_extracted: Vec::new(),
    }
}

fn format_process_snapshot(infos: &[ProcessInfo]) -> String {
    let mut lines = Vec::new();
    lines.push("pid,ppid,name,exe_path,memory_kb,status,risk_flags".to_string());
    for info in infos {
        lines.push(format!(
            "{},{},\"{}\",\"{}\",{},\"{}\",\"{}\"",
            info.pid,
            info.ppid.map(|p| p.to_string()).unwrap_or_default(),
            info.name.replace('"', "\"\""),
            info.exe_path.replace('"', "\"\""),
            info.memory_kb,
            info.status,
            info.risk_flags.join(";")
        ));
    }
    lines.join("\n")
}
