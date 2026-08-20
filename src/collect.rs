use std::process::Command;
use std::fmt::Write;

use crate::core::AptirError;
use crate::vault::CaseVault;

struct CollectionCommand {
    title: &'static str,
    program: &'static str,
    args: &'static [&'static str],
}

pub fn run(vault: &CaseVault, profile: &str) -> Result<(), AptirError> {
    let mut profile_text = String::new();
    profile_text.push_str("APTIR live collection profile\n");
    writeln!(profile_text, "case_id={}", vault.case_id).ok();
    writeln!(profile_text, "profile={profile}").ok();
    writeln!(profile_text, "os={}", std::env::consts::OS).ok();
    writeln!(profile_text, "arch={}", std::env::consts::ARCH).ok();
    writeln!(profile_text, "current_dir={}", std::env::current_dir()?.display()).ok();
    for (key, value) in std::env::vars() {
        if is_safe_env_key(&key) {
            writeln!(profile_text, "env.{key}={value}").ok();
        }
    }
    vault.register_bytes(
        "system_profile",
        "system-profile",
        "aptir:self",
        profile_text.as_bytes(),
    )?;

    for command in platform_commands(profile) {
        let output = run_command(command.program, command.args);
        vault.register_bytes(
            "command_output",
            command.title,
            &format!("{} {}", command.program, command.args.join(" ")),
            output.as_bytes(),
        )?;
    }

    Ok(())
}

#[allow(clippy::too_many_lines)]
fn platform_commands(profile: &str) -> Vec<CollectionCommand> {
    let mut commands = if cfg!(windows) {
        vec![
            CollectionCommand {
                title: "hostname",
                program: "cmd",
                args: &["/C", "hostname"],
            },
            CollectionCommand {
                title: "whoami-all",
                program: "cmd",
                args: &["/C", "whoami /all"],
            },
            CollectionCommand {
                title: "ipconfig-all",
                program: "cmd",
                args: &["/C", "ipconfig /all"],
            },
            CollectionCommand {
                title: "netstat-ano",
                program: "cmd",
                args: &["/C", "netstat -ano"],
            },
            CollectionCommand {
                title: "process-cim",
                program: "powershell",
                args: &[
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine | Format-List *",
                ],
            },
            CollectionCommand {
                title: "services-cim",
                program: "powershell",
                args: &[
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    "Get-CimInstance Win32_Service | Select-Object Name,State,StartMode,PathName | Format-List *",
                ],
            },
            CollectionCommand {
                title: "scheduled-tasks",
                program: "cmd",
                args: &["/C", "schtasks /Query /FO LIST /V"],
            },
            CollectionCommand {
                title: "run-keys",
                program: "powershell",
                args: &[
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    "Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run','HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -ErrorAction SilentlyContinue | Format-List *",
                ],
            },
            CollectionCommand {
                title: "security-eventlog-recent",
                program: "cmd",
                args: &["/C", "wevtutil qe Security /c:200 /f:text"],
            },
            CollectionCommand {
                title: "powershell-operational-log-recent",
                program: "cmd",
                args: &[
                    "/C",
                    "wevtutil qe Microsoft-Windows-PowerShell/Operational /c:200 /f:text",
                ],
            },
        ]
    } else {
        vec![
            CollectionCommand {
                title: "hostname",
                program: "hostname",
                args: &[],
            },
            CollectionCommand {
                title: "uname",
                program: "uname",
                args: &["-a"],
            },
            CollectionCommand {
                title: "id",
                program: "id",
                args: &[],
            },
            CollectionCommand {
                title: "ps-auxww",
                program: "ps",
                args: &["auxww"],
            },
            CollectionCommand {
                title: "ss-tunap",
                program: "ss",
                args: &["-tunap"],
            },
            CollectionCommand {
                title: "ip-addr",
                program: "ip",
                args: &["addr"],
            },
            CollectionCommand {
                title: "ip-route",
                program: "ip",
                args: &["route"],
            },
            CollectionCommand {
                title: "who",
                program: "who",
                args: &[],
            },
            CollectionCommand {
                title: "last-50",
                program: "last",
                args: &["-n", "50"],
            },
            CollectionCommand {
                title: "crontab-current-user",
                program: "crontab",
                args: &["-l"],
            },
            CollectionCommand {
                title: "systemd-units",
                program: "systemctl",
                args: &["list-units", "--type=service", "--all", "--no-pager"],
            },
            CollectionCommand {
                title: "journalctl-recent",
                program: "journalctl",
                args: &["-n", "300", "--no-pager"],
            },
        ]
    };

    if profile == "full" && cfg!(windows) {
        commands.push(CollectionCommand {
            title: "amcache-location-hint",
            program: "cmd",
            args: &["/C", "dir %SystemRoot%\\AppCompat\\Programs /a /s"],
        });
    }

    commands
}

fn run_command(program: &str, args: &[&str]) -> String {
    let mut text = String::new();
    write!(text, "$ {} {}\n\n", program, args.join(" ")).ok();
    match Command::new(program).args(args).output() {
        Ok(output) => {
            write!(text, "exit_status={}\n\n", output.status).ok();
            text.push_str("----- stdout -----\n");
            text.push_str(&String::from_utf8_lossy(&output.stdout));
            text.push_str("\n----- stderr -----\n");
            text.push_str(&String::from_utf8_lossy(&output.stderr));
        }
        Err(err) => {
            writeln!(text, "command_error={err}").ok();
        }
    }
    text
}

fn is_safe_env_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    !(lower.ends_with("token")
        || lower.ends_with("secret")
        || lower.ends_with("password")
        || lower.ends_with("api_key")
        || lower.ends_with("_key") && !lower.ends_with("path"))
}
