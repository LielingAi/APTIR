#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::struct_excessive_bools,
    clippy::struct_field_names,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::case_sensitive_file_extension_comparisons,
)]

use std::env;
use std::path::PathBuf;

use aptir::agents;
use aptir::collect;
use aptir::config;
use aptir::core::AptirError;
use aptir::core::ParsedSample;
use aptir::hunt;
use aptir::investigator;
use aptir::lab;
use aptir::pipeline;
use aptir::plugins::{self, yaml_plugin::YamlPlugin};
use aptir::proc;
use aptir::report;
use aptir::skills;
use aptir::timeline;
use aptir::tooling;
use aptir::util;
use aptir::vault::CaseVault;
use aptir::watch;
use aptir::web;
use log::{error, info, warn};

type Result<T> = std::result::Result<T, AptirError>;

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .init();
    if let Err(err) = run() {
        error!("error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || has_flag(&args, "--help") || has_flag(&args, "-h") {
        print_usage();
        return Ok(());
    }

    match args[0].as_str() {
        "case" => handle_case(&args[1..]),
        "collect" => {
            let case = required_value(&args, "--case")?;
            let profile = value_or(&args, "--profile", "quick");
            let vault = CaseVault::open(case)?;
            collect::run(&vault, profile)?;
            info!("collection complete: {}", vault.root.display());
            Ok(())
        }
        "hunt" => {
            let sub = args.get(1).map_or("", String::as_str);
            if sub != "run" {
                return Err(AptirError::usage("expected: aptir hunt run --case <case>"));
            }
            let case = required_value(&args, "--case")?;
            let vault = CaseVault::open(case)?;
            let count = hunt::run(&vault)?;
            info!("hunt complete: {count} finding(s)");
            Ok(())
        }
        "lab" => {
            let sub = args.get(1).map_or("", String::as_str);
            match sub {
                "export" => {
                    let case = required_value(&args, "--case")?;
                    let out = optional_value(&args, "--out");
                    let password = optional_value(&args, "--password");
                    let vault = CaseVault::open(case)?;
                    let path = lab::export(&vault, out, password)?;
                    info!("lab export created: {}", path.display());
                    Ok(())
                }
                "verify" => {
                    let zip_path = required_value(&args, "--zip")?;
                    let password = optional_value(&args, "--password");
                    let manifest = lab::verify_chain(PathBuf::from(zip_path).as_path(), password)?;
                    info!("chain integrity verified");
                    info!("  case_id: {}", manifest.case_id);
                    info!("  entries: {}", manifest.entries.len());
                    info!("  chain_hash: {}", manifest.chain_hash);
                    Ok(())
                }
                _ => Err(AptirError::usage(
                    "expected: aptir lab export --case <case> [--out <zip>] [--password <pw>] | aptir lab verify --zip <zip> [--password <pw>]>"
                )),
            }
        }
        "tools" => {
            let sub = args.get(1).map_or("", String::as_str);
            match sub {
                "list" => {
                    tooling::print_tool_catalog();
                    Ok(())
                }
                "plan" => {
                    let case = required_value(&args, "--case")?;
                    let vault = CaseVault::open(case)?;
                    let calls = tooling::build_default_plan(&vault);
                    vault.write_tool_calls(&calls)?;
                    info!("tool plan generated: {} call(s)", calls.len());
                    Ok(())
                }
                _ => Err(AptirError::usage(
                    "expected: aptir tools list | aptir tools plan --case <case>",
                )),
            }
        }
        "timeline" => {
            let sub = args.get(1).map_or("", String::as_str);
            if sub != "build" {
                return Err(AptirError::usage(
                    "expected: aptir timeline build --case <case>",
                ));
            }
            let case = required_value(&args, "--case")?;
            let vault = CaseVault::open(case)?;
            let count = timeline::build(&vault)?;
            info!("timeline built: {count} event(s)");
            Ok(())
        }
        "investigate" => {
            let case = required_value(&args, "--case")?;
            let vault = CaseVault::open(case)?;
            let mode = investigator::run(&vault)?;
            info!("investigation complete using {mode}");
            Ok(())
        }
        "agent" => {
            let sub = args.get(1).map_or("", String::as_str);
            match sub {
                "tools" => {
                    agents::print_agent_tool_catalog();
                    Ok(())
                }
                "investigate" => {
                    let case = required_value(&args, "--case")?;
                    let goal = required_value(&args, "--goal")?;
                    let max_iter = optional_value(&args, "--max-iter")
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(10);
                    let vault = CaseVault::open(case)?;
                    let llm = skills::llm_client::LlmClient::from_env();
                    if !llm.is_available() {
                        return Err(AptirError::usage("LLM not available; set APTIR_LLM_CMD or API keys"));
                    }
                    let config = agents::ReActConfig {
                        max_iterations: max_iter,
                        max_messages: 50,
                        rag_top_k: 3,
                    };
                    let yaml_plugins = load_yaml_plugins();
                    let result = agents::run_investigation_with_plugins(&vault, &llm, goal, &config, &yaml_plugins)?;
                    info!("agent investigation complete: {} step(s)", result.steps.len());
                    // Persist result
                    let out_path = vault.normalized_dir().join("agent_investigation.json");
                    std::fs::write(&out_path, serde_json::to_string_pretty(&result).unwrap_or_default())?;
                    info!("result written to: {}", out_path.display());
                    Ok(())
                }
                _ => Err(AptirError::usage(
                    "expected: aptir agent tools | aptir agent investigate --case <case> --goal <text> [--max-iter <n>]"
                )),
            }
        }
        "report" => {
            let sub = args.get(1).map_or("", String::as_str);
            if sub != "generate" {
                return Err(AptirError::usage(
                    "expected: aptir report generate --case <case>",
                ));
            }
            let case = required_value(&args, "--case")?;
            let vault = CaseVault::open(case)?;
            let paths = report::generate(&vault)?;
            info!("report generated:");
            info!("  markdown: {}", paths.markdown.display());
            info!("  html: {}", paths.html.display());
            info!("  attack navigator: {}", paths.attack_navigator.display());
            Ok(())
        }
        "proc" => {
            let sub = args.get(1).map_or("", String::as_str);
            if sub != "scan" {
                return Err(AptirError::usage(
                    "expected: aptir proc scan --case <case>",
                ));
            }
            let case = required_value(&args, "--case")?;
            let vault = CaseVault::open(case)?;
            let count = proc::scan(&vault)?;
            info!("process scan complete: {count} process(es)");
            Ok(())
        }
        "watch" => {
            let case = required_value(&args, "--case")?;
            let vault = CaseVault::open(case)?;
            let paths: Option<Vec<String>> = args.windows(2)
                .filter(|pair| pair[0] == "--paths")
                .map(|pair| pair[1].split(',').map(String::from).collect())
                .next();
            let duration = optional_value(&args, "--duration")
                .and_then(|s| s.parse::<u64>().ok());
            let count = watch::watch_dirs(&vault, paths, duration)?;
            info!("watch complete: {count} event(s)");
            Ok(())
        }
        "config" => {
            let sub = args.get(1).map_or("", String::as_str);
            match sub {
                "show" => {
                    let cfg = config::AptirConfig::load()?;
                    println!("{}", serde_json::to_string_pretty(&cfg).unwrap_or_else(|_| "{}".to_string()));
                    Ok(())
                }
                "init" => {
                    let cfg = config::AptirConfig::default();
                    cfg.save(&PathBuf::from("aptir.toml"))?;
                    info!("config initialized: aptir.toml");
                    Ok(())
                }
                _ => Err(AptirError::usage("expected: aptir config show | aptir config init")),
            }
        }
        "analyze" => handle_analyze(&args[1..]),
        "status" => {
            let case = required_value(&args, "--case")?;
            let vault = CaseVault::open(case)?;
            print_status(&vault);
            Ok(())
        }
        "run" => {
            let case = required_value(&args, "--case")?;
            let vault = CaseVault::open(case)?;
            let llm = skills::llm_client::LlmClient::from_env();
            if llm.is_available() {
                let goal = auto_investigation_goal(&vault);
                let config = agents::ReActConfig::default();
                let yaml_plugins = load_yaml_plugins();
                match agents::run_investigation_with_plugins(&vault, &llm, &goal, &config, &yaml_plugins) {
                    Ok(result) => {
                        info!("agent investigation complete: {} step(s)", result.steps.len());
                        info!("conclusion: {}", result.conclusion);
                        let out_path = vault.normalized_dir().join("agent_investigation.json");
                        std::fs::write(&out_path, serde_json::to_string_pretty(&result).unwrap_or_default())?;
                    }
                    Err(err) => {
                        warn!("LLM investigation failed ({err}); falling back to deterministic pipeline");
                        pipeline::run_unified(&vault, None)?;
                    }
                }
            } else {
                info!("LLM not available, falling back to deterministic pipeline");
                pipeline::run_unified(&vault, None)?;
            }
            Ok(())
        }
        "vt" => {
            let hash = required_value(&args, "--hash")?;
            let report = skills::virustotal::check_hash(hash, 30)?;
            info!("VirusTotal report for {hash}:");
            info!("  meaningful name: {}", report.meaningful_name.as_deref().unwrap_or("unknown"));
            info!("  threat label: {}", report.popular_threat_classification.as_deref().unwrap_or("unknown"));
            info!("  malicious: {} / suspicious: {} / harmless: {} / undetected: {}",
                report.malicious, report.suspicious, report.harmless, report.undetected);
            info!("  total engines: {}", report.total);
            if let Some(ref ts) = report.last_analysis {
                info!("  last analysis: {}", ts);
            }
            Ok(())
        }
        "misp" => {
            let sub = args.get(1).map_or("", String::as_str);
            let client = skills::misp_client::MispClient::from_env()?;
            match sub {
                "search" => {
                    let ioc_type = required_value(&args, "--type")?;
                    let value = required_value(&args, "--value")?;
                    let attrs = client.search_ioc(ioc_type, value)?;
                    info!("MISP search: {} results", attrs.len());
                    for a in &attrs {
                        info!("  [{}] {} = {} (event: {})",
                            a.category, a.attr_type, a.value,
                            a.event_id.as_deref().unwrap_or("?"));
                    }
                    Ok(())
                }
                "push" => {
                    let case = required_value(&args, "--case")?;
                    let vault = CaseVault::open(case)?;
                    let findings = vault.read_findings().unwrap_or_default();
                    if findings.is_empty() {
                        return Err(AptirError::usage("no findings to push; run `aptir run` first"));
                    }
                    let info = format!("APTIR case {} — {} findings", vault.case_id, findings.len());
                    let max_sev = findings.iter().map(|f| f.severity.as_str()).max().unwrap_or("low");
                    let event_id = client.create_event(&info, &findings, max_sev)?;
                    info!("MISP event created: {}", event_id);
                    Ok(())
                }
                _ => Err(AptirError::usage(
                    "expected: aptir misp search --type <hash|ip|domain> --value <val> | aptir misp push --case <case>"
                )),
            }
        }
        "plugin" => {
            let sub = args.get(1).map_or("", String::as_str);
            let plugins_dir = std::path::PathBuf::from("plugins");
            let mut runtime = plugins::PluginRuntime::new(&plugins_dir)?;
            match sub {
                "list" => {
                    let list = runtime.list_plugins();
                    if list.is_empty() {
                        info!("no plugins installed");
                    } else {
                        info!("installed plugins:");
                        for p in &list {
                            info!("  {} v{} ({}) — {}", p.name, p.version,
                                match p.plugin_type { plugins::PluginType::Yaml => "YAML", plugins::PluginType::Wasm => "WASM" },
                                p.description.as_deref().unwrap_or("no description"));
                        }
                    }
                    Ok(())
                }
                "install" => {
                    let path = required_value(&args, "--path")?;
                    let yaml_path = std::path::PathBuf::from(path);
                    if !yaml_path.exists() {
                        return Err(AptirError::usage(format!("plugin file not found: {}", yaml_path.display())));
                    }
                    runtime.register_yaml(&yaml_path)?;
                    info!("plugin installed from: {}", yaml_path.display());
                    Ok(())
                }
                "run" => {
                    let case = required_value(&args, "--case")?;
                    let name = required_value(&args, "--name")?;
                    let vault = CaseVault::open(case)?;
                    let entry = runtime.manifest.find(name)
                        .cloned()
                        .ok_or_else(|| AptirError::usage(format!("plugin '{name}' not found")))?;

                    match entry.plugin_type {
                        plugins::PluginType::Yaml => {
                            let yaml_path = runtime.plugins_dir.join(&entry.path);
                            let plugin = plugins::yaml_plugin::YamlPlugin::load(&yaml_path)?;
                            let result = plugin.run(&vault)?;
                            info!("plugin '{}' finished: {} steps, {} failed, {} findings",
                                result.plugin_name, result.steps_executed, result.steps_failed, result.findings_count);
                            info!("  output: {}", result.output);
                        }
                        plugins::PluginType::Wasm => {
                            let wasm_path = runtime.plugins_dir.join(&entry.path);
                            let input = serde_json::json!({
                                "case_id": vault.case_id,
                                "evidence_count": vault.read_manifest().len(),
                            });
                            let perms = plugins::wasm_host::WasmPermissions::from_strings(
                                &entry.permissions.iter().map(|p| format!("{p:?}").to_lowercase()).collect::<Vec<_>>()
                            );
                            let result = plugins::wasm_host::run_wasm_plugin(
                                &wasm_path,
                                &serde_json::to_string(&input).unwrap_or_default(),
                                &perms, &[],
                            )?;
                            info!("WASM plugin output: {}", result.data);
                        }
                    }
                    Ok(())
                }
                _ => Err(AptirError::usage(
                    "expected: aptir plugin list | aptir plugin install --path <file> | aptir plugin run --case <case> --name <name>"
                )),
            }
        }
        "sandbox" => {
            let sub = args.get(1).map_or("", String::as_str);
            if sub != "submit" {
                return Err(AptirError::usage("expected: aptir sandbox submit --sample <file>"));
            }
            let sample_path = required_value(&args, "--sample")?;
            let file_path = std::path::PathBuf::from(sample_path);
            if !file_path.exists() {
                return Err(AptirError::usage(format!("sample not found: {sample_path}")));
            }
            let bytes = std::fs::read(&file_path)?;
            let file_name = file_path.file_name().and_then(|n| n.to_str()).unwrap_or("unknown");
            let config = skills::sandbox::SandboxConfig::from_env();
            if !config.any_enabled() {
                return Err(AptirError::usage("No sandbox configured. Set APTIR_CAPE_URL/CAPE_API_KEY or APTIR_HA_API_KEY"));
            }
            info!("Submitting {} ({} bytes) to sandbox...", file_name, bytes.len());
            let events = if config.cape_api_key.is_some() {
                let client = skills::sandbox::CapeClient::new(config);
                client.submit_and_wait(file_name, &bytes)?
            } else {
                let client = skills::sandbox::HybridAnalysisClient::new(config);
                client.submit_and_wait(file_name, &bytes)?
            };
            info!("Sandbox analysis complete: {} behavior events", events.len());
            for e in &events {
                info!("  [{:?}] {} (PID {})",
                    e.event_type, e.process.image, e.process.pid);
            }
            Ok(())
        }
        "serve" => {
            let case = required_value(&args, "--case")?;
            let addr = value_or(&args, "--addr", "127.0.0.1:8765");
            let vault = CaseVault::open(case)?;
            web::serve(&vault, addr)
        }
        other => Err(AptirError::usage(format!("unknown command: {other}"))),
    }
}

fn handle_case(args: &[String]) -> Result<()> {
    let sub = args.first().map_or("", String::as_str);
    match sub {
        "new" => {
            let name = required_value(args, "--name")?;
            let root = value_or(args, "--cases-dir", "cases");
            let vault = CaseVault::create(PathBuf::from(root).as_path(), name)?;
            info!("case created: {}", vault.root.display());
            info!("case id: {}", vault.case_id);
            Ok(())
        }
        _ => Err(AptirError::usage("expected: aptir case new --name <name>")),
    }
}

fn handle_analyze(args: &[String]) -> Result<()> {
    let sample_path = required_value(args, "--sample")?;
    let file_path = PathBuf::from(sample_path);
    if !file_path.exists() {
        return Err(AptirError::usage(format!("sample not found: {sample_path}")));
    }

    // Create temporary case
    let tmp_name = format!("analyze-{}", util::now_unix_secs());
    let vault = CaseVault::create(PathBuf::from("cases").as_path(), &tmp_name)?;

    // Read sample
    let bytes = std::fs::read(&file_path)?;
    let file_name = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");

    // Register as evidence
    let record = vault.register_bytes(
        "sample",
        file_name,
        &file_path.display().to_string(),
        &bytes,
    )?;

    info!("[analyze] case: {}", vault.case_id);
    info!(
        "[analyze] registered: {} ({} bytes)",
        record.evidence_id, record.size
    );

    // Agent-driven investigation (requires LLM), fallback to deterministic pipeline
    let llm = skills::llm_client::LlmClient::from_env();
    let agent_result = if llm.is_available() {
        let goal = format!(
            "分析文件 {}，解析其文件结构，提取所有IOC（URL/IP/Hash/Domain），识别漏洞利用链和CVE，映射MITRE ATT&CK技术，构建完整攻击链并生成TTP报告",
            file_name
        );
        info!("[analyze] agent investigation: {goal}");
        let config = agents::ReActConfig::default();
        let yaml_plugins = load_yaml_plugins();
        match agents::run_investigation_with_plugins(&vault, &llm, &goal, &config, &yaml_plugins) {
            Ok(result) => Some(result),
            Err(err) => {
                warn!("[analyze] LLM investigation failed ({err}); falling back to deterministic pipeline");
                None
            }
        }
    } else {
        info!("[analyze] LLM not available, using deterministic pipeline");
        None
    };

    if let Some(result) = agent_result {
        // Print agent investigation summary
        info!("[analyze] agent investigation complete: {} step(s)", result.steps.len());
        println!();
        println!("  === Investigation Conclusion ===");
        println!("  {}", result.conclusion);
        println!();

        if !result.sections.is_empty() {
            println!("  === Sections ===");
            for section in &result.sections {
                println!("  [{}]", section.title);
                for line in section.content.lines().take(5) {
                    println!("    {}", line);
                }
                if section.content.lines().count() > 5 {
                    println!("    ... ({}) more lines", section.content.lines().count() - 5);
                }
            }
            println!();
        }

        // Persist result
        let out_path = vault.normalized_dir().join("agent_investigation.json");
        std::fs::write(&out_path, serde_json::to_string_pretty(&result).unwrap_or_default())?;
        info!("[analyze] result written to: {}", out_path.display());
    } else {
        // Fallback: deterministic pipeline (L1→L5, no LLM)
        let output = pipeline::run_unified(&vault, None)?;

        if let Some((_, parsed)) = output.parsed_samples.first() {
            let type_name = match parsed {
                ParsedSample::Pdf(_) => "PDF",
                ParsedSample::Office(_) => "Office",
                ParsedSample::Pe(_) => "PE",
                ParsedSample::Elf(_) => "ELF",
                ParsedSample::Macho(_) => "Mach-O",
                ParsedSample::Other { .. } => "Other",
            };
            info!("[analyze] detected file type: {type_name}");
        }

        let exploit_findings: Vec<_> = output
            .findings
            .iter()
            .filter(|f| f.finding_id.starts_with("FIND-EXP"))
            .collect();
        if !exploit_findings.is_empty() {
            info!("[analyze] {} exploit chain match(es):", exploit_findings.len());
            for f in &exploit_findings {
                println!();
                println!("  [{}] {}", f.severity.to_uppercase(), f.title);
                println!("    Technique: {} | Tactic: {}", f.technique, f.attack_stage);
            }
        }
        if let Some(ref report) = output.ttp_report {
            info!("[analyze] TTP report: sophistication={}, threat_level={}", report.sophistication, report.threat_level);
        }
    }

    // Generate reports (works with both agent and pipeline output)
    if let Ok(paths) = report::generate(&vault) {
        info!("[analyze] report: {}", paths.html.display());
        info!("[analyze] navigator: {}", paths.attack_navigator.display());
    }

    println!();
    info!("[analyze] case saved: {}", vault.root.display());
    info!("[analyze] to view full report: aptir report generate --case {}", vault.case_id);

    Ok(())
}

fn load_yaml_plugins() -> Vec<YamlPlugin> {
    plugins::PluginRuntime::new(&std::path::PathBuf::from("plugins"))
        .map(|runtime| {
            runtime.manifest.plugins.iter()
                .filter(|p| p.plugin_type == plugins::PluginType::Yaml)
                .filter_map(|p| {
                    let path = runtime.plugins_dir.join(&p.path);
                    YamlPlugin::load(&path).ok()
                })
                .collect()
        })
        .unwrap_or_default()
}

fn auto_investigation_goal(vault: &CaseVault) -> String {
    let manifest = vault.read_manifest();
    let types: Vec<_> = manifest
        .iter()
        .map(|r| r.evidence_type.clone())
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();
    let type_list = types.join(", ");
    format!(
        "分析本案{count}件证据（类型: {types}），解析所有文件结构，提取IOC（URL/IP/Hash/Domain），\
         识别漏洞利用链和CVE，映射MITRE ATT&CK技术，构建完整攻击链并生成TTP报告",
        count = manifest.len(),
        types = type_list,
    )
}

fn print_status(vault: &CaseVault) {
    let evidence = vault.read_manifest();
    let findings = vault.read_findings().unwrap_or_default();
    println!("case id: {}", vault.case_id);
    println!("case root: {}", vault.root.display());
    println!("evidence records: {}", evidence.len());
    println!("findings: {}", findings.len());
    println!("reports: {}", vault.reports_dir().display());
}

fn required_value<'a>(args: &'a [String], flag: &str) -> Result<&'a str> {
    args.windows(2)
        .find_map(|pair| (pair[0] == flag).then_some(pair[1].as_str()))
        .ok_or_else(|| AptirError::usage(format!("missing required flag {flag}")))
}

fn value_or<'a>(args: &'a [String], flag: &str, default: &'a str) -> &'a str {
    args.windows(2)
        .find_map(|pair| (pair[0] == flag).then_some(pair[1].as_str()))
        .unwrap_or(default)
}

fn optional_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find_map(|pair| (pair[0] == flag).then_some(pair[1].as_str()))
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|arg| arg == flag)
}

fn print_usage() {
    println!(
        r"APTIR - APT-grade LLM-native DFIR and attribution workbench

Usage:
  aptir case new --name <name> [--cases-dir cases]
  aptir run --case <case>              (Agent-driven, auto-goal; falls back to deterministic if no LLM)
  aptir analyze --sample <file>        (Agent-driven single-sample analysis)
  aptir agent investigate --case <case> --goal <text>  (custom goal)
  aptir agent tools                    (list 16 agent tools)
  aptir collect --case <case> [--profile quick|full]
  aptir hunt run --case <case>
  aptir investigate --case <case>      (legacy offline investigator)
  aptir report generate --case <case>
  aptir timeline build --case <case>
  aptir proc scan --case <case>
  aptir watch --case <case> [--paths <dir1,dir2>] [--duration <secs>]
  aptir tools list
  aptir tools plan --case <case>
  aptir vt --hash <sha256>              (VirusTotal hash lookup)
  aptir misp search --type <type> --value <val>  (MISP IOC search)
  aptir misp push --case <case>          (Push findings to MISP)
  aptir sandbox submit --sample <file>   (Submit to CAPE/HA sandbox)
  aptir serve --case <case> [--addr 127.0.0.1:8765]
  aptir status --case <case>
  aptir lab export --case <case> [--out <zip>] [--password <pw>]
  aptir lab verify --zip <zip>
  aptir config show
  aptir config init

LLM:
  Required for Agent-driven investigation. Set APTIR_LLM_PROVIDER / APTIR_LLM_URL
  / APTIR_LLM_MODEL, or APTIR_LLM_CMD for a custom wrapper. Without LLM, APTIR
  falls back to deterministic pipeline (L1-L4, no AI reasoning).
"
    );
}
