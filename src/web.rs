use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::core::AptirError;
use crate::vault::CaseVault;
use log::info;

pub fn serve(vault: &CaseVault, addr: &str) -> Result<(), AptirError> {
    // Ensure report exists
    if !vault.reports_dir().join("report.html").exists() {
        crate::report::generate(vault)?;
    }

    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    info!("APTIR Dashboard → http://{addr}");
    info!("Press Ctrl+C to stop.");

    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    let _ = ctrlc::set_handler(move || {
        r.store(false, Ordering::SeqCst);
    });

    while running.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let request = String::from_utf8_lossy(&buf);
                let (status, content_type, body) = route(vault, &request);
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(AptirError::Io(e)),
        }
    }

    info!("Server stopped.");
    Ok(())
}

fn route(vault: &CaseVault, request: &str) -> (&'static str, &'static str, String) {
    let first_line = request.lines().next().unwrap_or("GET / HTTP/1.1");
    let path = first_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/");

    match path {
        "/" | "/index" => ("200 OK", "text/html", render_dashboard(vault)),
        "/api/case" => ("200 OK", "application/json", render_case_json(vault)),
        "/api/findings" => ("200 OK", "application/json", render_findings_json(vault)),
        "/api/correlations" => ("200 OK", "application/json", render_correlations_json(vault)),
        "/api/evidence" => ("200 OK", "application/json", render_evidence_json(vault)),
        _ => render_static_or_404(path, vault),
    }
}

fn render_dashboard(vault: &CaseVault) -> String {
    let evidence = vault.read_manifest();
    let findings = vault.read_findings().unwrap_or_default();
    let correlations = vault.read_correlations().unwrap_or_default();
    let case_dir = vault.root.display().to_string();

    let finding_rows: String = findings.iter().map(|f| {
        let severity_color = match f.severity.as_str() {
            "critical" => "#dc3545",
            "high" => "#fd7e14",
            "medium" => "#ffc107",
            _ => "#6c757d",
        };
        format!(
            r#"<tr>
                <td><span class="badge" style="background:{color}">{sev}</span></td>
                <td>{title}</td>
                <td><code>{tech}</code></td>
                <td>{stage}</td>
                <td><span class="confidence">{conf}</span></td>
            </tr>"#,
            color = severity_color,
            sev = f.severity.to_uppercase(),
            title = crate::util::html_escape(&f.title),
            tech = crate::util::html_escape(&f.technique),
            stage = crate::util::html_escape(&f.attack_stage),
            conf = crate::util::html_escape(&f.confidence),
        )
    }).collect();

    let corr_rows: String = correlations.iter().map(|c| {
        format!(
            r#"<tr>
                <td><code>{ctype}</code></td>
                <td>{desc}</td>
                <td>{conf}</td>
            </tr>"#,
            ctype = crate::util::html_escape(&c.correlation_type),
            desc = crate::util::html_escape(&c.description),
            conf = crate::util::html_escape(&c.confidence),
        )
    }).collect();

    let evi_rows: String = evidence.iter().map(|e| {
        let size_kb = e.size / 1024;
        format!(
            r#"<tr>
                <td><code>{id}</code></td>
                <td>{title}</td>
                <td>{etype}</td>
                <td>{size} KB</td>
                <td><code class="hash">{hash}</code></td>
            </tr>"#,
            id = crate::util::html_escape(&e.evidence_id),
            title = crate::util::html_escape(&e.title),
            etype = crate::util::html_escape(&e.evidence_type),
            size = size_kb,
            hash = &e.sha256[..e.sha256.len().min(16)],
        )
    }).collect();

    format!(r##"<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>APTIR — {case_id}</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0d1117; color: #c9d1d9; line-height: 1.6; }}
header {{ background: #161b22; border-bottom: 1px solid #30363d; padding: 16px 24px; display: flex; justify-content: space-between; align-items: center; }}
header h1 {{ font-size: 1.25rem; color: #58a6ff; }}
header .case-id {{ font-size: 0.85rem; color: #8b949e; }}
.container {{ max-width: 1200px; margin: 0 auto; padding: 24px; }}
.card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 20px; margin-bottom: 20px; }}
.card h2 {{ font-size: 1rem; color: #58a6ff; margin-bottom: 12px; padding-bottom: 8px; border-bottom: 1px solid #21262d; }}
.stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 20px; }}
.stat {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; text-align: center; }}
.stat .num {{ font-size: 2rem; font-weight: 700; color: #58a6ff; }}
.stat .label {{ font-size: 0.75rem; color: #8b949e; text-transform: uppercase; }}
table {{ width: 100%; border-collapse: collapse; font-size: 0.85rem; }}
th {{ text-align: left; padding: 8px 12px; border-bottom: 2px solid #30363d; color: #8b949e; font-weight: 600; text-transform: uppercase; font-size: 0.7rem; }}
td {{ padding: 8px 12px; border-bottom: 1px solid #21262d; }}
tr:hover {{ background: #1c2128; }}
.badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.7rem; font-weight: 700; color: #fff; }}
.confidence {{ color: #8b949e; font-style: italic; }}
code {{ font-family: 'SF Mono', 'Fira Code', monospace; font-size: 0.8rem; color: #d2a8ff; }}
.hash {{ color: #7ee787; }}
footer {{ text-align: center; padding: 16px; color: #484f58; font-size: 0.75rem; }}
.nav {{ display: flex; gap: 8px; flex-wrap: wrap; }}
.nav a {{ color: #8b949e; text-decoration: none; padding: 4px 12px; border-radius: 4px; font-size: 0.8rem; }}
.nav a:hover, .nav a.active {{ background: #21262d; color: #c9d1d9; }}
.print-btn {{ background: #238636; color: #fff !important; font-weight: 600; }}
.print-btn:hover {{ background: #2ea043 !important; }}
@media print {{
    header, footer, .nav, .stat:last-child {{ display: none; }}
    body {{ background: #fff; color: #000; }}
    .card {{ background: #fff; border: 1px solid #ddd; break-inside: avoid; }}
    .card h2 {{ color: #1a56db; border-bottom-color: #ddd; }}
    .badge {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
    code {{ color: #5c1c8a; }}
    .hash {{ color: #1b6e3a; }}
    table {{ font-size: 0.75rem; }}
    th {{ border-bottom-color: #999; }}
}}
</style>
</head>
<body>
<header>
    <div>
        <h1>🔍 APTIR Case Dashboard</h1>
        <span class="case-id">Case: {case_id}</span>
    </div>
    <div class="nav">
        <a href="/" class="active">Dashboard</a>
        <a href="/report.html">Full Report</a>
        <a href="/attack_navigator.json" target="_blank">ATT&CK</a>
        <a href="/sigma_rules.yml" target="_blank">Sigma</a>
        <a href="/stix_bundle.json" target="_blank">STIX</a>
        <a href="javascript:window.print()" class="print-btn" title="Save as PDF">🖨 Print / PDF</a>
    </div>
</header>
<div class="container">
    <div class="stats">
        <div class="stat"><div class="num">{evi_count}</div><div class="label">Evidence</div></div>
        <div class="stat"><div class="num">{find_count}</div><div class="label">Findings</div></div>
        <div class="stat"><div class="num">{corr_count}</div><div class="label">Correlations</div></div>
        <div class="stat"><div class="num">{case_dir}</div><div class="label">Case Dir</div></div>
    </div>

    <div class="card">
        <h2>⚠️ Findings</h2>
        <table>
            <thead><tr><th>Severity</th><th>Title</th><th>Technique</th><th>Stage</th><th>Confidence</th></tr></thead>
            <tbody>{finding_rows}</tbody>
        </table>
    </div>

    <div class="card">
        <h2>🔗 Correlations</h2>
        <table>
            <thead><tr><th>Type</th><th>Description</th><th>Confidence</th></tr></thead>
            <tbody>{corr_rows}</tbody>
        </table>
    </div>

    <div class="card">
        <h2>📁 Evidence Registry</h2>
        <table>
            <thead><tr><th>ID</th><th>Title</th><th>Type</th><th>Size</th><th>SHA-256</th></tr></thead>
            <tbody>{evi_rows}</tbody>
        </table>
    </div>
</div>
<footer>APTIR v0.2 · {case_id} · {timestamp}</footer>
</body>
</html>"##,
        case_id = crate::util::html_escape(&vault.case_id),
        evi_count = evidence.len(),
        find_count = findings.len(),
        corr_count = correlations.len(),
        case_dir = crate::util::html_escape(&case_dir),
        finding_rows = finding_rows,
        corr_rows = corr_rows,
        evi_rows = evi_rows,
        timestamp = crate::util::now_unix_secs(),
    )
}

fn render_case_json(vault: &CaseVault) -> String {
    let evidence = vault.read_manifest();
    let findings = vault.read_findings().unwrap_or_default();
    let json = serde_json::json!({
        "case_id": vault.case_id,
        "evidence_count": evidence.len(),
        "findings_count": findings.len(),
        "findings": findings,
    });
    serde_json::to_string_pretty(&json).unwrap_or_else(|_| "{}".to_string())
}

fn render_findings_json(vault: &CaseVault) -> String {
    let findings = vault.read_findings().unwrap_or_default();
    serde_json::to_string_pretty(&findings).unwrap_or_else(|_| "[]".to_string())
}

fn render_correlations_json(vault: &CaseVault) -> String {
    let corrs = vault.read_correlations().unwrap_or_default();
    serde_json::to_string_pretty(&corrs).unwrap_or_else(|_| "[]".to_string())
}

fn render_evidence_json(vault: &CaseVault) -> String {
    let evi = vault.read_manifest();
    serde_json::to_string_pretty(&evi).unwrap_or_else(|_| "[]".to_string())
}

fn render_static_or_404(path: &str, vault: &CaseVault) -> (&'static str, &'static str, String) {
    // Strip leading / and prevent path traversal
    let safe = path.trim_start_matches('/');
    if safe.contains("..") || safe.contains('\\') {
        return ("403 Forbidden", "text/plain", "Forbidden".to_string());
    }

    let file_path = vault.reports_dir().join(safe);
    if file_path.exists() && file_path.is_file() {
        match fs::read_to_string(&file_path) {
            Ok(content) => {
                let ct = if safe.ends_with(".html") { "text/html" }
                    else if safe.ends_with(".json") { "application/json" }
                    else if safe.ends_with(".md") { "text/markdown" }
                    else { "text/plain" };
                ("200 OK", ct, content)
            }
            Err(_) => ("500 Internal Server Error", "text/plain", "Read error".to_string()),
        }
    } else {
        ("404 Not Found", "text/html", r#"<html><body style="background:#0d1117;color:#c9d1d9;font-family:sans-serif;padding:48px;text-align:center"><h1>404</h1><p>Not Found</p><a href="/" style="color:#58a6ff">← Dashboard</a></body></html>"#.to_string())
    }
}
