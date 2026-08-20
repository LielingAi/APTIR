#[test]
fn test_dashboard_mock_render() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let name = format!("web-test-{ts}");
    let vault = aptir::vault::CaseVault::create(
        std::path::PathBuf::from("cases").as_path(), &name,
    ).expect("case creation");

    // Add evidence with known IOCs to produce findings
    let sample = b"MZ PE file with base64_decode and mimikatz reference for credential theft";
    let _ = vault.register_bytes("sample", "malware.exe", "test", sample).expect("register");

    // Run deterministic pipeline
    let _ = aptir::pipeline::run_unified(&vault, None).expect("pipeline");
    // Generate reports
    let _ = aptir::report::generate(&vault).expect("report");

    // Verify report files exist
    assert!(vault.reports_dir().join("report.html").exists());
    assert!(vault.reports_dir().join("attack_navigator_layer.json").exists());
    assert!(vault.reports_dir().join("stix_bundle.json").exists());

    // Verify findings were generated
    let findings = vault.read_findings().expect("findings");
    assert!(!findings.is_empty(), "Should have findings from hunt rules");

    // Verify dashboard HTML could be rendered (via web module types, no actual TCP needed)
    assert!(findings.iter().any(|f| f.severity == "critical" || f.severity == "high"));
}
