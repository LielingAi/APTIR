use std::path::PathBuf;

use aptir::vault::CaseVault;

/// Full pipeline integration test: create case → register sample → analyze → verify output
#[test]
fn test_full_deterministic_pipeline() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let name = format!("integ-test-{ts}");
    let vault = CaseVault::create(PathBuf::from("cases").as_path(), &name)
        .expect("case creation");

    // Register a test sample
    let sample = b"MZ\x90\x00This is a fake PE file with https://evil.com/c2 and mimikatz reference";
    let record = vault
        .register_bytes("sample", "fake_test.exe", "test", sample)
        .expect("register bytes");

    assert_eq!(record.evidence_id, "EVID-000001");

    // Run deterministic pipeline (no LLM)
    let output = aptir::pipeline::run_unified(&vault, None)
        .expect("pipeline run");

    // Verify evidence was parsed
    assert_eq!(output.evidence.len(), 1);
    // Verify findings were generated (mimikatz → credential theft → FIND-000002)
    assert!(
        output.findings.iter().any(|f| f.title.contains("Mimikatz") || f.title.contains("Credential") || f.title.contains("credential")),
        "Expected credential theft finding, got: {:?}",
        output.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );

    // Verify correlations were generated
    assert!(!output.correlations.is_empty(), "Expected correlations");

    // Verify normalized output files exist
    let findings_path = vault.normalized_dir().join("findings.jsonl");
    assert!(findings_path.exists(), "findings.jsonl should exist");

    let corr_path = vault.normalized_dir().join("correlations.jsonl");
    assert!(corr_path.exists(), "correlations.jsonl should exist");

    // Verify STIX bundle was generated
    let stix_path = vault.reports_dir().join("stix_bundle.json");
    assert!(stix_path.exists(), "stix_bundle.json should exist");
}

/// Test that the full analyze flow works (no LLM)
#[test]
fn test_analyze_creates_case_and_findings() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let name = format!("integ-analyze-{ts}");
    let vault = CaseVault::create(PathBuf::from("cases").as_path(), &name)
        .expect("case creation");

    // Minimal PE-like sample with suspicious strings
    let sample = b"MZ\x00\x00PE\x00\x00base64_decode encoded payload\npowershell -enc QwBvAG0AbQBhAG4AZAA=";
    let _record = vault
        .register_bytes("sample", "fake_webshell.exe", "test", sample)
        .expect("register bytes");

    let output = aptir::pipeline::run_unified(&vault, None)
        .expect("pipeline run");

    // Should detect base64 powershell patterns
    let has_suspicious = output.findings.iter().any(|f| {
        f.title.to_lowercase().contains("webshell")
            || f.title.to_lowercase().contains("powershell")
            || f.title.to_lowercase().contains("base64")
    });

    assert!(has_suspicious, "Expected suspicious finding in sample with base64 powershell");

    let manifest = vault.read_manifest();
    assert_eq!(manifest.len(), 1);
}

/// Test hunt rules load and execute correctly
#[test]
fn test_hunt_rules_basic() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let name = format!("integ-hunt-{ts}");
    let vault = CaseVault::create(PathBuf::from("cases").as_path(), &name)
        .expect("case creation");

    // Sample containing a known hunt keyword
    let sample = b"This file references mimikatz.exe for credential dumping";
    let _record = vault
        .register_bytes("sample", "report.txt", "test", sample)
        .expect("register bytes");

    let count = aptir::hunt::run(&vault).expect("hunt run");
    assert!(count > 0, "Hunt should find at least 1 match for mimikatz keyword");

    let findings = vault.read_findings().expect("read findings");
    assert!(!findings.is_empty());
}

/// Test reporting pipeline
#[test]
fn test_report_generation() {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let name = format!("integ-report-{ts}");
    let vault = CaseVault::create(PathBuf::from("cases").as_path(), &name)
        .expect("case creation");

    // Add evidence with keywords that trigger hunting rules
    let sample = b"MZ fake PE with https://c2.example.com callback and base64_decode obfuscation";
    let _record = vault.register_bytes("sample", "c2.exe", "test", sample).expect("register");
    aptir::pipeline::run_unified(&vault, None).expect("pipeline");

    // Generate reports
    let paths = aptir::report::generate(&vault).expect("report generate");

    assert!(paths.markdown.exists(), "markdown report should exist");
    assert!(paths.html.exists(), "html report should exist");
    assert!(paths.attack_navigator.exists(), "ATT&CK navigator should exist");

    // Verify report content
    let md = std::fs::read_to_string(&paths.markdown).unwrap();
    assert!(md.contains("EVID-000001"), "report should reference evidence");

    // Verify Sigma rules file exists (may be empty if no findings)
    let sigma_path = vault.reports_dir().join("sigma_rules.yml");
    assert!(sigma_path.exists(), "sigma_rules.yml should exist");
    let sigma = std::fs::read_to_string(&sigma_path).unwrap();
    // If findings were generated, there should be Sigma content
    if !sigma.is_empty() {
        assert!(sigma.contains("title:"), "sigma rules should have content");
        assert!(sigma.contains("aptir"), "sigma rules should reference aptir");
    }
}
