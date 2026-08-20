use std::fs;
use std::path::Path;

use crate::core::AptirError;
use log::warn;

#[derive(Clone, Debug)]
pub struct YaraMatch {
    pub rule_name: String,
    pub namespace: String,
    #[allow(dead_code)]
    pub tags: Vec<String>,
    #[allow(dead_code)]
    pub strings: Vec<String>,
}

/// Scan a file using YARA-X (full YARA engine, pure Rust).
pub fn scan_file(rules_dir: &Path, target: &Path) -> Result<Vec<YaraMatch>, AptirError> {
    if !rules_dir.exists() || !rules_dir.is_dir() {
        return Ok(Vec::new());
    }

    let mut compiler = yara_x::Compiler::new();

    let mut rule_files: Vec<_> = fs::read_dir(rules_dir)?
        .filter_map(Result::ok)
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.ends_with(".yar") || name.ends_with(".yara")
        })
        .collect();

    rule_files.sort_by_key(std::fs::DirEntry::file_name);

    for entry in &rule_files {
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("default");
        let source = fs::read_to_string(&path)?;
        compiler.new_namespace(name);
        if let Err(e) = compiler.add_source(source.as_str()) {
            // Log compilation error but continue with other rules
            warn!("    YARA compile warning in {}: {}", path.display(), e);
        }
    }

    if compiler.errors().len() == rule_files.len() && !rule_files.is_empty() {
        return Err(AptirError::Command(
            "all YARA rules failed to compile".to_string(),
        ));
    }

    let rules = compiler.build();
    let mut scanner = yara_x::Scanner::new(&rules);
    let results = scanner
        .scan_file(target)
        .map_err(|e| AptirError::Command(format!("YARA scan failed: {e}")))?;

    let mut matches = Vec::new();
    for rule in results.matching_rules() {
        let rule_name = rule.identifier().to_string();
        let tags: Vec<String> = rule.tags().map(|t| t.identifier().to_string()).collect();
        let strings: Vec<String> = rule
            .patterns()
            .map(|p| p.identifier().to_string())
            .collect();
        matches.push(YaraMatch {
            rule_name,
            namespace: "yara-x".to_string(),
            tags,
            strings,
        });
    }

    Ok(matches)
}
