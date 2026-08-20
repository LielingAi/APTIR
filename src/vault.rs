use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::core::{
    AptirError, CaseInfo, CorrelationRecord, EvidenceRecord, Finding, ToolCall,
};
use crate::sha256::sha256_hex;
use crate::util::{now_unix_secs, sanitize_name};

pub struct CaseVault {
    pub case_id: String,
    pub root: PathBuf,
}

impl CaseVault {
    pub fn create(cases_root: &std::path::Path, name: &str) -> Result<Self, AptirError> {
        fs::create_dir_all(cases_root)?;
        let safe_name = sanitize_name(name);
        let case_id = format!("case-{}-{}", now_unix_secs(), safe_name);
        let root = cases_root.join(&case_id);
        if root.exists() {
            return Err(AptirError::InvalidCase(format!(
                "case already exists: {}",
                root.display()
            )));
        }

        for dir in [
            "evidence/raw",
            "evidence/logs",
            "evidence/files",
            "evidence/samples",
            "evidence/pcaps",
            "evidence/memory",
            "normalized",
            "db",
            "llm",
            "reports",
        ] {
            fs::create_dir_all(root.join(dir))?;
        }

        let info = CaseInfo {
            case_id: case_id.clone(),
            name: name.to_string(),
            created_at: now_unix_secs(),
            root: root.clone(),
        };
        fs::write(root.join("case.json"), info.to_json())?;
        fs::write(root.join("manifest.jsonl"), "")?;
        fs::write(
            root.join("manifest.json"),
            format!(
                "{{\n  \"case_id\": \"{}\",\n  \"created_at\": {},\n  \"records\": \"manifest.jsonl\"\n}}\n",
                case_id,
                now_unix_secs()
            ),
        )?;

        Ok(Self { case_id, root })
    }

    pub fn open(case_ref: &str) -> Result<Self, AptirError> {
        // Prevent path traversal: reject '..' and path separators.
        if case_ref.contains("..") || case_ref.contains('/') || case_ref.contains('\\') {
            return Err(AptirError::InvalidCase(
                "case_ref contains invalid path characters".into(),
            ));
        }
        let root = PathBuf::from("cases").join(case_ref);
        let case_json = root.join("case.json");
        if !case_json.exists() {
            return Err(AptirError::InvalidCase(format!(
                "case not found: {}",
                root.display()
            )));
        }
        let text = fs::read_to_string(&case_json)?;
        let info = CaseInfo::from_json(&text, root.clone())?;
        Ok(Self {
            case_id: info.case_id,
            root,
        })
    }

    pub fn register_bytes(
        &self,
        evidence_type: &str,
        title: &str,
        source: &str,
        bytes: &[u8],
    ) -> Result<EvidenceRecord, AptirError> {
        let next = self.next_evidence_number();
        let evidence_id = format!("EVID-{next:06}");
        let filename = format!("{}_{}.txt", evidence_id, sanitize_name(title));
        let relative = PathBuf::from("evidence").join("raw").join(filename);
        let absolute = self.root.join(&relative);
        fs::write(&absolute, bytes)?;
        let record = EvidenceRecord::new(
            evidence_id,
            evidence_type,
            title,
            source,
            relative.to_string_lossy(),
            sha256_hex(bytes),
            bytes.len() as u64,
            None,
        );
        self.append_manifest(&record)?;
        Ok(record)
    }

    #[allow(dead_code)]
    pub fn register_existing_file(
        &self,
        evidence_type: &str,
        title: &str,
        source: &str,
        file_path: &Path,
    ) -> Result<EvidenceRecord, AptirError> {
        let mut file = File::open(file_path)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let next = self.next_evidence_number();
        let evidence_id = format!("EVID-{next:06}");
        let filename = format!(
            "{}_{}",
            evidence_id,
            file_path
                .file_name()
                .and_then(|name| name.to_str()).map_or_else(|| sanitize_name(title), sanitize_name)
        );
        let relative = PathBuf::from("evidence").join("files").join(filename);
        fs::write(self.root.join(&relative), &bytes)?;
        let record = EvidenceRecord::new(
            evidence_id,
            evidence_type,
            title,
            source,
            relative.to_string_lossy(),
            sha256_hex(&bytes),
            bytes.len() as u64,
            None,
        );
        self.append_manifest(&record)?;
        Ok(record)
    }

    pub fn read_manifest(&self) -> Vec<EvidenceRecord> {
        let path = self.root.join("manifest.jsonl");
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                log::warn!("failed to read manifest: {e}");
                return Vec::new();
            }
        };
        text.lines().filter_map(EvidenceRecord::from_json_line).collect()
    }

    pub fn write_findings(&self, findings: &[Finding]) -> Result<(), AptirError> {
        let mut text = String::new();
        for finding in findings {
            text.push_str(&finding.to_json_line());
            text.push('\n');
        }
        atomic_write(&self.normalized_dir().join("findings.jsonl"), &text)?;
        Ok(())
    }

    pub fn read_findings(&self) -> Result<Vec<Finding>, AptirError> {
        let text = fs::read_to_string(self.normalized_dir().join("findings.jsonl"))?;
        Ok(text.lines().filter_map(Finding::from_json_line).collect())
    }



    pub fn write_tool_calls(&self, calls: &[ToolCall]) -> Result<(), AptirError> {
        fs::create_dir_all(self.llm_dir())?;
        let mut text = String::new();
        for call in calls {
            text.push_str(&call.to_json_line());
            text.push('\n');
        }
        atomic_write(&self.llm_dir().join("tool_calls.jsonl"), &text)?;
        Ok(())
    }

    pub fn read_tool_calls(&self) -> Result<Vec<ToolCall>, AptirError> {
        let text = fs::read_to_string(self.llm_dir().join("tool_calls.jsonl"))?;
        Ok(text.lines().filter_map(ToolCall::from_json_line).collect())
    }



    pub fn write_correlations(&self, correlations: &[CorrelationRecord]) -> Result<(), AptirError> {
        let mut text = String::new();
        for corr in correlations {
            text.push_str(&corr.to_json_line());
            text.push('\n');
        }
        atomic_write(&self.normalized_dir().join("correlations.jsonl"), &text)?;
        Ok(())
    }

    pub fn append_correlation(&self, record: &CorrelationRecord) -> Result<(), AptirError> {
        let path = self.normalized_dir().join("correlations.jsonl");
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        writeln!(file, "{}", record.to_json_line())?;
        file.sync_all()?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn read_correlations(&self) -> Result<Vec<CorrelationRecord>, AptirError> {
        let path = self.normalized_dir().join("correlations.jsonl");
        if !path.exists() {
            return Ok(Vec::new());
        }
        let text = fs::read_to_string(path)?;
        Ok(text
            .lines()
            .filter_map(CorrelationRecord::from_json_line)
            .collect())
    }

    pub fn normalized_dir(&self) -> PathBuf {
        self.root.join("normalized")
    }

    pub fn reports_dir(&self) -> PathBuf {
        self.root.join("reports")
    }

    pub fn llm_dir(&self) -> PathBuf {
        self.root.join("llm")
    }

    pub fn absolute_evidence_path(&self, record: &EvidenceRecord) -> PathBuf {
        let path = self.root.join(&record.storage_path);
        // Defensive check: if the resolved path escapes the vault root,
        // return a blocked path to prevent arbitrary file access.
        let resolved = path.canonicalize().unwrap_or_else(|_| path.clone());
        let root_resolved = self.root.canonicalize().unwrap_or_else(|_| self.root.clone());
        if !resolved.starts_with(&root_resolved) {
            log::warn!("evidence path escapes vault: {}", path.display());
            return self.root.join("normalized").join("blocked");
        }
        path
    }

    fn append_manifest(&self, record: &EvidenceRecord) -> Result<(), AptirError> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.root.join("manifest.jsonl"))?;
        writeln!(file, "{}", record.to_json_line())?;
        file.sync_all()?;
        Ok(())
    }

    fn next_evidence_number(&self) -> usize {
        let mut max_num = 0usize;
        for record in self.read_manifest() {
            if let Some(num_str) = record.evidence_id.strip_prefix("EVID-") {
                if let Ok(num) = num_str.parse::<usize>() {
                    if num > max_num {
                        max_num = num;
                    }
                }
            }
        }
        max_num + 1
    }
}

fn atomic_write(path: &Path, content: &str) -> Result<(), AptirError> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, content)?;
    fs::rename(&tmp, path)?;
    Ok(())
}
