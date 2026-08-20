use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::core::AptirError;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AptirConfig {
    #[serde(default)]
    pub cases_dir: String,
    #[serde(default)]
    pub rules_dir: String,
    #[serde(default)]
    pub output_format: String,
    #[serde(default)]
    pub scan_depth: ScanDepth,
    #[serde(default)]
    pub pipeline: PipelineConfig,
    #[serde(default)]
    pub report: ReportConfig,
    #[serde(default)]
    pub hunting: HuntingConfig,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanDepth {
    #[serde(default = "default_max_file_size_mb")]
    pub max_file_size_mb: u64,
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
    #[serde(default = "default_follow_symlinks")]
    pub follow_symlinks: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PipelineConfig {
    #[serde(default = "default_true")]
    pub strict: bool,
    #[serde(default = "default_pipeline_mode")]
    pub default_mode: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReportConfig {
    #[serde(default = "default_true")]
    pub generate_html: bool,
    #[serde(default = "default_true")]
    pub generate_markdown: bool,
    #[serde(default)]
    pub watermark_text: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HuntingConfig {
    #[serde(default = "default_true")]
    pub yara_enabled: bool,
    #[serde(default = "default_true")]
    pub proc_enabled: bool,
    #[serde(default = "default_true")]
    pub fsdeep_enabled: bool,
    #[serde(default)]
    pub yara_rules_dir: Option<String>,
    #[serde(default)]
    pub hunt_rules_file: Option<String>,
}

const fn default_max_file_size_mb() -> u64 { 10 }
const fn default_max_depth() -> usize { 20 }
const fn default_follow_symlinks() -> bool { false }
const fn default_true() -> bool { true }
fn default_pipeline_mode() -> String { "full".to_string() }

impl Default for AptirConfig {
    fn default() -> Self {
        Self {
            cases_dir: "cases".to_string(),
            rules_dir: "rules".to_string(),
            output_format: "jsonl".to_string(),
            scan_depth: ScanDepth::default(),
            pipeline: PipelineConfig::default(),
            report: ReportConfig::default(),
            hunting: HuntingConfig::default(),
        }
    }
}

impl Default for ScanDepth {
    fn default() -> Self {
        Self {
            max_file_size_mb: default_max_file_size_mb(),
            max_depth: default_max_depth(),
            follow_symlinks: default_follow_symlinks(),
        }
    }
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            strict: default_true(),
            default_mode: default_pipeline_mode(),
        }
    }
}

impl Default for ReportConfig {
    fn default() -> Self {
        Self {
            generate_html: default_true(),
            generate_markdown: default_true(),
            watermark_text: None,
        }
    }
}

impl Default for HuntingConfig {
    fn default() -> Self {
        Self {
            yara_enabled: default_true(),
            proc_enabled: default_true(),
            fsdeep_enabled: default_true(),
            yara_rules_dir: None,
            hunt_rules_file: None,
        }
    }
}

impl AptirConfig {
    pub fn load() -> Result<Self, AptirError> {
        let paths = [
            PathBuf::from("aptir.toml"),
            PathBuf::from(".aptir.toml"),
            dirs::config_dir().map_or_else(|| PathBuf::from("nul"), |d| d.join("aptir").join("config.toml")),
        ];
        for path in &paths {
            if path.exists() {
                let text = fs::read_to_string(path)?;
                let config: AptirConfig = toml::from_str(&text)
                    .map_err(|e| AptirError::Parse(format!("config parse error in {}: {}", path.display(), e)))?;
                return Ok(config);
            }
        }
        Ok(Self::default())
    }

    pub fn save(&self, path: &PathBuf) -> Result<(), AptirError> {
        let text = toml::to_string_pretty(self)
            .map_err(|e| AptirError::Parse(format!("config serialize error: {e}")))?;
        fs::write(path, text)?;
        Ok(())
    }
}
