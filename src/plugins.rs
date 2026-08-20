/// Plugin system for extending APTIR with YAML workflows or WASM modules.
pub mod wasm_host;
pub mod yaml_plugin;

use std::path::{Path, PathBuf};
use std::fs;

use serde::{Deserialize, Serialize};

use crate::core::AptirError;

/// Plugin type
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum PluginType {
    Yaml,
    Wasm,
}

/// Permission required by a plugin
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginPermission {
    ReadFile,
    WriteFile,
    Network,
    ExecuteTool,
}

/// Single plugin entry in the manifest
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PluginEntry {
    pub name: String,
    pub version: String,
    #[serde(rename = "type")]
    pub plugin_type: PluginType,
    pub path: String,
    pub description: Option<String>,
    #[serde(default)]
    pub permissions: Vec<PluginPermission>,
}

/// plugins/manifest.yml
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PluginManifest {
    pub plugins: Vec<PluginEntry>,
}

impl PluginManifest {
    pub fn load(plugins_dir: &Path) -> Result<Self, AptirError> {
        let path = plugins_dir.join("manifest.yml");
        if !path.exists() {
            return Ok(Self { plugins: Vec::new() });
        }
        let text = fs::read_to_string(&path)?;
        let manifest: Self = serde_yaml::from_str(&text)
            .map_err(|e| AptirError::Parse(format!("invalid plugin manifest: {e}")))?;
        Ok(manifest)
    }

    pub fn find(&self, name: &str) -> Option<&PluginEntry> {
        self.plugins.iter().find(|p| p.name == name)
    }
}

/// Plugin runtime state
pub struct PluginRuntime {
    pub plugins_dir: PathBuf,
    pub manifest: PluginManifest,
}

impl PluginRuntime {
    pub fn new(plugins_dir: &Path) -> Result<Self, AptirError> {
        fs::create_dir_all(plugins_dir)?;
        // Ensure manifest exists
        let manifest_path = plugins_dir.join("manifest.yml");
        if !manifest_path.exists() {
            fs::write(&manifest_path, "# APTIR Plugin Manifest\nplugins: []\n")?;
        }
        let manifest = PluginManifest::load(plugins_dir)?;
        Ok(Self { plugins_dir: plugins_dir.to_path_buf(), manifest })
    }

    pub fn list_plugins(&self) -> Vec<&PluginEntry> {
        self.manifest.plugins.iter().collect()
    }

    /// Register a YAML plugin by path
    pub fn register_yaml(&mut self, yaml_path: &Path) -> Result<(), AptirError> {
        let plugin = self::yaml_plugin::YamlPlugin::load(yaml_path)?;
        let entry = PluginEntry {
            name: plugin.name.clone(),
            version: plugin.version.clone(),
            plugin_type: PluginType::Yaml,
            path: yaml_path.file_name().unwrap_or_default().to_string_lossy().into(),
            description: Some(plugin.description.clone()),
            permissions: vec![PluginPermission::ExecuteTool],
        };
        // Add/update in manifest
        self.manifest.plugins.retain(|p| p.name != entry.name);
        self.manifest.plugins.push(entry);
        self.save_manifest()?;
        Ok(())
    }

    fn save_manifest(&self) -> Result<(), AptirError> {
        let text = serde_yaml::to_string(&self.manifest)
            .map_err(|e| AptirError::Parse(format!("serialize manifest: {e}")))?;
        fs::write(self.plugins_dir.join("manifest.yml"), text)?;
        Ok(())
    }
}
