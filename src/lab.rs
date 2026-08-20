use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;
use zip::write::FileOptions;
use zip::CompressionMethod;
use zip::ZipWriter;

use crate::core::AptirError;
use crate::crypto;
use crate::sha256::sha256_hex;
use crate::util::{now_unix_secs, sanitize_name};
use crate::vault::CaseVault;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChainEntry {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChainManifest {
    pub case_id: String,
    pub created_at: u64,
    pub entries: Vec<ChainEntry>,
    pub chain_hash: String,
}

impl ChainManifest {
    pub fn compute_chain_hash(&mut self) {
        let mut entries = self.entries.clone();
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        let mut hasher_input = String::new();
        hasher_input.push_str(&self.case_id);
        hasher_input.push_str(&self.created_at.to_string());
        for entry in &entries {
            hasher_input.push_str(&entry.path);
            hasher_input.push_str(&entry.sha256);
            hasher_input.push_str(&entry.size.to_string());
        }
        self.chain_hash = sha256_hex(hasher_input.as_bytes());
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }
}

fn add_file_to_zip(
    zip: &mut ZipWriter<File>,
    root: &Path,
    path: &Path,
    opts: FileOptions,
    chain_entries: &mut Vec<ChainEntry>,
) -> Result<(), AptirError> {
    if !path.exists() || !path.is_file() {
        return Ok(());
    }
    let relative = path.strip_prefix(root).unwrap_or(path);
    let zip_name = relative
        .components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    zip.start_file(&zip_name, opts)?;
    let mut file = File::open(path)?;
    let mut buffer = Vec::new();
    file.read_to_end(&mut buffer)?;
    zip.write_all(&buffer)?;
    chain_entries.push(ChainEntry {
        path: zip_name,
        sha256: sha256_hex(&buffer),
        size: buffer.len() as u64,
    });
    Ok(())
}

fn add_directory_to_zip(
    zip: &mut ZipWriter<File>,
    root: &Path,
    dir: &Path,
    options: FileOptions,
    chain_entries: &mut Vec<ChainEntry>,
) -> Result<(), AptirError> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in WalkDir::new(dir).into_iter().filter_map(Result::ok) {
        if entry.file_type().is_file() {
            add_file_to_zip(zip, root, entry.path(), options, chain_entries)?;
        }
    }
    Ok(())
}

pub fn export(vault: &CaseVault, out: Option<&str>, password: Option<&str>) -> Result<PathBuf, AptirError> {
    let lab_dir = vault.root.join("lab");
    fs::create_dir_all(&lab_dir)?;
    let zip_base = out.map_or_else(
        || {
            lab_dir.join(format!(
                "{}-lab-export-{}",
                sanitize_name(&vault.case_id),
                now_unix_secs()
            ))
        },
        PathBuf::from,
    );
    let zip_path = zip_base.with_extension("zip");
    if let Some(parent) = zip_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let file = File::create(&zip_path)?;
    let mut zip = ZipWriter::new(file);
    let options = FileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .unix_permissions(0o600);

    let mut chain_entries: Vec<ChainEntry> = Vec::new();

    add_file_to_zip(&mut zip, &vault.root, &vault.root.join("case.json"), options, &mut chain_entries)?;
    add_file_to_zip(&mut zip, &vault.root, &vault.root.join("manifest.json"), options, &mut chain_entries)?;
    add_file_to_zip(&mut zip, &vault.root, &vault.root.join("manifest.jsonl"), options, &mut chain_entries)?;

    add_directory_to_zip(&mut zip, &vault.root, &vault.normalized_dir(), options, &mut chain_entries)?;
    add_directory_to_zip(&mut zip, &vault.root, &vault.llm_dir(), options, &mut chain_entries)?;

    for evidence in vault.read_manifest() {
        add_file_to_zip(
            &mut zip,
            &vault.root,
            &vault.absolute_evidence_path(&evidence),
            options,
            &mut chain_entries,
        )?;
    }

    let mut manifest = ChainManifest {
        case_id: vault.case_id.clone(),
        created_at: now_unix_secs(),
        entries: chain_entries,
        chain_hash: String::new(),
    };
    manifest.compute_chain_hash();
    let manifest_json = manifest.to_json();

    zip.start_file("CHAIN_MANIFEST.json", options)?;
    zip.write_all(manifest_json.as_bytes())?;

    let readme = format!(
        "APTIR lab export\ncase_id={}\ncreated_at={}\nchain_hash={}\n\nThis package is intended for isolated infected-clone or sample behavior analysis. Do not execute samples on production systems.\n\nIntegrity: Verify CHAIN_MANIFEST.json chain_hash against the signed receipt.\n",
        vault.case_id,
        now_unix_secs(),
        manifest.chain_hash
    );
    zip.start_file("README-LAB.txt", options)?;
    zip.write_all(readme.as_bytes())?;
    zip.finish()?;

    if let Some(pw) = password {
        let enc_path = zip_path.with_extension("zip.enc");
        crypto::encrypt_file(&zip_path, &enc_path, pw)?;
        fs::remove_file(&zip_path)?;
        Ok(enc_path)
    } else {
        Ok(zip_path)
    }
}

pub fn verify_chain(zip_path: &Path, password: Option<&str>) -> Result<ChainManifest, AptirError> {
    let mut file = File::open(zip_path)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;

    let bytes = if let Some(pw) = password {
        crate::crypto::decrypt_bytes(&data, pw)?
    } else {
        data
    };

    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))?;

    let manifest_text = {
        let mut manifest_file = archive.by_name("CHAIN_MANIFEST.json")
            .map_err(|_| AptirError::Parse("CHAIN_MANIFEST.json not found in archive".to_string()))?;
        let mut text = String::new();
        manifest_file.read_to_string(&mut text)?;
        text
    };

    let manifest: ChainManifest = serde_json::from_str(&manifest_text)
        .map_err(|e| AptirError::Parse(format!("invalid chain manifest: {e}")))?;

    let mut actual_entries = Vec::new();
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let name = entry.name().to_string();
        if name == "CHAIN_MANIFEST.json" || name == "README-LAB.txt" {
            continue;
        }
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf)?;
        actual_entries.push(ChainEntry {
            path: name,
            sha256: sha256_hex(&buf),
            size: buf.len() as u64,
        });
    }

    let mut recomputed = ChainManifest {
        case_id: manifest.case_id.clone(),
        created_at: manifest.created_at,
        entries: actual_entries,
        chain_hash: String::new(),
    };
    recomputed.compute_chain_hash();

    if recomputed.chain_hash != manifest.chain_hash {
        return Err(AptirError::Parse(format!(
            "chain hash mismatch: expected {}, got {}",
            manifest.chain_hash, recomputed.chain_hash
        )));
    }

    Ok(manifest)
}
