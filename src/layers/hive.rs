//! Lightweight Windows Registry Hive parser.
//!
//! This is a best-effort parser for the Windows Registry Hive format.
//! It does NOT handle transaction logs, deleted cells, big data cells,
//! or all edge cases of modern registry formats. It is sufficient for
//! extracting forensic-relevant keys and values from intact hives.

use crate::core::RegistryEntry;
use crate::vault::CaseVault;
use log::info;
use std::fmt::Write;
use std::fs;

const HIVE_HEADER_SIZE: usize = 4096;

pub struct HiveFile<'a> {
    data: &'a [u8],
    root_offset: u32,
}

#[derive(Debug)]
#[allow(dead_code)]
struct KeyNode {
    name: String,
    last_write: Option<String>,
    subkey_count: u32,
    value_count: u32,
    subkey_list_offset: u32,
    value_list_offset: u32,
}

#[derive(Debug)]
#[allow(dead_code)]
struct ValueKey {
    name: String,
    data_type: u32,
    data: Vec<u8>,
}

impl<'a> HiveFile<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() < 512 || &data[0..4] != b"regf" {
            return None;
        }
        let root_offset = u32::from_le_bytes([data[36], data[37], data[38], data[39]]);
        Some(Self { data, root_offset })
    }

    fn cell_data(&self, offset: u32) -> Option<&[u8]> {
        // offset is relative to start of first hbin (which is at HIVE_HEADER_SIZE)
        let abs_offset = HIVE_HEADER_SIZE + offset as usize;
        if abs_offset + 4 > self.data.len() {
            return None;
        }
        let size = i32::from_le_bytes([
            self.data[abs_offset],
            self.data[abs_offset + 1],
            self.data[abs_offset + 2],
            self.data[abs_offset + 3],
        ]);
        let size_abs = size.unsigned_abs() as usize;
        if abs_offset + 4 + size_abs > self.data.len() {
            return None;
        }
        Some(&self.data[abs_offset + 4..abs_offset + 4 + size_abs])
    }

    fn read_key_node(&self, offset: u32) -> Option<KeyNode> {
        let cell = self.cell_data(offset)?;
        if cell.len() < 2 || &cell[0..2] != b"nk" {
            return None;
        }
        let _flags = u16::from_le_bytes([cell[2], cell[3]]);
        let last_write = filetime_to_rfc3339(&cell[4..12]);
        // let parent_offset = u32::from_le_bytes([cell[16], cell[17], cell[18], cell[19]]);
        let subkey_count = u32::from_le_bytes([cell[20], cell[21], cell[22], cell[23]]);
        let subkey_list_offset = u32::from_le_bytes([cell[28], cell[29], cell[30], cell[31]]);
        let value_count = u32::from_le_bytes([cell[36], cell[37], cell[38], cell[39]]);
        let value_list_offset = u32::from_le_bytes([cell[40], cell[41], cell[42], cell[43]]);
        let name_len = u16::from_le_bytes([cell[72], cell[73]]);
        let name = if name_len > 0 {
            String::from_utf8_lossy(&cell[76..76 + name_len as usize]).to_string()
        } else {
            String::new()
        };

        Some(KeyNode {
            name,
            last_write,
            subkey_count,
            value_count,
            subkey_list_offset,
            value_list_offset,
        })
    }

    fn read_value_key(&self, offset: u32) -> Option<ValueKey> {
        let cell = self.cell_data(offset)?;
        if cell.len() < 2 || &cell[0..2] != b"vk" {
            return None;
        }
        let name_len = u16::from_le_bytes([cell[2], cell[3]]);
        let data_size = u32::from_le_bytes([cell[4], cell[5], cell[6], cell[7]]);
        let data_offset = u32::from_le_bytes([cell[8], cell[9], cell[10], cell[11]]);
        let data_type = u32::from_le_bytes([cell[12], cell[13], cell[14], cell[15]]);
        let name = if name_len > 0 {
            String::from_utf8_lossy(&cell[20..20 + name_len as usize]).to_string()
        } else {
            String::new()
        };

        let data = if (data_size & 0x8000_0000) != 0 {
            // Data is inline in data_offset field
            let inline_size = (data_size & 0x7FFF_FFFF) as usize;
            cell[8..8 + inline_size.min(4)].to_vec()
        } else {
            self.cell_data(data_offset)
                .map(|c| c[..(data_size as usize).min(c.len())].to_vec())
                .unwrap_or_default()
        };

        Some(ValueKey {
            name,
            data_type,
            data,
        })
    }

    pub fn enumerate_keys(
        &self,
        offset: u32,
        path: &str,
        results: &mut Vec<RegistryEntry>,
        hive_name: &str,
    ) {
        let Some(node) = self.read_key_node(offset) else {
            return;
        };
        let current_path = if path.is_empty() {
            node.name.clone()
        } else {
            format!("{}\\{}", path, node.name)
        };

        // Read values
        if node.value_count > 0 && node.value_list_offset != 0xFFFF_FFFF {
            if let Some(list_cell) = self.cell_data(node.value_list_offset) {
                if list_cell.len() >= 4 {
                    let count = u32::from_le_bytes([
                        list_cell[0], list_cell[1], list_cell[2], list_cell[3],
                    ]) as usize;
                    for i in 0..count.min(node.value_count as usize) {
                        let vo_offset = 4 + i * 4;
                        if vo_offset + 4 > list_cell.len() {
                            break;
                        }
                        let vo = u32::from_le_bytes([
                            list_cell[vo_offset],
                            list_cell[vo_offset + 1],
                            list_cell[vo_offset + 2],
                            list_cell[vo_offset + 3],
                        ]);
                        if let Some(vk) = self.read_value_key(vo) {
                            results.push(RegistryEntry {
                                hive_file: hive_name.to_string(),
                                key_path: current_path.clone(),
                                value_name: vk.name,
                                value_data: format_value_data(&vk.data, vk.data_type),
                                value_type: data_type_to_string(vk.data_type),
                                last_write_time: node.last_write.clone(),
                            });
                        }
                    }
                }
            }
        }

        // Read subkeys
        if node.subkey_count > 0 && node.subkey_list_offset != 0xFFFF_FFFF {
            self.enumerate_subkeys(node.subkey_list_offset, &current_path, results, hive_name);
        }
    }

    fn enumerate_subkeys(
        &self,
        offset: u32,
        path: &str,
        results: &mut Vec<RegistryEntry>,
        hive_name: &str,
    ) {
        let Some(cell) = self.cell_data(offset) else {
            return;
        };
        if cell.len() < 2 {
            return;
        }
        let sig = &cell[0..2];

        if sig == b"lf" || sig == b"lh" {
            let count = u16::from_le_bytes([cell[2], cell[3]]) as usize;
            let entry_size = if sig == b"lh" { 12 } else { 8 };
            for i in 0..count {
                let entry_offset = 4 + i * entry_size;
                if entry_offset + 4 > cell.len() {
                    break;
                }
                let child_offset = if sig == b"lh" {
                    if entry_offset + 12 > cell.len() {
                        break;
                    }
                    u32::from_le_bytes([
                        cell[entry_offset + 8],
                        cell[entry_offset + 9],
                        cell[entry_offset + 10],
                        cell[entry_offset + 11],
                    ])
                } else {
                    u32::from_le_bytes([
                        cell[entry_offset + 4],
                        cell[entry_offset + 5],
                        cell[entry_offset + 6],
                        cell[entry_offset + 7],
                    ])
                };
                self.enumerate_keys(child_offset, path, results, hive_name);
            }
        } else if sig == b"ri" {
            let count = u16::from_le_bytes([cell[2], cell[3]]) as usize;
            for i in 0..count {
                let child_offset_offset = 4 + i * 4;
                if child_offset_offset + 4 > cell.len() {
                    break;
                }
                let child_offset = u32::from_le_bytes([
                    cell[child_offset_offset],
                    cell[child_offset_offset + 1],
                    cell[child_offset_offset + 2],
                    cell[child_offset_offset + 3],
                ]);
                self.enumerate_subkeys(child_offset, path, results, hive_name);
            }
        } else if sig == b"li" {
            let count = u16::from_le_bytes([cell[2], cell[3]]) as usize;
            for i in 0..count {
                let child_offset_offset = 4 + i * 4;
                if child_offset_offset + 4 > cell.len() {
                    break;
                }
                let child_offset = u32::from_le_bytes([
                    cell[child_offset_offset],
                    cell[child_offset_offset + 1],
                    cell[child_offset_offset + 2],
                    cell[child_offset_offset + 3],
                ]);
                self.enumerate_keys(child_offset, path, results, hive_name);
            }
        }
    }
}

fn filetime_to_rfc3339(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }
    let ft = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    if ft == 0 {
        return None;
    }
    // FILETIME is 100-nanosecond intervals since 1601-01-01 UTC
    // Convert to Unix timestamp: (ft - 116_444_736_000_000_000) / 10_000_000
    let secs = ((ft) as i64 - 116_444_736_000_000_000_i64) / 10_000_000_i64;
    if secs < 0 {
        return None;
    }
    // Format as raw seconds string (no chrono dependency)
    Some(format!("{secs}"))
}

fn data_type_to_string(t: u32) -> String {
    match t {
        1 => "REG_SZ",
        2 => "REG_EXPAND_SZ",
        3 => "REG_BINARY",
        4 => "REG_DWORD",
        5 => "REG_DWORD_BIG_ENDIAN",
        6 => "REG_LINK",
        7 => "REG_MULTI_SZ",
        11 => "REG_QWORD",
        _ => "REG_UNKNOWN",
    }
    .to_string()
}

fn decode_utf16le(data: &[u8]) -> String {
    let u16s: Vec<u16> = data
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect();
    String::from_utf16_lossy(&u16s)
        .trim_end_matches('\0')
        .to_string()
}

fn bytes_to_hex(data: &[u8]) -> String {
    data.iter().fold(String::new(), |mut acc, b| {
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

fn format_value_data(data: &[u8], data_type: u32) -> String {
    match data_type {
        1 | 2 => decode_utf16le(data),
        4 => {
            if data.len() >= 4 {
                u32::from_le_bytes([data[0], data[1], data[2], data[3]]).to_string()
            } else {
                bytes_to_hex(data)
            }
        }
        11 => {
            if data.len() >= 8 {
                u64::from_le_bytes([
                    data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
                ])
                .to_string()
            } else {
                bytes_to_hex(data)
            }
        }
        _ => bytes_to_hex(data),
    }
}

pub struct HiveLayer;

impl HiveLayer {
    pub fn run(vault: &CaseVault) -> Vec<RegistryEntry> {
        let mut all_entries = Vec::new();
        let records = vault.read_manifest();
        for record in &records {
            let path = vault.absolute_evidence_path(record);
            let ext = path.extension().and_then(|e| e.to_str());
            let fname = path
                .file_name()
                .and_then(|f| f.to_str())
                .unwrap_or("")
                .to_ascii_uppercase();

            let is_hive = ext == Some("dat")
                || fname == "SYSTEM"
                || fname == "SOFTWARE"
                || fname == "SAM"
                || fname == "SECURITY"
                || fname.starts_with("NTUSER")
                || fname.starts_with("USRCLASS");

            if !is_hive {
                continue;
            }

            let Ok(data) = fs::read(&path) else { continue };

            if let Some(hive) = HiveFile::parse(&data) {
                let name = path
                    .file_name()
                    .and_then(|f| f.to_str())
                    .unwrap_or("unknown")
                    .to_string();
                let before = all_entries.len();
                hive.enumerate_keys(hive.root_offset, "", &mut all_entries, &name);
                info!(
                    "    hive: parsed {}, {} entries extracted",
                    name,
                    all_entries.len() - before
                );
            }
        }
        all_entries
    }

    pub fn extract_forensic_paths(vault: &CaseVault) -> Vec<RegistryEntry> {
        let all = Self::run(vault);
        let forensic_patterns = [
            r"Microsoft\Windows\CurrentVersion\Run",
            r"Microsoft\Windows\CurrentVersion\RunOnce",
            r"Microsoft\Windows\CurrentVersion\Explorer\UserAssist",
            r"CurrentControlSet\Services",
            r"CurrentControlSet\Control\Session Manager",
        ];
        all
            .into_iter()
            .filter(|e| {
                forensic_patterns.iter().any(|p| {
                    e.key_path
                        .to_ascii_lowercase()
                        .contains(&p.to_ascii_lowercase())
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_hive() -> Vec<u8> {
        let mut data = vec![0u8; 8192];
        data[0..4].copy_from_slice(b"regf");
        // root_offset at offset 36
        data[36..40].copy_from_slice(&0x20u32.to_le_bytes()); // root cell at hbin offset 0x20

        // First hbin at 0x1000
        data[0x1000..0x1004].copy_from_slice(b"hbin");
        data[0x1004..0x1008].copy_from_slice(&0x0u32.to_le_bytes());
        data[0x1008..0x100C].copy_from_slice(&0x1000u32.to_le_bytes()); // hbin size

        // Root NK cell at 0x1000 + 0x20 = 0x1020
        // Size = -80 (allocated); NK header (76) + name (4) = 80 bytes
        let cell_offset = 0x1020;
        let size = -80i32;
        data[cell_offset..cell_offset + 4].copy_from_slice(&size.to_le_bytes());
        let cell_data_offset = cell_offset + 4;
        data[cell_data_offset..cell_data_offset + 2].copy_from_slice(b"nk");
        // flags
        data[cell_data_offset + 2..cell_data_offset + 4].copy_from_slice(&0u16.to_le_bytes());
        // last write time (8 bytes)
        data[cell_data_offset + 4..cell_data_offset + 12].copy_from_slice(&0u64.to_le_bytes());
        // parent offset
        data[cell_data_offset + 16..cell_data_offset + 20]
            .copy_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
        // subkey count = 0
        data[cell_data_offset + 20..cell_data_offset + 24].copy_from_slice(&0u32.to_le_bytes());
        // volatile subkey count = 0
        data[cell_data_offset + 24..cell_data_offset + 28].copy_from_slice(&0u32.to_le_bytes());
        // subkey list offset = 0xFFFF_FFFF
        data[cell_data_offset + 28..cell_data_offset + 32]
            .copy_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
        // volatile subkey list offset = 0xFFFF_FFFF
        data[cell_data_offset + 32..cell_data_offset + 36]
            .copy_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
        // value count = 1
        data[cell_data_offset + 36..cell_data_offset + 40].copy_from_slice(&1u32.to_le_bytes());
        // value list offset = 0x80 (relative to hbin start)
        data[cell_data_offset + 40..cell_data_offset + 44].copy_from_slice(&0x80u32.to_le_bytes());
        // security key offset = 0xFFFF_FFFF
        data[cell_data_offset + 44..cell_data_offset + 48]
            .copy_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
        // class name offset = 0xFFFF_FFFF
        data[cell_data_offset + 48..cell_data_offset + 52]
            .copy_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
        // key name length = 4
        data[cell_data_offset + 72..cell_data_offset + 74].copy_from_slice(&4u16.to_le_bytes());
        // class name length = 0
        data[cell_data_offset + 74..cell_data_offset + 76].copy_from_slice(&0u16.to_le_bytes());
        // key name = "Root"
        data[cell_data_offset + 76..cell_data_offset + 80].copy_from_slice(b"Root");

        // Value list cell at 0x1000 + 0x80 = 0x1080
        let vl_offset = 0x1080;
        let vl_size = 16i32;
        data[vl_offset..vl_offset + 4].copy_from_slice(&vl_size.to_le_bytes());
        let vl_data = vl_offset + 4;
        // count = 1
        data[vl_data..vl_data + 4].copy_from_slice(&1u32.to_le_bytes());
        // value offset = 0xA0
        data[vl_data + 4..vl_data + 8].copy_from_slice(&0xA0u32.to_le_bytes());

        // VK cell at 0x1000 + 0xA0 = 0x10A0
        let vk_offset = 0x10A0;
        let value_key_size = 32i32;
        data[vk_offset..vk_offset + 4].copy_from_slice(&value_key_size.to_le_bytes());
        let value_key_data = vk_offset + 4;
        data[value_key_data..value_key_data + 2].copy_from_slice(b"vk");
        // name length = 4
        data[value_key_data + 2..value_key_data + 4].copy_from_slice(&4u16.to_le_bytes());
        // data size = 4 (inline)
        data[value_key_data + 4..value_key_data + 8].copy_from_slice(&(4u32 | 0x8000_0000).to_le_bytes());
        // data offset (inline) = 0x4142_4344
        data[value_key_data + 8..value_key_data + 12].copy_from_slice(&0x4142_4344u32.to_le_bytes());
        // data type = REG_DWORD (4)
        data[value_key_data + 12..value_key_data + 16].copy_from_slice(&4u32.to_le_bytes());
        // name = "Test"
        data[value_key_data + 20..value_key_data + 24].copy_from_slice(b"Test");

        data
    }

    #[test]
    fn test_hive_parse_header() {
        let data = build_minimal_hive();
        let hive = HiveFile::parse(&data).unwrap();
        assert_eq!(hive.root_offset, 0x20);
    }

    #[test]
    fn test_hive_enumerate_keys() {
        let data = build_minimal_hive();
        let hive = HiveFile::parse(&data).unwrap();
        let mut results = Vec::new();
        hive.enumerate_keys(hive.root_offset, "", &mut results, "test");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].key_path, "Root");
        assert_eq!(results[0].value_name, "Test");
        assert_eq!(results[0].value_type, "REG_DWORD");
        assert_eq!(results[0].value_data, "1094861636"); // 0x4142_4344 little-endian
    }
}
