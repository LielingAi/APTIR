use std::io::{Cursor, Read};

use crate::core::{OfficeAnalysis, ParsedSample};
use crate::layers::evidence::common::{bytes_contains_ci, extract_office_ttps};

// Office Parser (ZIP-based for docx/xlsx/pptx, heuristic for .doc/.xls)
// ============================================================================

pub fn parse_office_stub(bytes: &[u8]) -> ParsedSample {
    let mut analysis = OfficeAnalysis {
        vba_macros: Vec::new(),
        external_links: Vec::new(),
        dde_fields: Vec::new(),
        remote_templates: Vec::new(),
        equation_native_detected: false,
        ole_streams: Vec::new(),
        has_macros: false,
        llm_assessment: None,
        static_ttps: Vec::new(),
    };

    // Try ZIP parsing first (docx/xlsx/pptx)
    if let Ok(cursor) = zip::read::ZipArchive::new(Cursor::new(bytes)) {
        let mut archive = cursor;
        let file_names: Vec<String> = archive.file_names().map(std::string::ToString::to_string).collect();

        // Extract external links from _rels files
        for name in &file_names {
            if name.ends_with("_rels/document.xml.rels")
                || name.ends_with("_rels/workbook.xml.rels")
                || name.ends_with("_rels/presentation.xml.rels")
            {
                if let Ok(mut file) = archive.by_name(name) {
                    let mut buf = Vec::new();
                    if file.read_to_end(&mut buf).is_ok() {
                        let text = String::from_utf8_lossy(&buf);
                        extract_rels_links(&text, &mut analysis.external_links);
                        extract_rels_links(&text, &mut analysis.remote_templates);
                    }
                }
            }
        }

        // Extract DDE fields from document.xml
        for name in &file_names {
            if name.contains("document.xml") || name.contains("workbook.xml") || name.contains("presentation.xml") {
                if let Ok(mut file) = archive.by_name(name) {
                    let mut buf = Vec::new();
                    if file.read_to_end(&mut buf).is_ok() {
                        let text = String::from_utf8_lossy(&buf);
                        extract_dde_fields(&text, &mut analysis.dde_fields);
                    }
                }
            }
        }

        // Parse vbaProject.bin as CFB to extract real stream names and macro indicators
        for name in &file_names {
            if name.contains("vbaProject.bin") {
                if let Ok(mut file) = archive.by_name(name) {
                    let mut buf = Vec::new();
                    if file.read_to_end(&mut buf).is_ok() {
                        if let Some(streams) = parse_cfb_stream_names(&buf) {
                            analysis.ole_streams.extend(streams.clone());
                            analysis.has_macros = streams.iter().any(|s| s.contains("VBA") || s.contains("Macros") || s.contains("dir"));
                            // Try to extract module names from PROJECT stream (plaintext)
                            extract_vba_from_ole_enhanced(&buf, &streams, &mut analysis.vba_macros);
                        }
                    }
                }
            }
        }

        // Check embedded OLE objects for Equation Native (CVE-2017-11882)
        for name in &file_names {
            if name.contains("embeddings/oleObject") && name.ends_with(".bin") {
                if let Ok(mut file) = archive.by_name(name) {
                    let mut buf = Vec::new();
                    if file.read_to_end(&mut buf).is_ok() {
                        if let Some(streams) = parse_cfb_stream_names(&buf) {
                            analysis.ole_streams.extend(streams.clone());
                            if streams.iter().any(|s| s.contains("Equation Native")) {
                                analysis.equation_native_detected = true;
                            }
                        }
                    }
                }
            }
        }
    } else {
        // Non-ZIP Office (legacy .doc/.xls/.ppt) — parse as CFB
        if let Some(streams) = parse_cfb_stream_names(bytes) {
            analysis.ole_streams.clone_from(&streams);
            analysis.equation_native_detected = streams.iter().any(|s| s.contains("Equation Native"));
            analysis.has_macros = streams.iter().any(|s| s.contains("Macros") || s.contains("VBA"));

            // Heuristic macro detection if CFB streams suggest macros
            if analysis.has_macros && analysis.vba_macros.is_empty() {
                let has_auto = bytes_contains_ci(bytes, b"autoopen")
                    || bytes_contains_ci(bytes, b"document_open")
                    || bytes_contains_ci(bytes, b"autoexec");
                analysis.vba_macros.push(crate::core::VbaMacro {
                    module_name: "legacy_heuristic".to_string(),
                    code: "Macro streams detected in legacy OLE document".to_string(),
                    is_auto_open: has_auto,
                });
            }
        }
    }

    // Deduplicate
    analysis.external_links.sort();
    analysis.external_links.dedup();
    analysis.remote_templates.sort();
    analysis.remote_templates.dedup();
    analysis.dde_fields.sort();
    analysis.dde_fields.dedup();
    analysis.ole_streams.sort();
    analysis.ole_streams.dedup();

    analysis.static_ttps = extract_office_ttps(&analysis);
    ParsedSample::Office(analysis)
}

fn extract_rels_links(xml: &str, links: &mut Vec<String>) {
    // Simple regex-free extraction: find Target="..."
    for line in xml.lines() {
        if line.contains("Target=") {
            if let Some(start) = line.find("Target=\"") {
                let rest = &line[start + 8..];
                if let Some(end) = rest.find('"') {
                    let target = &rest[..end];
                    if target.starts_with("http://") || target.starts_with("https://") || target.starts_with("file://") {
                        links.push(target.to_string());
                    }
                }
            }
        }
    }
}

fn extract_dde_fields(xml: &str, dde: &mut Vec<String>) {
    // Look for DDEAUTO or DDE in w:instrText elements
    let lower = xml.to_ascii_lowercase();
    if lower.contains("ddeauto") || lower.contains(" dde ") {
        for line in xml.lines() {
            let l = line.to_ascii_lowercase();
            if l.contains("ddeauto") || l.contains(" dde ") {
                // Extract text content between tags
                let cleaned = line.replace("<w:instrText", "").replace("</w:instrText>", "");
                if let Some(pos) = cleaned.find('>') {
                    let content = &cleaned[pos + 1..];
                    if !content.trim().is_empty() {
                        dde.push(content.trim().to_string());
                    }
                }
            }
        }
    }
}

// ============================================================================
// CFB / OLE Parser (lightweight — stream enumeration for Office documents)
// ============================================================================

fn parse_cfb_stream_names(data: &[u8]) -> Option<Vec<String>> {
    const CFB_MAGIC: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    if data.len() < 512 || &data[0..8] != CFB_MAGIC {
        return None;
    }

    let sector_size = if data[26] == 0x03 && data[27] == 0x00 {
        512
    } else {
        4096
    };
    let first_dir_sid = u32::from_le_bytes([data[0x34], data[0x35], data[0x36], data[0x37]]);
    if first_dir_sid == 0xFFFF_FFFF {
        return None;
    }

    let fat = read_cfb_fat(data, sector_size);
    let entries_per_sector = sector_size / 128;
    let mut names = Vec::new();
    let mut current_sid = first_dir_sid;

    loop {
        let offset = cfb_sector_offset(current_sid, sector_size);
        if offset + sector_size > data.len() {
            break;
        }

        for i in 0..entries_per_sector {
            let entry_offset = offset + i * 128;
            if entry_offset + 128 > data.len() {
                break;
            }

            let name_len = u16::from_le_bytes([data[entry_offset + 64], data[entry_offset + 65]]) as usize;
            if name_len > 0 && name_len <= 64 {
                let name_bytes = &data[entry_offset..entry_offset + name_len.min(64)];
                let u16_chars: Vec<u16> = name_bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                if let Ok(name) = String::from_utf16(&u16_chars) {
                    let entry_type = data[entry_offset + 66];
                    if entry_type == 1 || entry_type == 2 || entry_type == 5 {
                        let trimmed = name.trim_end_matches('\0');
                        if !trimmed.is_empty() {
                            names.push(trimmed.to_string());
                        }
                    }
                }
            }
        }

        if current_sid as usize >= fat.len() {
            break;
        }
        let next = fat[current_sid as usize];
        if next == 0xFFFF_FFFE || next == 0xFFFF_FFFF {
            break;
        }
        current_sid = next;
    }

    Some(names)
}

fn read_cfb_fat(data: &[u8], sector_size: usize) -> Vec<u32> {
    let difat_count = (sector_size - 0x50) / 4;
    let mut fat_sectors = Vec::new();
    for i in 0..difat_count {
        let offset = 0x50 + i * 4;
        let sid = u32::from_le_bytes([data[offset], data[offset + 1], data[offset + 2], data[offset + 3]]);
        if sid == 0xFFFF_FFFF || sid == 0xFFFF_FFFE {
            break;
        }
        fat_sectors.push(sid);
    }

    let entries_per_sector = sector_size / 4;
    let mut fat = Vec::new();
    for &fat_sid in &fat_sectors {
        let offset = cfb_sector_offset(fat_sid, sector_size);
        if offset + sector_size > data.len() {
            break;
        }
        for i in 0..entries_per_sector {
            let entry_offset = offset + i * 4;
            let entry = u32::from_le_bytes([
                data[entry_offset],
                data[entry_offset + 1],
                data[entry_offset + 2],
                data[entry_offset + 3],
            ]);
            fat.push(entry);
        }
    }

    fat
}

fn cfb_sector_offset(sid: u32, sector_size: usize) -> usize {
    (sid as usize + 1) * sector_size
}

fn read_cfb_stream(data: &[u8], target_name: &str) -> Option<Vec<u8>> {
    const CFB_MAGIC: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    if data.len() < 512 || &data[0..8] != CFB_MAGIC {
        return None;
    }
    let sector_size = if data[26] == 0x03 && data[27] == 0x00 { 512 } else { 4096 };
    let mini_cutoff = u32::from_le_bytes([data[56], data[57], data[58], data[59]]);
    let first_mini_fat_sid = u32::from_le_bytes([data[64], data[65], data[66], data[67]]);
    let first_dir_sid = u32::from_le_bytes([data[0x34], data[0x35], data[0x36], data[0x37]]);
    if first_dir_sid == 0xFFFF_FFFF {
        return None;
    }

    let fat = read_cfb_fat(data, sector_size);
    let entries_per_sector = sector_size / 128;
    let target_lower = target_name.to_ascii_lowercase();

    // First pass: find the target stream AND the root entry
    let mut current_sid = first_dir_sid;
    let mut target_entry: Option<(u32, u64)> = None; // (start_sid, stream_size)
    let mut root_entry: Option<(u32, u64)> = None;   // (start_sid, stream_size) of mini stream

    loop {
        let offset = cfb_sector_offset(current_sid, sector_size);
        if offset + sector_size > data.len() { break; }
        for i in 0..entries_per_sector {
            let entry_offset = offset + i * 128;
            if entry_offset + 128 > data.len() { break; }
            let name_len = u16::from_le_bytes([data[entry_offset + 64], data[entry_offset + 65]]) as usize;
            if name_len > 0 && name_len <= 64 {
                let name_bytes = &data[entry_offset..entry_offset + name_len.min(64)];
                let u16_chars: Vec<u16> = name_bytes.chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                if let Ok(name) = String::from_utf16(&u16_chars) {
                    let entry_type = data[entry_offset + 66];
                    let start_sid = u32::from_le_bytes([
                        data[entry_offset + 116], data[entry_offset + 117],
                        data[entry_offset + 118], data[entry_offset + 119]
                    ]);
                    let stream_size = u64::from(u32::from_le_bytes([
                        data[entry_offset + 120], data[entry_offset + 121],
                        data[entry_offset + 122], data[entry_offset + 123]
                    ]));
                    let trimmed = name.trim_end_matches('\0');
                    if entry_type == 5 && trimmed == "Root Entry" {
                        root_entry = Some((start_sid, stream_size));
                    }
                    if entry_type == 2 && trimmed.to_ascii_lowercase() == target_lower {
                        target_entry = Some((start_sid, stream_size));
                    }
                }
            }
        }
        if target_entry.is_some() && root_entry.is_some() { break; }
        if current_sid as usize >= fat.len() { break; }
        let next = fat[current_sid as usize];
        if next == 0xFFFF_FFFE || next == 0xFFFF_FFFF { break; }
        current_sid = next;
    }

    let (target_start_sid, target_size) = target_entry?;

    if target_size < u64::from(mini_cutoff) {
        // Mini stream
        let (root_start_sid, _root_size) = root_entry?;
        let mini_sector_size = 64usize;

        // Read mini stream content
        let mut mini_stream = Vec::new();
        let mut sid = root_start_sid;
        loop {
            let offset = cfb_sector_offset(sid, sector_size);
            if offset + sector_size > data.len() { break; }
            let chunk = &data[offset..offset + sector_size];
            mini_stream.extend_from_slice(chunk);
            if sid as usize >= fat.len() { break; }
            let next = fat[sid as usize];
            if next == 0xFFFF_FFFE || next == 0xFFFF_FFFF { break; }
            sid = next;
        }

        // Read MiniFAT
        let mut mini_fat = Vec::new();
        if first_mini_fat_sid != 0xFFFF_FFFF && first_mini_fat_sid != 0xFFFF_FFFE {
            let mut mini_fat_sid = first_mini_fat_sid;
            loop {
                let offset = cfb_sector_offset(mini_fat_sid, sector_size);
                if offset + sector_size > data.len() { break; }
                let entries_per_sector = sector_size / 4;
                for i in 0..entries_per_sector {
                    let entry_offset = offset + i * 4;
                    let entry = u32::from_le_bytes([
                        data[entry_offset], data[entry_offset + 1],
                        data[entry_offset + 2], data[entry_offset + 3]
                    ]);
                    mini_fat.push(entry);
                }
                if mini_fat_sid as usize >= fat.len() { break; }
                let next = fat[mini_fat_sid as usize];
                if next == 0xFFFF_FFFE || next == 0xFFFF_FFFF { break; }
                mini_fat_sid = next;
            }
        }

        // Read from mini stream using MiniFAT
        let mut result = Vec::new();
        let mut mini_sid = target_start_sid;
        loop {
            let offset = (mini_sid as usize) * mini_sector_size;
            if offset + mini_sector_size > mini_stream.len() { break; }
            let chunk = &mini_stream[offset..offset + mini_sector_size];
            let remaining = target_size.saturating_sub(result.len() as u64);
            if remaining == 0 { break; }
            let to_copy = (chunk.len() as u64).min(remaining) as usize;
            result.extend_from_slice(&chunk[..to_copy]);
            if result.len() as u64 >= target_size { break; }
            if mini_sid as usize >= mini_fat.len() { break; }
            let next = mini_fat[mini_sid as usize];
            if next == 0xFFFF_FFFE || next == 0xFFFF_FFFF { break; }
            mini_sid = next;
        }
        Some(result)
    } else {
        // Regular FAT stream (existing logic)
        let mut result = Vec::new();
        let mut sid = target_start_sid;
        loop {
            let offset = cfb_sector_offset(sid, sector_size);
            if offset + sector_size > data.len() { break; }
            let chunk = &data[offset..offset + sector_size];
            let remaining = target_size.saturating_sub(result.len() as u64);
            if remaining == 0 { break; }
            let to_copy = (chunk.len() as u64).min(remaining) as usize;
            result.extend_from_slice(&chunk[..to_copy]);
            if result.len() as u64 >= target_size { break; }
            if sid as usize >= fat.len() { break; }
            let next = fat[sid as usize];
            if next == 0xFFFF_FFFE || next == 0xFFFF_FFFF { break; }
            sid = next;
        }

        if result.is_empty() && target_size > 0 {
            return None;
        }
        Some(result)
    }
}

fn extract_vba_from_ole_enhanced(
    bin: &[u8],
    streams: &[String],
    macros: &mut Vec<crate::core::VbaMacro>,
) {
    let text = String::from_utf8_lossy(bin);

    // Try to extract module names from PROJECT stream's [Workspace] section
    if let Some(workspace_pos) = text.find("[Workspace]") {
        let section_start = workspace_pos + "[Workspace]".len();
        let section_end = text[section_start..]
            .find('[')
            .map_or(text.len(), |p| section_start + p);
        let section = &text[section_start..section_end];

        for line in section.lines() {
            let trimmed = line.trim();
            if trimmed.contains('=') && !trimmed.starts_with(';') {
                let module_name = trimmed.split('=').next().unwrap_or("").trim();
                if !module_name.is_empty()
                    && module_name != "ThisDocument"
                    && module_name != "ThisWorkbook"
                {
                    macros.push(crate::core::VbaMacro {
                        module_name: module_name.to_string(),
                        code: "Module extracted from PROJECT stream".to_string(),
                        is_auto_open: false,
                    });
                }
            }
        }
    }

    // Fallback: use stream names (VBA/Module1, etc.)
    if macros.is_empty() {
        for stream in streams {
            if stream.starts_with("VBA/")
                && stream != "VBA/dir"
                && stream != "VBA/PROJECT"
                && stream != "VBA/_VBA_PROJECT"
            {
                let module_name = stream.trim_start_matches("VBA/").to_string();
                macros.push(crate::core::VbaMacro {
                    module_name,
                    code: "Module stream detected in vbaProject.bin".to_string(),
                    is_auto_open: false,
                });
            }
        }
    }

    // Detect auto-open keywords across the entire vbaProject.bin
    let lower = text.to_ascii_lowercase();
    let has_auto = lower.contains("autoopen")
        || lower.contains("document_open")
        || lower.contains("autoexec")
        || lower.contains("workbook_open");
    for m in macros.iter_mut() {
        m.is_auto_open = has_auto;
    }

    // Try to read and decompress actual module stream content
    for m in macros.iter_mut() {
        let stream_name = format!("VBA/{}", m.module_name);
        if streams.contains(&stream_name) {
            if let Some(raw) = read_cfb_stream(bin, &stream_name) {
                let decompressed = decompress_vba_stream(&raw);
                let code = String::from_utf8_lossy(&decompressed);
                let trimmed = if code.len() > 2000 {
                    &code[..2000]
                } else {
                    &code
                };
                m.code = trimmed.to_string();
            }
        }
    }

    if macros.is_empty() && has_auto {
        macros.push(crate::core::VbaMacro {
            module_name: "unknown".to_string(),
            code: "Auto-execution keywords detected in vbaProject.bin".to_string(),
            is_auto_open: true,
        });
    }
}

fn decompress_vba_stream(data: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    let mut buf = [0x20u8; 4096];
    let mut buf_pos = 0usize;
    let mut i = 0usize;

    while i < data.len() {
        let chunk_header = data[i];
        i += 1;

        if chunk_header == 0x00 {
            break;
        }

        if chunk_header == 0x01 {
            let chunk_size = 4096.min(data.len().saturating_sub(i));
            for &b in &data[i..i + chunk_size] {
                output.push(b);
                buf[buf_pos] = b;
                buf_pos = (buf_pos + 1) % 4096;
            }
            i += chunk_size;
            continue;
        }

        let token_count = ((chunk_header & 0x0F) as usize) + 1;
        let is_compressed = (chunk_header & 0x80) != 0;

        if !is_compressed {
            for &b in &data[i..] {
                output.push(b);
                buf[buf_pos] = b;
                buf_pos = (buf_pos + 1) % 4096;
            }
            break;
        }

        for _ in 0..token_count {
            if i >= data.len() {
                break;
            }
            let token = data[i];
            i += 1;

            if (token & 1) == 0 {
                if i >= data.len() {
                    break;
                }
                let b = data[i];
                i += 1;
                output.push(b);
                buf[buf_pos] = b;
                buf_pos = (buf_pos + 1) % 4096;
            } else {
                if i >= data.len() {
                    break;
                }
                let token2 = data[i];
                i += 1;
                let copy_info = u16::from(token) | (u16::from(token2) << 8);
                let length = ((copy_info >> 12) as usize) + 3;
                let offset = (copy_info & 0x0FFF) as usize;

                for _ in 0..length {
                    let b = buf[offset % 4096];
                    output.push(b);
                    buf[buf_pos] = b;
                    buf_pos = (buf_pos + 1) % 4096;
                }
            }
        }
    }

    output
}
