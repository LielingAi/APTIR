use crate::core::{ElfAnalysis, ElfSegment, ElfSection, ParsedSample};
use crate::layers::evidence::common::{shannon_entropy, MAX_STRING_SCAN_SIZE, extract_printable_strings, extract_elf_ttps};

#[allow(clippy::similar_names)]
pub fn parse_elf_stub(bytes: &[u8]) -> ParsedSample {
    let mut analysis = ElfAnalysis {
        is_stripped: true,
        ..ElfAnalysis::default()
    };

    if bytes.len() < 52 {
        return ParsedSample::Elf(analysis);
    }
    if &bytes[0..4] != b"\x7fELF" {
        return ParsedSample::Elf(analysis);
    }

    let is_64bit = bytes[4] == 2;
    let is_little_endian = bytes[5] == 1;

    let read_u16 = |offset: usize| -> u16 {
        if offset + 2 > bytes.len() {
            return 0;
        }
        if is_little_endian {
            u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
        } else {
            u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
        }
    };

    let read_u32 = |offset: usize| -> u32 {
        if offset + 4 > bytes.len() {
            return 0;
        }
        if is_little_endian {
            u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]])
        } else {
            u32::from_be_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]])
        }
    };

    let read_u64 = |offset: usize| -> u64 {
        if offset + 8 > bytes.len() {
            return 0;
        }
        if is_little_endian {
            u64::from_le_bytes([
                bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3],
                bytes[offset + 4], bytes[offset + 5], bytes[offset + 6], bytes[offset + 7],
            ])
        } else {
            u64::from_be_bytes([
                bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3],
                bytes[offset + 4], bytes[offset + 5], bytes[offset + 6], bytes[offset + 7],
            ])
        }
    };

    let e_machine = read_u16(18);
    analysis.architecture = match e_machine {
        0x3E => "x86_64".to_string(),
        0x03 => "x86".to_string(),
        0x28 => "arm".to_string(),
        0xB7 => "aarch64".to_string(),
        _ => format!("unknown({e_machine})"),
    };

    let (e_entry, e_phoff, e_shoff, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) =
        if is_64bit {
            if bytes.len() < 64 {
                return ParsedSample::Elf(analysis);
            }
            (
                read_u64(24),
                read_u64(32),
                read_u64(40),
                read_u16(54),
                read_u16(56),
                read_u16(58),
                read_u16(60),
                read_u16(62),
            )
        } else {
            (
                u64::from(read_u32(24)),
                u64::from(read_u32(28)),
                u64::from(read_u32(32)),
                read_u16(42),
                read_u16(44),
                read_u16(46),
                read_u16(48),
                read_u16(50),
            )
        };

    analysis.entry_point = e_entry;

    // Parse program headers
    for i in 0..e_phnum {
        let phoff = e_phoff + u64::from(i) * u64::from(e_phentsize);
        let ph_size = if is_64bit { 56 } else { 32 };
        if phoff as usize + ph_size > bytes.len() {
            break;
        }

        let (p_type, p_flags, p_vaddr, p_memsz) = if is_64bit {
            let p_type = read_u32(phoff as usize);
            let p_flags = read_u32(phoff as usize + 4);
            let p_vaddr = read_u64(phoff as usize + 16);
            let p_memsz = read_u64(phoff as usize + 40);
            (p_type, p_flags, p_vaddr, p_memsz)
        } else {
            let p_type = read_u32(phoff as usize);
            let p_vaddr = u64::from(read_u32(phoff as usize + 8));
            let p_memsz = u64::from(read_u32(phoff as usize + 20));
            let p_flags = read_u32(phoff as usize + 24);
            (p_type, p_flags, p_vaddr, p_memsz)
        };

        let is_executable = (p_flags & 1) != 0;
        let is_writable = (p_flags & 2) != 0;

        let seg_type = match p_type {
            0 => "PT_NULL",
            1 => "PT_LOAD",
            2 => "PT_DYNAMIC",
            3 => "PT_INTERP",
            4 => "PT_NOTE",
            5 => "PT_SHLIB",
            6 => "PT_PHDR",
            _ => "PT_UNKNOWN",
        }
        .to_string();

        let flags = format!(
            "{}{}{}",
            if (p_flags & 4) != 0 { 'R' } else { '-' },
            if is_writable { 'W' } else { '-' },
            if is_executable { 'X' } else { '-' },
        );

        if p_type == 1 && is_executable && is_writable {
            analysis.has_wx_segment = true;
        }

        analysis.segments.push(ElfSegment {
            seg_type,
            flags,
            vaddr: p_vaddr,
            memsz: p_memsz,
            is_executable,
            is_writable,
        });
    }

    // Parse section headers
    let mut str_table_offset: u64 = 0;
    let mut has_str_table = false;

    if e_shoff > 0 && e_shnum > 0 && e_shentsize > 0 {
        let str_hdr_off = e_shoff + u64::from(e_shstrndx) * u64::from(e_shentsize);
        let str_hdr_size = if is_64bit { 64 } else { 40 };
        if str_hdr_off as usize + str_hdr_size <= bytes.len() {
            str_table_offset = if is_64bit {
                read_u64(str_hdr_off as usize + 24)
            } else {
                u64::from(read_u32(str_hdr_off as usize + 16))
            };
            let str_table_size = if is_64bit {
                read_u64(str_hdr_off as usize + 32)
            } else {
                u64::from(read_u32(str_hdr_off as usize + 20))
            };
            has_str_table = str_table_size > 0;
        }

        for i in 0..e_shnum {
            let shoff = e_shoff + u64::from(i) * u64::from(e_shentsize);
            let sh_size_total = if is_64bit { 64 } else { 40 };
            if shoff as usize + sh_size_total > bytes.len() {
                break;
            }

            let sh_name_idx = read_u32(shoff as usize);
            let sh_type = read_u32(shoff as usize + 4);
            let (sh_addr, sh_size) = if is_64bit {
                (read_u64(shoff as usize + 16), read_u64(shoff as usize + 32))
            } else {
                (
                    u64::from(read_u32(shoff as usize + 12)),
                    u64::from(read_u32(shoff as usize + 20)),
                )
            };

            let name = if has_str_table
                && (str_table_offset + u64::from(sh_name_idx)) < bytes.len() as u64
            {
                let name_off = (str_table_offset + u64::from(sh_name_idx)) as usize;
                let end = bytes[name_off..]
                    .iter()
                    .position(|&b| b == 0)
                    .map_or(bytes.len(), |p| name_off + p);
                std::str::from_utf8(&bytes[name_off..end])
                    .unwrap_or("")
                    .to_string()
            } else {
                String::new()
            };

            if name == ".symtab" {
                analysis.is_stripped = false;
            }

            let entropy = if sh_size > 0 && sh_size < 1024 * 1024 {
                let sec_data_off = if is_64bit {
                    read_u64(shoff as usize + 24)
                } else {
                    u64::from(read_u32(shoff as usize + 16))
                };
                if sec_data_off as usize + sh_size as usize <= bytes.len() {
                    f64::from(shannon_entropy(
                        &bytes[sec_data_off as usize..(sec_data_off + sh_size) as usize],
                    ))
                } else {
                    0.0
                }
            } else {
                0.0
            };

            if entropy > 7.0 && sh_size > 256 {
                analysis.high_entropy_sections.push(name.clone());
            }

            let sh_type_str = match sh_type {
                0 => "SHT_NULL",
                1 => "SHT_PROGBITS",
                2 => "SHT_SYMTAB",
                3 => "SHT_STRTAB",
                4 => "SHT_RELA",
                5 => "SHT_HASH",
                6 => "SHT_DYNAMIC",
                7 => "SHT_NOTE",
                8 => "SHT_NOBITS",
                9 => "SHT_REL",
                _ => "SHT_UNKNOWN",
            }
            .to_string();

            analysis.sections.push(ElfSection {
                name,
                sh_type: sh_type_str,
                addr: sh_addr,
                size: sh_size,
                entropy,
            });
        }
    }

    // Extract strings
    let scan_data = if bytes.len() > MAX_STRING_SCAN_SIZE {
        &bytes[..MAX_STRING_SCAN_SIZE]
    } else {
        bytes
    };
    analysis.strings = extract_printable_strings(scan_data);

    // Detect imported functions by scanning strings
    let suspicious = [
        "system", "execve", "socket", "connect", "ptrace", "mmap", "mprotect", "dlopen", "dlsym",
    ];
    for s in &analysis.strings {
        for func in &suspicious {
            if s.value.contains(func) && !analysis.imported_functions.contains(&(*func).to_string()) {
                analysis.imported_functions.push((*func).to_string());
            }
        }
    }

    if analysis.has_wx_segment {
        analysis.suspicious_features.push("wx_segment".to_string());
    }
    if !analysis.high_entropy_sections.is_empty() {
        analysis.suspicious_features.push("high_entropy_sections".to_string());
    }

    analysis.static_ttps = extract_elf_ttps(&analysis);
    ParsedSample::Elf(analysis)
}

// ============================================================================
