use crate::core::{MachoAnalysis, MachoSegment, ParsedSample};
use crate::layers::evidence::common::{MAX_STRING_SCAN_SIZE, extract_printable_strings, extract_macho_ttps};

pub fn parse_macho_stub(bytes: &[u8]) -> ParsedSample {
    let mut analysis = MachoAnalysis::default();

    if bytes.len() < 4 {
        return ParsedSample::Macho(analysis);
    }

    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);

    let (macho_bytes, is_64bit) = match magic {
        0xfeed_facf => (bytes, true),  // MH_MAGIC_64
        0xfeed_face => (bytes, false), // MH_MAGIC
        0xcafe_babe => {
            // FAT_MAGIC
            if bytes.len() < 12 {
                return ParsedSample::Macho(analysis);
            }
            let nfat_arch = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            if nfat_arch == 0 {
                return ParsedSample::Macho(analysis);
            }
            if bytes.len() < 8 + 20 {
                return ParsedSample::Macho(analysis);
            }
            let offset = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
            let size = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
            if offset + size > bytes.len() {
                return ParsedSample::Macho(analysis);
            }
            let inner = &bytes[offset..offset + size];
            if inner.len() < 4 {
                return ParsedSample::Macho(analysis);
            }
            let inner_magic = u32::from_le_bytes([inner[0], inner[1], inner[2], inner[3]]);
            match inner_magic {
                0xfeed_facf => (inner, true),
                0xfeed_face => (inner, false),
                _ => return ParsedSample::Macho(analysis),
            }
        }
        _ => return ParsedSample::Macho(analysis),
    };

    let header_size = if is_64bit { 32 } else { 28 };
    if macho_bytes.len() < header_size {
        return ParsedSample::Macho(analysis);
    }

    let cputype = u32::from_le_bytes([macho_bytes[4], macho_bytes[5], macho_bytes[6], macho_bytes[7]]);
    let filetype =
        u32::from_le_bytes([macho_bytes[12], macho_bytes[13], macho_bytes[14], macho_bytes[15]]);
    let ncmds =
        u32::from_le_bytes([macho_bytes[16], macho_bytes[17], macho_bytes[18], macho_bytes[19]]);

    analysis.architecture = match cputype {
        0x07 => "x86".to_string(),
        0x0100_0007 => "x86_64".to_string(),
        0x0c => "arm".to_string(),
        0x0100_000c => "arm64".to_string(),
        _ => format!("unknown({cputype})"),
    };

    analysis.file_type = match filetype {
        0x02 => "MH_EXECUTE".to_string(),
        0x06 => "MH_DYLIB".to_string(),
        0x08 => "MH_BUNDLE".to_string(),
        _ => format!("unknown({filetype})"),
    };

    let mut cmd_offset = header_size;

    for _ in 0..ncmds {
        if cmd_offset + 8 > macho_bytes.len() {
            break;
        }
        let cmd =
            u32::from_le_bytes([macho_bytes[cmd_offset], macho_bytes[cmd_offset + 1], macho_bytes[cmd_offset + 2], macho_bytes[cmd_offset + 3]]);
        let cmdsize = u32::from_le_bytes([
            macho_bytes[cmd_offset + 4],
            macho_bytes[cmd_offset + 5],
            macho_bytes[cmd_offset + 6],
            macho_bytes[cmd_offset + 7],
        ]) as usize;

        if cmdsize == 0 || cmd_offset + cmdsize > macho_bytes.len() {
            break;
        }

        match cmd {
            0x1 | 0x19 => {
                // LC_SEGMENT / LC_SEGMENT_64
                let segname = std::str::from_utf8(&macho_bytes[cmd_offset + 8..cmd_offset + 24])
                    .unwrap_or("")
                    .trim_end_matches('\0')
                    .to_string();

                let (vmaddr, vmsize, maxprot, initprot) = if cmd == 0x19 {
                    (
                        u64::from_le_bytes([
                            macho_bytes[cmd_offset + 24],
                            macho_bytes[cmd_offset + 25],
                            macho_bytes[cmd_offset + 26],
                            macho_bytes[cmd_offset + 27],
                            macho_bytes[cmd_offset + 28],
                            macho_bytes[cmd_offset + 29],
                            macho_bytes[cmd_offset + 30],
                            macho_bytes[cmd_offset + 31],
                        ]),
                        u64::from_le_bytes([
                            macho_bytes[cmd_offset + 32],
                            macho_bytes[cmd_offset + 33],
                            macho_bytes[cmd_offset + 34],
                            macho_bytes[cmd_offset + 35],
                            macho_bytes[cmd_offset + 36],
                            macho_bytes[cmd_offset + 37],
                            macho_bytes[cmd_offset + 38],
                            macho_bytes[cmd_offset + 39],
                        ]),
                        u32::from_le_bytes([
                            macho_bytes[cmd_offset + 56],
                            macho_bytes[cmd_offset + 57],
                            macho_bytes[cmd_offset + 58],
                            macho_bytes[cmd_offset + 59],
                        ]),
                        u32::from_le_bytes([
                            macho_bytes[cmd_offset + 60],
                            macho_bytes[cmd_offset + 61],
                            macho_bytes[cmd_offset + 62],
                            macho_bytes[cmd_offset + 63],
                        ]),
                    )
                } else {
                    (
                        u64::from(u32::from_le_bytes([
                            macho_bytes[cmd_offset + 24],
                            macho_bytes[cmd_offset + 25],
                            macho_bytes[cmd_offset + 26],
                            macho_bytes[cmd_offset + 27],
                        ])),
                        u64::from(u32::from_le_bytes([
                            macho_bytes[cmd_offset + 28],
                            macho_bytes[cmd_offset + 29],
                            macho_bytes[cmd_offset + 30],
                            macho_bytes[cmd_offset + 31],
                        ])),
                        u32::from_le_bytes([
                            macho_bytes[cmd_offset + 40],
                            macho_bytes[cmd_offset + 41],
                            macho_bytes[cmd_offset + 42],
                            macho_bytes[cmd_offset + 43],
                        ]),
                        u32::from_le_bytes([
                            macho_bytes[cmd_offset + 44],
                            macho_bytes[cmd_offset + 45],
                            macho_bytes[cmd_offset + 46],
                            macho_bytes[cmd_offset + 47],
                        ]),
                    )
                };

                let is_executable = (initprot & 4) != 0;
                let is_writable = (initprot & 2) != 0;

                if is_executable && is_writable {
                    analysis.suspicious_features.push("wx_segment".to_string());
                }

                analysis.segments.push(MachoSegment {
                    name: segname,
                    vmaddr,
                    vmsize,
                    initprot,
                    maxprot,
                    is_executable,
                    is_writable,
                });
            }
            0x0c | 0x18 => {
                // LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB
                if cmd_offset + 24 <= macho_bytes.len() {
                    let name_offset = u32::from_le_bytes([
                        macho_bytes[cmd_offset + 8],
                        macho_bytes[cmd_offset + 9],
                        macho_bytes[cmd_offset + 10],
                        macho_bytes[cmd_offset + 11],
                    ]) as usize;
                    let name_start = cmd_offset + name_offset;
                    if name_start < macho_bytes.len() {
                        let end = macho_bytes[name_start..]
                            .iter()
                            .position(|&b| b == 0)
                            .map_or(macho_bytes.len(), |p| name_start + p);
                        let dylib_name = std::str::from_utf8(&macho_bytes[name_start..end])
                            .unwrap_or("")
                            .to_string();
                        if dylib_name.contains("libcrypto")
                            || dylib_name.contains("libssl")
                            || dylib_name.contains("libpcap")
                        {
                            analysis
                                .suspicious_features
                                .push(format!("suspicious_dylib: {dylib_name}"));
                        }
                        analysis.imported_dylibs.push(dylib_name);
                    }
                }
            }
            0x1d => {
                // LC_CODE_SIGNATURE
                analysis.has_code_signature = true;
            }
            0x21 | 0x2c => {
                // LC_ENCRYPTION_INFO / LC_ENCRYPTION_INFO_64
                if cmd_offset + 20 <= macho_bytes.len() {
                    let cryptid = u32::from_le_bytes([
                        macho_bytes[cmd_offset + 16],
                        macho_bytes[cmd_offset + 17],
                        macho_bytes[cmd_offset + 18],
                        macho_bytes[cmd_offset + 19],
                    ]);
                    if cryptid != 0 {
                        analysis.is_encrypted = true;
                    }
                }
            }
            _ => {}
        }

        cmd_offset += cmdsize;
    }

    if !analysis.has_code_signature {
        analysis.suspicious_features.push("no_code_signature".to_string());
    }
    if analysis.is_encrypted {
        analysis.suspicious_features.push("encrypted".to_string());
    }

    let scan_data = if macho_bytes.len() > MAX_STRING_SCAN_SIZE {
        &macho_bytes[..MAX_STRING_SCAN_SIZE]
    } else {
        macho_bytes
    };
    analysis.strings = extract_printable_strings(scan_data);

    for s in &analysis.strings {
        if s.value.starts_with('_') && s.value.len() > 1 {
            analysis.imported_symbols.push(s.value.clone());
        }
    }
    analysis.imported_symbols.truncate(100);

    analysis.static_ttps = extract_macho_ttps(&analysis);
    ParsedSample::Macho(analysis)
}
