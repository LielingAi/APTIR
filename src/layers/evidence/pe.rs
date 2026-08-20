use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, Mnemonic, Register};

use crate::core::{CfgSummary, DecodedInstruction, MemoryAccessInfo, ParsedSample, PeAnalysis};

use crate::layers::pe_cfg::{build_cfg, identify_functions, scan_trampoline_patterns};

use crate::layers::evidence::common::{MAX_STRING_SCAN_SIZE, extract_printable_strings, extract_pe_ttps, shannon_entropy};

pub fn parse_pe_stub(bytes: &[u8]) -> ParsedSample {
    let scan_data = if bytes.len() > MAX_STRING_SCAN_SIZE {
        &bytes[..MAX_STRING_SCAN_SIZE]
    } else {
        bytes
    };
    let strings = extract_printable_strings(scan_data);

    // Parse PE headers for structural analysis
    let pe_info = parse_pe_headers(bytes);

    let mut analysis = PeAnalysis {
        imports: pe_info.imports,
        suspicious_apis: pe_info.suspicious_apis,
        resources: pe_info.resources,
        strings,
        is_packed: pe_info.is_packed,
        packer_hint: pe_info.packer_hint,
        sections: pe_info.sections,
        entry_point: pe_info.entry_point,
        compile_time: pe_info.compile_time,
        overlay_entropy: pe_info.overlay_entropy,
        llm_assessment: None,
        static_ttps: Vec::new(),
        import_entries: pe_info.import_entries,
        export_entries: pe_info.export_entries,
        ..Default::default()
    };

    // Disassemble executable sections with iced-x86
    let mut all_instructions = Vec::new();
    for sec in &analysis.sections {
        if sec.is_executable {
            let start = sec.raw_addr as usize;
            let end = (start + sec.raw_size as usize).min(bytes.len());
            if start < bytes.len() {
                let bitness = if pe_info.is_64bit { 64 } else { 32 };
                let insn = disassemble_with_iced(&bytes[start..end], bitness, u64::from(sec.raw_addr));
                all_instructions.extend(insn);
            }
        }
    }
    let shellcode_patterns = detect_shellcode_sequences(&all_instructions);
    for p in shellcode_patterns {
        analysis.suspicious_apis.push(p);
    }
    analysis.disassembled_instructions = all_instructions;

    // ROP gadget scan across all sections
    let mut total_gadgets = 0;
    let mut has_stack_pivot = false;
    for sec in &analysis.sections {
        if sec.raw_addr as usize + sec.raw_size as usize <= bytes.len() {
            let sec_data = &bytes[sec.raw_addr as usize..(sec.raw_addr + sec.raw_size) as usize];
            let bitness = if pe_info.is_64bit { 64 } else { 32 };
            let gadgets = crate::layers::vulnerability::scan_rop_gadgets_iced(sec_data, u64::from(sec.raw_addr), bitness);
            total_gadgets += gadgets.len();
            if gadgets.iter().any(|g| g.description.contains("xchg")) {
                has_stack_pivot = true;
            }
        }
    }
    analysis.rop_gadget_count = total_gadgets;
    analysis.has_stack_pivot = has_stack_pivot;

    // CFG reconstruction, function boundary identification, and API hook detection
    let mut cfg_blocks = Vec::new();
    let mut functions = Vec::new();
    let mut hook_findings = Vec::new();

    for sec in &analysis.sections {
        if sec.is_executable {
            let start = sec.raw_addr as usize;
            let end = (start + sec.raw_size as usize).min(bytes.len());
            if start < bytes.len() && end > start {
                let bitness = if pe_info.is_64bit { 64 } else { 32 };
                let sec_data = &bytes[start..end];
                let base = u64::from(sec.raw_addr);

                let cfg = build_cfg(sec_data, bitness, base);
                let funcs = identify_functions(&cfg);
                let hooks = scan_trampoline_patterns(sec_data, bitness, base);

                cfg_blocks.extend(cfg);
                functions.extend(funcs);
                hook_findings.extend(hooks);
            }
        }
    }

    analysis.cfg_summary = Some(CfgSummary {
        block_count: cfg_blocks.len(),
        function_count: functions.len(),
        hook_count: hook_findings.len(),
        suspicious_functions: functions.iter().filter(|f| !f.is_prologue_identified).count(),
    });

    analysis.static_ttps = extract_pe_ttps(&analysis);
    ParsedSample::Pe(analysis)
}
#[derive(Default)]
struct PeInfo {
    imports: Vec<String>,
    import_entries: Vec<crate::core::ImportEntry>,
    export_entries: Vec<crate::core::ExportEntry>,
    suspicious_apis: Vec<String>,
    resources: Vec<crate::core::PeResource>,
    is_packed: bool,
    packer_hint: Option<String>,
    sections: Vec<crate::core::PeSection>,
    entry_point: u64,
    compile_time: u64,
    overlay_entropy: f32,
    is_64bit: bool,
}

fn parse_pe_headers(bytes: &[u8]) -> PeInfo {
    let mut info = PeInfo::default();
    if bytes.len() < 64 {
        return info;
    }

    // DOS header: e_magic = 'MZ'
    if bytes[0..2] != [0x4D, 0x5A] {
        return info;
    }

    let e_lfanew = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    if e_lfanew + 24 > bytes.len() {
        return info;
    }

    // PE signature
    if &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return info;
    }

    // COFF header
    let coff_offset = e_lfanew + 4;
    let num_sections = u16::from_le_bytes([bytes[coff_offset + 2], bytes[coff_offset + 3]]);
    info.compile_time = u64::from(u32::from_le_bytes([bytes[coff_offset + 4], bytes[coff_offset + 5], bytes[coff_offset + 6], bytes[coff_offset + 7]]));
    let optional_header_size = u16::from_le_bytes([bytes[coff_offset + 16], bytes[coff_offset + 17]]) as usize;

    let optional_offset = coff_offset + 20;
    if optional_offset + 2 > bytes.len() {
        return info;
    }
    let magic = u16::from_le_bytes([bytes[optional_offset], bytes[optional_offset + 1]]);
    let is_pe32_plus = magic == 0x20B;
    info.is_64bit = is_pe32_plus;

    let (imports, import_entries) = parse_pe_imports(bytes, e_lfanew, is_pe32_plus);
    info.imports = imports;
    info.import_entries = import_entries;
    info.export_entries = parse_pe_exports(bytes, e_lfanew, is_pe32_plus);

    let suspicious_apis = ["VirtualProtectEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "LoadLibraryA", "WinExec", "ShellExecuteA"];
    for api in &suspicious_apis {
        if info.imports.iter().any(|imp| imp.contains(api)) {
            info.suspicious_apis.push(format!("suspicious import: {api}"));
        }
    }

    // Entry point
    if optional_offset + 16 + 4 <= bytes.len() {
        info.entry_point = u64::from(u32::from_le_bytes([
            bytes[optional_offset + 16],
            bytes[optional_offset + 17],
            bytes[optional_offset + 18],
            bytes[optional_offset + 19],
        ]));
    }

    // Section table
    let section_table_offset = optional_offset + optional_header_size;
    let mut max_raw_end = 0usize;

    for i in 0..num_sections {
        let sec_offset = section_table_offset + (i as usize) * 40;
        if sec_offset + 40 > bytes.len() {
            break;
        }

        let name = std::str::from_utf8(&bytes[sec_offset..sec_offset + 8])
            .unwrap_or("")
            .trim_end_matches('\0')
            .to_string();
        let virtual_size = u32::from_le_bytes([bytes[sec_offset + 8], bytes[sec_offset + 9], bytes[sec_offset + 10], bytes[sec_offset + 11]]);
        let raw_size = u32::from_le_bytes([bytes[sec_offset + 16], bytes[sec_offset + 17], bytes[sec_offset + 18], bytes[sec_offset + 19]]);
        let raw_addr = u32::from_le_bytes([bytes[sec_offset + 20], bytes[sec_offset + 21], bytes[sec_offset + 22], bytes[sec_offset + 23]]);
        let characteristics = u32::from_le_bytes([bytes[sec_offset + 36], bytes[sec_offset + 37], bytes[sec_offset + 38], bytes[sec_offset + 39]]);

        let is_executable = (characteristics & 0x2000_0000) != 0;
        let is_writable = (characteristics & 0x8000_0000) != 0;

        let raw_end = (raw_addr as usize) + (raw_size as usize);
        if raw_end > max_raw_end {
            max_raw_end = raw_end;
        }

        let entropy = if raw_addr as usize + raw_size as usize <= bytes.len() {
            shannon_entropy(&bytes[raw_addr as usize..raw_addr as usize + raw_size as usize])
        } else {
            0.0
        };

        info.sections.push(crate::core::PeSection {
            name,
            virtual_size,
            raw_size,
            raw_addr,
            entropy,
            characteristics,
            is_executable,
            is_writable,
        });
    }

    // Detect packed sections (.text with high entropy)
    for sec in &info.sections {
        if sec.name == ".text" && sec.entropy > 7.0 {
            info.is_packed = true;
            info.packer_hint = Some(format!(".text entropy {:.2}", sec.entropy));
        }
        if sec.is_writable && sec.is_executable {
            info.suspicious_apis.push(format!("WX section: {}", sec.name));
        }
    }

    // Overlay entropy
    if max_raw_end > 0 && max_raw_end < bytes.len() {
        info.overlay_entropy = shannon_entropy(&bytes[max_raw_end..]);
        if info.overlay_entropy > 7.0 {
            info.is_packed = true;
            info.packer_hint = info.packer_hint.or_else(|| Some("high-entropy overlay".to_string()));
        }
    }

    info
}
pub(crate) fn disassemble_with_iced(data: &[u8], bitness: u32, base_addr: u64) -> Vec<DecodedInstruction> {
    let mut decoder = Decoder::new(bitness, data, DecoderOptions::NONE);
    decoder.set_ip(base_addr);
    let mut instructions = Vec::new();
    while decoder.can_decode() {
        let mut insn = Instruction::default();
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            break;
        }
        instructions.push(DecodedInstruction {
            address: insn.ip(),
            bytes: data[decoder.position() - insn.len()..decoder.position()].to_vec(),
            mnemonic: format!("{:?}", insn.mnemonic()).to_lowercase(),
            operands: format_operands(&insn),
            is_branch: is_branch_instruction(&insn),
            memory_access: extract_memory_access(&insn),
        });
    }
    instructions
}

fn format_operands(insn: &Instruction) -> String {
    let mut formatter = iced_x86::IntelFormatter::new();
    let mut output = String::new();
    formatter.format(insn, &mut output);
    output
}

fn is_branch_instruction(insn: &Instruction) -> bool {
    matches!(
        insn.mnemonic(),
        Mnemonic::Call
            | Mnemonic::Jmp
            | Mnemonic::Je
            | Mnemonic::Jne
            | Mnemonic::Jg
            | Mnemonic::Jl
            | Mnemonic::Jge
            | Mnemonic::Jle
            | Mnemonic::Ja
            | Mnemonic::Jb
            | Mnemonic::Jae
            | Mnemonic::Jbe
            | Mnemonic::Jo
            | Mnemonic::Jno
            | Mnemonic::Js
            | Mnemonic::Jns
            | Mnemonic::Jp
            | Mnemonic::Jnp
            | Mnemonic::Jcxz
            | Mnemonic::Jecxz
            | Mnemonic::Jrcxz
    )
}

fn extract_memory_access(insn: &Instruction) -> Option<MemoryAccessInfo> {
    for i in 0..insn.op_count() {
        if insn.op_kind(i) == iced_x86::OpKind::Memory {
            return Some(MemoryAccessInfo {
                base: if insn.memory_base() == Register::None {
                    None
                } else {
                    Some(format!("{:?}", insn.memory_base()).to_lowercase())
                },
                index: if insn.memory_index() == Register::None {
                    None
                } else {
                    Some(format!("{:?}", insn.memory_index()).to_lowercase())
                },
                displacement: insn.memory_displacement64() as i64,
                size: insn.memory_size().size() as u32,
            });
        }
    }
    None
}

pub(crate) fn detect_shellcode_sequences(instructions: &[DecodedInstruction]) -> Vec<String> {
    let mut patterns = Vec::new();

    // PEB→LDR traversal
    let peb_idx = instructions.iter().position(|d| {
        d.operands.contains("fs:[30h]") || d.operands.contains("gs:[60h]")
    });
    if let Some(idx) = peb_idx {
        let window = &instructions[idx..(idx + 6).min(instructions.len())];
        let deref_count = window
            .iter()
            .filter(|d| d.operands.contains("[eax+") || d.operands.contains("[rax+"))
            .count();
        if deref_count >= 2 {
            patterns.push("PEB→LDR module list traversal sequence".to_string());
        }
    }

    // GetPC + decode loop
    let env_idx = instructions
        .iter()
        .position(|d| d.mnemonic == "fnstenv" || d.mnemonic == "fstenv");
    if let Some(idx) = env_idx {
        let window = &instructions[idx..(idx + 6).min(instructions.len())];
        if window.iter().any(|d| d.mnemonic == "xor" && d.operands.contains('['))
            || window.iter().any(|d| d.mnemonic == "add" && d.operands.contains('['))
        {
            patterns.push("GetPC + memory decode loop sequence".to_string());
        }
    }

    // Stack string building
    let mut max_consecutive_pushes = 0;
    let mut current_pushes = 0;
    for d in instructions {
        if d.mnemonic == "push" {
            current_pushes += 1;
            max_consecutive_pushes = max_consecutive_pushes.max(current_pushes);
        } else {
            current_pushes = 0;
        }
    }
    if max_consecutive_pushes >= 3 {
        patterns.push(format!(
            "Stack string building ({max_consecutive_pushes} consecutive pushes)"
        ));
    }

    // GetPC pattern: call next instruction
    for (i, insn) in instructions.iter().enumerate() {
        if insn.mnemonic == "call" && i + 1 < instructions.len() {
            let next = &instructions[i + 1];
            if next.address == insn.address + insn.bytes.len() as u64 {
                patterns.push(format!("GetPC pattern at 0x{:x}", insn.address));
            }
        }
        // Direct syscall
        if (insn.mnemonic == "syscall" || insn.mnemonic == "sysenter") && i > 0
            && instructions[i - 1].mnemonic == "mov"
                && instructions[i - 1].operands.contains("eax")
            {
                patterns.push(format!("Direct syscall at 0x{:x}", insn.address));
            }
        // PEB access (individual)
        if insn.mnemonic == "mov" && insn.operands.contains("fs:[30h]") {
            patterns.push(format!("PEB access at 0x{:x}", insn.address));
        }
        if insn.mnemonic == "mov" && insn.operands.contains("gs:[60h]") {
            patterns.push(format!("PEB64 access at 0x{:x}", insn.address));
        }
    }

    // NOP sled detection
    let mut nop_count = 0;
    let mut max_nop_run = 0;
    for insn in instructions {
        if insn.mnemonic == "nop" {
            nop_count += 1;
            max_nop_run = max_nop_run.max(nop_count);
        } else {
            nop_count = 0;
        }
    }
    if max_nop_run >= 8 {
        patterns.push(format!("NOP sled ({max_nop_run} nops)"));
    }

    patterns
}

fn parse_pe_imports(bytes: &[u8], e_lfanew: usize, is_pe32_plus: bool) -> (Vec<String>, Vec<crate::core::ImportEntry>) {
    let mut imports = Vec::new();
    let mut import_entries = Vec::new();
    let optional_offset = e_lfanew + 4 + 20;

    let data_dir_offset = if is_pe32_plus {
        optional_offset + 112
    } else {
        optional_offset + 104
    };

    if data_dir_offset + 8 > bytes.len() {
        return (imports, import_entries);
    }

    let import_dir_rva = u32::from_le_bytes([bytes[data_dir_offset], bytes[data_dir_offset+1], bytes[data_dir_offset+2], bytes[data_dir_offset+3]]);
    let import_dir_size = u32::from_le_bytes([bytes[data_dir_offset+4], bytes[data_dir_offset+5], bytes[data_dir_offset+6], bytes[data_dir_offset+7]]);

    if import_dir_rva == 0 || import_dir_size == 0 {
        return (imports, import_entries);
    }

    let num_sections = u16::from_le_bytes([bytes[e_lfanew + 4 + 2], bytes[e_lfanew + 4 + 3]]);
    let optional_header_size = u16::from_le_bytes([bytes[e_lfanew + 4 + 16], bytes[e_lfanew + 4 + 17]]) as usize;
    let section_table_offset = optional_offset + optional_header_size;

    let rva_to_offset = |rva: u32| -> Option<usize> {
        for i in 0..num_sections {
            let sec_off = section_table_offset + (i as usize) * 40;
            let virtual_addr = u32::from_le_bytes([bytes[sec_off + 12], bytes[sec_off + 13], bytes[sec_off + 14], bytes[sec_off + 15]]);
            let raw_addr = u32::from_le_bytes([bytes[sec_off + 20], bytes[sec_off + 21], bytes[sec_off + 22], bytes[sec_off + 23]]);
            let raw_size = u32::from_le_bytes([bytes[sec_off + 16], bytes[sec_off + 17], bytes[sec_off + 18], bytes[sec_off + 19]]);
            if rva >= virtual_addr && rva < virtual_addr + raw_size {
                return Some((rva - virtual_addr + raw_addr) as usize);
            }
        }
        None
    };

    let Some(mut iid_offset) = rva_to_offset(import_dir_rva) else {
        return (imports, import_entries);
    };

    loop {
        if iid_offset + 20 > bytes.len() {
            break;
        }
        let original_first_thunk = u32::from_le_bytes([bytes[iid_offset], bytes[iid_offset+1], bytes[iid_offset+2], bytes[iid_offset+3]]);
        let name_rva = u32::from_le_bytes([bytes[iid_offset+12], bytes[iid_offset+13], bytes[iid_offset+14], bytes[iid_offset+15]]);
        let first_thunk = u32::from_le_bytes([bytes[iid_offset+16], bytes[iid_offset+17], bytes[iid_offset+18], bytes[iid_offset+19]]);

        if name_rva == 0 {
            break;
        }

        let Some(dll_name_offset) = rva_to_offset(name_rva) else {
            iid_offset += 20;
            continue;
        };
        let dll_name = std::str::from_utf8(&bytes[dll_name_offset..])
            .ok()
            .and_then(|s| s.split('\0').next())
            .unwrap_or("unknown")
            .to_ascii_lowercase();

        if !dll_name.is_empty() {
            imports.push(dll_name.clone());
        }

        let int_rva_table = if original_first_thunk != 0 { original_first_thunk } else { first_thunk };
        let iat_rva = first_thunk;

        let Some(int_offset) = rva_to_offset(int_rva_table) else {
            iid_offset += 20;
            continue;
        };
        let Some(iat_offset) = rva_to_offset(iat_rva) else {
            iid_offset += 20;
            continue;
        };

        let mut thunk_idx = 0;
        loop {
            if is_pe32_plus {
                let thunk_off = int_offset + thunk_idx * 8;
                let iat_thunk_off = iat_offset + thunk_idx * 8;
                if thunk_off + 8 > bytes.len() || iat_thunk_off + 8 > bytes.len() { break; }

                let int_thunk = u64::from_le_bytes([
                    bytes[thunk_off], bytes[thunk_off+1], bytes[thunk_off+2], bytes[thunk_off+3],
                    bytes[thunk_off+4], bytes[thunk_off+5], bytes[thunk_off+6], bytes[thunk_off+7]
                ]);
                let iat_thunk = u64::from_le_bytes([
                    bytes[iat_thunk_off], bytes[iat_thunk_off+1], bytes[iat_thunk_off+2], bytes[iat_thunk_off+3],
                    bytes[iat_thunk_off+4], bytes[iat_thunk_off+5], bytes[iat_thunk_off+6], bytes[iat_thunk_off+7]
                ]);

                if int_thunk == 0 && iat_thunk == 0 { break; }

                let int_name = resolve_thunk_name(int_thunk, bytes, &rva_to_offset);
                let iat_name = resolve_thunk_name(iat_thunk, bytes, &rva_to_offset);

                let chosen = int_name.as_ref().or(iat_name.as_ref());
                let (func_name, ordinal) = match chosen {
                    Some((name, ord)) => {
                        imports.push(format!("{dll_name}!{name}"));
                        (name.clone(), *ord)
                    }
                    None => ("unknown".to_string(), None),
                };

                import_entries.push(crate::core::ImportEntry {
                    dll_name: dll_name.clone(),
                    func_name,
                    ordinal,
                    int_rva: int_thunk,
                    iat_rva: iat_thunk,
                    iat_slot_rva: u64::from(iat_rva) + (thunk_idx * 8) as u64,
                });
            } else {
                let thunk_off = int_offset + thunk_idx * 4;
                let iat_thunk_off = iat_offset + thunk_idx * 4;
                if thunk_off + 4 > bytes.len() || iat_thunk_off + 4 > bytes.len() { break; }

                let int_thunk = u32::from_le_bytes([bytes[thunk_off], bytes[thunk_off+1], bytes[thunk_off+2], bytes[thunk_off+3]]);
                let iat_thunk = u32::from_le_bytes([bytes[iat_thunk_off], bytes[iat_thunk_off+1], bytes[iat_thunk_off+2], bytes[iat_thunk_off+3]]);

                if int_thunk == 0 && iat_thunk == 0 { break; }

                let int_name = resolve_thunk_name_32(int_thunk, bytes, &rva_to_offset);
                let iat_name = resolve_thunk_name_32(iat_thunk, bytes, &rva_to_offset);

                let chosen = int_name.as_ref().or(iat_name.as_ref());
                let (func_name, ordinal) = match chosen {
                    Some((name, ord)) => {
                        imports.push(format!("{dll_name}!{name}"));
                        (name.clone(), *ord)
                    }
                    None => ("unknown".to_string(), None),
                };

                import_entries.push(crate::core::ImportEntry {
                    dll_name: dll_name.clone(),
                    func_name,
                    ordinal,
                    int_rva: u64::from(int_thunk),
                    iat_rva: u64::from(iat_thunk),
                    iat_slot_rva: u64::from(iat_rva) + (thunk_idx * 4) as u64,
                });
            }
            thunk_idx += 1;
        }

        iid_offset += 20;
    }

    (imports, import_entries)
}

fn resolve_thunk_name_32(thunk_val: u32, bytes: &[u8], rva_to_offset: &dyn Fn(u32) -> Option<usize>) -> Option<(String, Option<u16>)> {
    if thunk_val == 0 {
        return None;
    }
    if (thunk_val & 0x8000_0000) != 0 {
        let ord = (thunk_val & 0xFFFF) as u16;
        return Some((format!("ordinal_{ord}"), Some(ord)));
    }
    let name_rva = thunk_val & 0x7FFF_FFFF;
    let name_off = rva_to_offset(name_rva)?;
    if name_off + 2 > bytes.len() {
        return None;
    }
    let func_name = std::str::from_utf8(&bytes[name_off+2..])
        .ok()
        .and_then(|s| s.split('\0').next())
        .unwrap_or("unknown")
        .to_string();
    Some((func_name, None))
}

fn resolve_thunk_name(thunk_val: u64, bytes: &[u8], rva_to_offset: &dyn Fn(u32) -> Option<usize>) -> Option<(String, Option<u16>)> {
    if thunk_val == 0 {
        return None;
    }
    if (thunk_val & 0x8000_0000_0000_0000) != 0 {
        let ord = (thunk_val & 0xFFFF) as u16;
        return Some((format!("ordinal_{ord}"), Some(ord)));
    }
    let name_rva = (thunk_val & 0x7FFF_FFFF_FFFF_FFFF) as u32;
    let name_off = rva_to_offset(name_rva)?;
    if name_off + 2 > bytes.len() {
        return None;
    }
    let func_name = std::str::from_utf8(&bytes[name_off+2..])
        .ok()
        .and_then(|s| s.split('\0').next())
        .unwrap_or("unknown")
        .to_string();
    Some((func_name, None))
}

fn parse_pe_exports(bytes: &[u8], e_lfanew: usize, is_pe32_plus: bool) -> Vec<crate::core::ExportEntry> {
    let mut exports = Vec::new();
    let optional_offset = e_lfanew + 4 + 20;

    let data_dir_offset = if is_pe32_plus {
        optional_offset + 112
    } else {
        optional_offset + 104
    };

    if data_dir_offset + 8 > bytes.len() {
        return exports;
    }

    let export_dir_rva = u32::from_le_bytes([bytes[data_dir_offset], bytes[data_dir_offset+1], bytes[data_dir_offset+2], bytes[data_dir_offset+3]]);
    let export_dir_size = u32::from_le_bytes([bytes[data_dir_offset+4], bytes[data_dir_offset+5], bytes[data_dir_offset+6], bytes[data_dir_offset+7]]);

    if export_dir_rva == 0 || export_dir_size == 0 {
        return exports;
    }

    let num_sections = u16::from_le_bytes([bytes[e_lfanew + 4 + 2], bytes[e_lfanew + 4 + 3]]);
    let optional_header_size = u16::from_le_bytes([bytes[e_lfanew + 4 + 16], bytes[e_lfanew + 4 + 17]]) as usize;
    let section_table_offset = optional_offset + optional_header_size;

    let rva_to_offset = |rva: u32| -> Option<usize> {
        for i in 0..num_sections {
            let sec_off = section_table_offset + (i as usize) * 40;
            let virtual_addr = u32::from_le_bytes([bytes[sec_off + 12], bytes[sec_off + 13], bytes[sec_off + 14], bytes[sec_off + 15]]);
            let raw_addr = u32::from_le_bytes([bytes[sec_off + 20], bytes[sec_off + 21], bytes[sec_off + 22], bytes[sec_off + 23]]);
            let raw_size = u32::from_le_bytes([bytes[sec_off + 16], bytes[sec_off + 17], bytes[sec_off + 18], bytes[sec_off + 19]]);
            if rva >= virtual_addr && rva < virtual_addr + raw_size {
                return Some((rva - virtual_addr + raw_addr) as usize);
            }
        }
        None
    };

    let Some(export_offset) = rva_to_offset(export_dir_rva) else {
        return exports;
    };

    if export_offset + 40 > bytes.len() {
        return exports;
    }

    let num_functions = u32::from_le_bytes([bytes[export_offset + 20], bytes[export_offset + 21], bytes[export_offset + 22], bytes[export_offset + 23]]);
    let num_names = u32::from_le_bytes([bytes[export_offset + 24], bytes[export_offset + 25], bytes[export_offset + 26], bytes[export_offset + 27]]);
    let addr_of_functions = u32::from_le_bytes([bytes[export_offset + 28], bytes[export_offset + 29], bytes[export_offset + 30], bytes[export_offset + 31]]);
    let addr_of_names = u32::from_le_bytes([bytes[export_offset + 32], bytes[export_offset + 33], bytes[export_offset + 34], bytes[export_offset + 35]]);
    let addr_of_name_ordinals = u32::from_le_bytes([bytes[export_offset + 36], bytes[export_offset + 37], bytes[export_offset + 38], bytes[export_offset + 39]]);
    let ordinal_base = u32::from_le_bytes([bytes[export_offset + 16], bytes[export_offset + 17], bytes[export_offset + 18], bytes[export_offset + 19]]);

    let Some(func_table_offset) = rva_to_offset(addr_of_functions) else { return exports; };
    let Some(name_table_offset) = rva_to_offset(addr_of_names) else { return exports; };
    let Some(ordinal_table_offset) = rva_to_offset(addr_of_name_ordinals) else { return exports; };

    for i in 0..num_names {
        let name_rva_off = name_table_offset + (i as usize) * 4;
        if name_rva_off + 4 > bytes.len() { break; }
        let name_rva = u32::from_le_bytes([bytes[name_rva_off], bytes[name_rva_off+1], bytes[name_rva_off+2], bytes[name_rva_off+3]]);

        let func_name = if let Some(name_off) = rva_to_offset(name_rva) {
            std::str::from_utf8(&bytes[name_off..])
                .ok()
                .and_then(|s| s.split('\0').next())
                .unwrap_or("unknown")
                .to_string()
        } else {
            "unknown".to_string()
        };

        let ord_off = ordinal_table_offset + (i as usize) * 2;
        if ord_off + 2 > bytes.len() { break; }
        let ord_idx = u32::from(u16::from_le_bytes([bytes[ord_off], bytes[ord_off+1]]));

        if ord_idx >= num_functions {
            continue;
        }

        let func_rva_off = func_table_offset + (ord_idx as usize) * 4;
        if func_rva_off + 4 > bytes.len() { continue; }
        let func_rva = u64::from(u32::from_le_bytes([bytes[func_rva_off], bytes[func_rva_off+1], bytes[func_rva_off+2], bytes[func_rva_off+3]]));

        let forwarder = if func_rva >= u64::from(export_dir_rva) && func_rva < u64::from(export_dir_rva + export_dir_size) {
            if let Some(fwd_off) = rva_to_offset(func_rva as u32) {
                std::str::from_utf8(&bytes[fwd_off..])
                    .ok()
                    .and_then(|s| s.split('\0').next())
                    .map(std::string::ToString::to_string)
            } else {
                None
            }
        } else {
            None
        };

        exports.push(crate::core::ExportEntry {
            func_name,
            ordinal: ordinal_base + ord_idx,
            rva: func_rva,
            forwarder,
        });
    }

    exports
}

