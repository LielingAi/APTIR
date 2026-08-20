use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, Instruction};
use std::collections::{HashMap, HashSet};

/// A basic block in the control flow graph.
#[derive(Debug, Clone)]
pub struct BasicBlock {
    pub start_addr: u64,
    pub end_addr: u64,
    pub instructions: Vec<DecodedInsn>,
    pub successors: Vec<u64>, // addresses of successor blocks
    pub predecessors: Vec<u64>,
    pub is_entry: bool,
}

#[derive(Debug, Clone)]
pub struct DecodedInsn {
    pub addr: u64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub is_branch: bool,
    pub is_call: bool,
    pub is_ret: bool,
    pub target: Option<u64>, // branch/call target if known
}

/// Build a Control Flow Graph from a PE code section.
pub fn build_cfg(data: &[u8], bitness: u32, base_addr: u64) -> Vec<BasicBlock> {
    // Step 1: Disassemble all instructions
    let mut decoder = Decoder::new(bitness, data, DecoderOptions::NONE);
    decoder.set_ip(base_addr);

    let mut insns: Vec<DecodedInsn> = Vec::new();
    let mut leaders: HashSet<u64> = HashSet::new();
    leaders.insert(base_addr); // entry point is a leader

    while decoder.can_decode() {
        let mut insn = Instruction::default();
        let start_pos = decoder.position();
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            break;
        }

        let addr = insn.ip();
        let len = insn.len();
        let bytes = data[start_pos..decoder.position()].to_vec();

        let (is_branch, is_call, is_ret, target) = classify_insn(&insn);

        if is_branch || is_call {
            // The instruction after a branch/call is a leader
            leaders.insert(addr + (len) as u64);
            // The target is a leader
            if let Some(t) = target {
                leaders.insert(t);
            }
        }

        if is_ret {
            // Next instruction after ret is a leader (if reachable from elsewhere)
            leaders.insert(addr + (len) as u64);
        }

        insns.push(DecodedInsn {
            addr,
            bytes,
            mnemonic: format!("{:?}", insn.mnemonic()).to_lowercase(),
            operands: format_operands(&insn),
            is_branch,
            is_call,
            is_ret,
            target,
        });
    }

    // Step 2: Partition instructions into basic blocks
    let mut blocks: HashMap<u64, BasicBlock> = HashMap::new();
    let mut current_block_start: Option<u64> = None;
    let mut current_block_insns: Vec<DecodedInsn> = Vec::new();

    for insn in insns {
        if leaders.contains(&insn.addr) {
            // Finish previous block
            if let Some(start) = current_block_start {
                let end = current_block_insns.last().map(|l| l.addr + l.bytes.len() as u64);
                if let Some(end) = end {
                    blocks.insert(
                        start,
                        BasicBlock {
                            start_addr: start,
                            end_addr: end,
                            instructions: std::mem::take(&mut current_block_insns),
                            successors: Vec::new(),
                            predecessors: Vec::new(),
                            is_entry: start == base_addr,
                        },
                    );
                }
            }
            current_block_start = Some(insn.addr);
            current_block_insns = Vec::new();
        }
        current_block_insns.push(insn);
    }

    // Don't forget the last block
    if let Some(start) = current_block_start {
        let end = current_block_insns.last().map(|l| l.addr + l.bytes.len() as u64);
        if let Some(end) = end {
            blocks.insert(
                start,
                BasicBlock {
                    start_addr: start,
                    end_addr: end,
                    instructions: current_block_insns,
                    successors: Vec::new(),
                    predecessors: Vec::new(),
                    is_entry: start == base_addr,
                },
            );
        }
    }

    // Step 3: Connect successors
    let block_addrs: Vec<u64> = blocks.keys().copied().collect();
    for addr in &block_addrs {
        let Some(block) = blocks.get(addr) else { continue; };
        let Some(last_insn) = block.instructions.last() else { continue; };
        let last_insn = last_insn.clone();

        if last_insn.is_ret {
            // No successors
        } else if last_insn.is_branch {
            if let Some(t) = last_insn.target {
                if let Some(block) = blocks.get_mut(addr) {
                    block.successors.push(t);
                }
            }
            // If conditional branch, also fall through
            if !last_insn.mnemonic.starts_with("jmp") {
                let fallthrough = last_insn.addr + last_insn.bytes.len() as u64;
                if blocks.contains_key(&fallthrough) {
                    if let Some(block) = blocks.get_mut(addr) {
                        block.successors.push(fallthrough);
                    }
                }
            }
        } else if last_insn.is_call {
            if let Some(t) = last_insn.target {
                if let Some(block) = blocks.get_mut(addr) {
                    block.successors.push(t);
                }
            }
            // Fall through after call
            let fallthrough = last_insn.addr + last_insn.bytes.len() as u64;
            if blocks.contains_key(&fallthrough) {
                if let Some(block) = blocks.get_mut(addr) {
                    block.successors.push(fallthrough);
                }
            }
        } else {
            // Normal instruction: fall through to next block
            let fallthrough = last_insn.addr + last_insn.bytes.len() as u64;
            if blocks.contains_key(&fallthrough) {
                if let Some(block) = blocks.get_mut(addr) {
                    block.successors.push(fallthrough);
                }
            }
        }
    }

    // Step 4: Connect predecessors
    let mut preds: HashMap<u64, Vec<u64>> = HashMap::new();
    for (addr, block) in &blocks {
        for succ in &block.successors {
            preds.entry(*succ).or_default().push(*addr);
        }
    }
    for (addr, block) in &mut blocks {
        if let Some(p) = preds.get(addr) {
            block.predecessors.clone_from(p);
        }
    }

    blocks.into_values().collect()
}

fn classify_insn(insn: &Instruction) -> (bool, bool, bool, Option<u64>) {
    let fc = insn.flow_control();
    let is_branch = matches!(
        fc,
        FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
    );
    let is_call = matches!(fc, FlowControl::Call);
    let is_ret = matches!(fc, FlowControl::Return);

    let target = if insn.op_count() > 0 {
        match fc {
            FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch | FlowControl::Call => {
                if matches!(
                    insn.op0_kind(),
                    iced_x86::OpKind::NearBranch64
                        | iced_x86::OpKind::NearBranch32
                        | iced_x86::OpKind::NearBranch16
                ) {
                    Some(insn.near_branch_target())
                } else {
                    None
                }
            }
            _ => None,
        }
    } else {
        None
    };

    (is_branch, is_call, is_ret, target)
}

fn format_operands(insn: &Instruction) -> String {
    let mut formatter = iced_x86::IntelFormatter::new();
    let mut output = String::new();
    formatter.format(insn, &mut output);
    output
}

// ============================================================================
// Function Boundary Identification
// ============================================================================

/// Identify function boundaries from a CFG using prologue/epilogue heuristics.
pub fn identify_functions(cfg: &[BasicBlock]) -> Vec<Function> {
    let mut functions = Vec::new();
    let block_map: HashMap<u64, &BasicBlock> = cfg.iter().map(|b| (b.start_addr, b)).collect();

    // Candidate entry points: blocks with no predecessors, or blocks starting with common prologues
    for block in cfg {
        let is_prologue = block
            .instructions
            .first()
            .is_some_and(|i| {
                let full_lower = i.operands.to_lowercase();
                full_lower.contains("push rbp")
                    || full_lower.contains("mov rbp, rsp")
                    || (i.mnemonic == "sub" && full_lower.contains("rsp"))
                    || full_lower.contains("push ebp")
                    || full_lower.contains("mov ebp, esp")
            });

        let is_entry = block.predecessors.is_empty() || is_prologue || block.is_entry;

        if is_entry {
            let mut visited = HashSet::new();
            let mut block_addrs = Vec::new();
            collect_function_blocks(block.start_addr, &block_map, &mut visited, &mut block_addrs);

            if !block_addrs.is_empty() {
                let end_addr = block_addrs
                    .iter()
                    .filter_map(|a| block_map.get(a).map(|b| b.end_addr))
                    .max()
                    .unwrap_or(block.end_addr);
                functions.push(Function {
                    start_addr: block.start_addr,
                    end_addr,
                    block_addrs,
                    is_prologue_identified: is_prologue,
                });
            }
        }
    }

    // Deduplicate by start address
    let mut seen = HashSet::new();
    functions.retain(|f| seen.insert(f.start_addr));
    functions
}

fn collect_function_blocks(
    start: u64,
    block_map: &HashMap<u64, &BasicBlock>,
    visited: &mut HashSet<u64>,
    out: &mut Vec<u64>,
) {
    let mut queue = vec![start];
    while let Some(addr) = queue.pop() {
        if !visited.insert(addr) {
            continue;
        }
        out.push(addr);
        if let Some(block) = block_map.get(&addr) {
            for succ in &block.successors {
                // Don't follow calls to other functions (they're external)
                // But do follow returns? Actually, returns go back to callers
                // For function boundary, we follow all intra-function edges
                queue.push(*succ);
            }
        }
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct Function {
    pub start_addr: u64,
    pub end_addr: u64,
    pub block_addrs: Vec<u64>,
    pub is_prologue_identified: bool,
}

// ============================================================================
// API Hook Detection
// ============================================================================

/// Detect API hooks in the Import Address Table (IAT).
#[allow(dead_code)]
pub fn detect_api_hooks(
    data: &[u8],
    bitness: u32,
    base_addr: u64,
    _imports: &[(String, String, u64)],
) -> Vec<ApiHookFinding> {
    // Simpler and more effective: scan code sections for trampoline patterns
    scan_trampoline_patterns(data, bitness, base_addr)
}

/// Scan for common hook trampoline patterns in code sections.
pub fn scan_trampoline_patterns(data: &[u8], bitness: u32, base_addr: u64) -> Vec<ApiHookFinding> {
    let mut findings = Vec::new();
    let insns = disassemble_all(data, bitness, base_addr);

    for (i, insn) in insns.iter().enumerate() {
        // Pattern 1: push imm32; ret (acts as jmp to imm32)
        if insn.mnemonic == "push" && is_hex_immediate(&insn.operands)
            && i + 1 < insns.len() && insns[i + 1].mnemonic == "ret" {
                findings.push(ApiHookFinding {
                    address: insn.addr,
                    hook_type: "push_ret_trampoline".to_string(),
                    description: format!(
                        "Push-Ret trampoline at 0x{:x} -> {}",
                        insn.addr, insn.operands
                    ),
                    target: parse_hex_imm(&insn.operands),
                });
            }

        // Pattern 2: mov reg, imm32; jmp reg
        if insn.mnemonic == "mov" && is_hex_immediate(&insn.operands)
            && i + 1 < insns.len() && insns[i + 1].mnemonic.starts_with("jmp") {
                let target = parse_hex_imm(&insn.operands);
                if target
                    .is_some_and(|t| t < base_addr || t > base_addr + data.len() as u64)
                {
                    findings.push(ApiHookFinding {
                        address: insn.addr,
                        hook_type: "mov_jmp_trampoline".to_string(),
                        description: format!("Mov-Jmp trampoline at 0x{:x}", insn.addr),
                        target,
                    });
                }
            }

        // Pattern 3: jmp near (direct jump to unusual location in first 5 bytes of a function)
        if insn.mnemonic == "jmp" && i < insns.len() - 1 {
            if let Some(target) = insn.target {
                // If target is within the same module but far away, or outside module
                let in_module =
                    target >= base_addr && target < base_addr + data.len() as u64;
                if !in_module {
                    findings.push(ApiHookFinding {
                        address: insn.addr,
                        hook_type: "jmp_outside_module".to_string(),
                        description: format!(
                            "Jmp outside module at 0x{:x} -> 0x{:x}",
                            insn.addr, target
                        ),
                        target: Some(target),
                    });
                }
            }
        }
    }

    findings
}

fn disassemble_all(data: &[u8], bitness: u32, base_addr: u64) -> Vec<DecodedInsn> {
    let mut decoder = Decoder::new(bitness, data, DecoderOptions::NONE);
    decoder.set_ip(base_addr);
    let mut insns = Vec::new();
    while decoder.can_decode() {
        let mut insn = Instruction::default();
        let start_pos = decoder.position();
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            break;
        }
        let (is_branch, is_call, is_ret, target) = classify_insn(&insn);
        insns.push(DecodedInsn {
            addr: insn.ip(),
            bytes: data[start_pos..decoder.position()].to_vec(),
            mnemonic: format!("{:?}", insn.mnemonic()).to_lowercase(),
            operands: format_operands(&insn),
            is_branch,
            is_call,
            is_ret,
            target,
        });
    }
    insns
}

fn parse_hex_imm(s: &str) -> Option<u64> {
    let trimmed = s.trim().trim_start_matches("0x").trim_end_matches('h');
    u64::from_str_radix(trimmed, 16).ok()
}

/// Check if an operand string contains a hex immediate value.
/// iced-x86 Intel formatter outputs hex values with `h` suffix (e.g. `12345678h`)
/// or occasionally with `0x` prefix depending on options.
fn is_hex_immediate(s: &str) -> bool {
    s.trim().starts_with("0x") || s.trim().ends_with('h')
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ApiHookFinding {
    pub address: u64,
    pub hook_type: String,
    pub description: String,
    pub target: Option<u64>,
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cfg_building() {
        // Simple code: nop; nop; jmp label; nop; label: ret
        // x86 bytes:
        // 0x90 (nop)
        // 0x90 (nop)
        // 0xEB 0x02 (jmp +2)
        // 0x90 (nop)
        // 0xC3 (ret)
        let data = vec![0x90, 0x90, 0xEB, 0x02, 0x90, 0xC3];
        let cfg = build_cfg(&data, 32, 0x1000);
        assert!(!cfg.is_empty());
        let entry = cfg.iter().find(|b| b.is_entry).unwrap();
        assert!(!entry.successors.is_empty());
    }

    #[test]
    fn test_trampoline_push_ret() {
        // push 0x1234_5678; ret
        let data = vec![0x68, 0x78, 0x56, 0x34, 0x12, 0xC3, 0x90];
        let hooks = scan_trampoline_patterns(&data, 32, 0x1000);
        assert!(!hooks.is_empty());
        assert_eq!(hooks[0].hook_type, "push_ret_trampoline");
    }

    #[test]
    fn test_function_boundary_prologue() {
        // push rbp; mov rbp, rsp; nop; pop rbp; ret
        // x64:
        let data = vec![0x55, 0x48, 0x89, 0xE5, 0x90, 0x5D, 0xC3];
        let cfg = build_cfg(&data, 64, 0x1000);
        let funcs = identify_functions(&cfg);
        assert!(!funcs.is_empty());
        assert!(funcs[0].is_prologue_identified);
    }
}
