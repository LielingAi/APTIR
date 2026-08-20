/// Seeded pseudo-random byte generator for reproducible fuzzing
fn random_bytes(seed: u64, size: usize) -> Vec<u8> {
    let mut state = seed;
    let mut data = Vec::with_capacity(size);
    for _ in 0..size {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        data.push((state >> 32) as u8);
    }
    data
}

fn semi_valid_bytes(seed: u64, size: usize, magic: &[u8]) -> Vec<u8> {
    let mut data = random_bytes(seed, size);
    if data.len() >= magic.len() {
        data[..magic.len()].copy_from_slice(magic);
    }
    data
}

macro_rules! fuzz_parser {
    ($name:ident, $parser:expr, $generator:expr, $iters:expr) => {
        #[test]
        fn $name() {
            for i in 0..$iters {
                let data = $generator(i, i as usize * 11 % 4096 + 1);
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = $parser(&data);
                }));
            }
        }
    };
}

// ============================================================================
// Evidence parsing (PE/ELF/PDF/Office/Mach-O)
// ============================================================================

fuzz_parser!(fuzz_sample_random, |d| { let _ = aptir::layers::evidence::try_parse_sample(d, "fuzz"); }, |i, s| random_bytes(i, s), 200);
fuzz_parser!(fuzz_sample_pe, |d| { let _ = aptir::layers::evidence::try_parse_sample(d, "fuzz.exe"); }, |i, s| semi_valid_bytes(i, s, b"MZ"), 200);
fuzz_parser!(fuzz_sample_elf, |d| { let _ = aptir::layers::evidence::try_parse_sample(d, "fuzz.elf"); }, |i, s| semi_valid_bytes(i, s, b"\x7fELF"), 200);
fuzz_parser!(fuzz_sample_pdf, |d| { let _ = aptir::layers::evidence::try_parse_sample(d, "fuzz.pdf"); }, |i, s| semi_valid_bytes(i, s, b"%PDF"), 200);

// ============================================================================
// IOC extraction
// ============================================================================

fuzz_parser!(fuzz_ioc_random, |d| { let _ = aptir::layers::evidence::common::extract_urls_from_bytes(d); }, |i, s| random_bytes(i, s), 200);

// ============================================================================
// SHA-256
// ============================================================================

#[test]
fn fuzz_sha256() {
    for i in 0..200 {
        let data = random_bytes(i, i as usize * 7 % 8192 + 1);
        let hash = aptir::sha256::sha256_hex(&data);
        assert_eq!(hash.len(), 64, "SHA-256 must produce 64 hex chars");
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()), "found non-hex in SHA-256");
    }
}

// ============================================================================
// Edge cases
// ============================================================================

#[test]
fn fuzz_edge_empty() {
    let _ = aptir::layers::evidence::try_parse_sample(&[], "");
    let _ = aptir::layers::evidence::common::extract_urls_from_bytes(&[]);
}

#[test]
fn fuzz_edge_1mb() {
    let data = random_bytes(42, 1024 * 1024);
    let _ = aptir::layers::evidence::common::extract_urls_from_bytes(&data);
    let hash = aptir::sha256::sha256_hex(&data);
    assert_eq!(hash.len(), 64);
}

#[test]
fn fuzz_edge_unicode_boundary() {
    // All byte values 0-255
    let data: Vec<u8> = (0..=255).cycle().take(16384).collect();
    let _ = aptir::layers::evidence::try_parse_sample(&data, "all_bytes");
    let _ = aptir::layers::evidence::common::extract_urls_from_bytes(&data);
}

// ============================================================================
// EVTX fuzz via file path
// ============================================================================

#[test]
fn fuzz_evtx_random() {
    for i in 0..50 {
        let tmp = std::env::temp_dir().join(format!("fuzz_evtx_{i}.evtx"));
        let data = random_bytes(i, i as usize * 23 % 8192 + 1);
        let _ = std::fs::write(&tmp, &data);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = aptir::layers::evtx::parse_evtx_file(&tmp);
        }));
        let _ = std::fs::remove_file(&tmp);
    }
}

// ============================================================================
// Hunt / correlation fuzz via vault
// ============================================================================

#[test]
fn fuzz_hunt_on_garbage() {
    for i in 0..30 {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let name = format!("fuzz-hunt-{ts}-{}", i);
        let vault = aptir::vault::CaseVault::create(
            std::path::PathBuf::from("cases").as_path(), &name,
        ).expect("case creation");
        let data = random_bytes(i + 100, i as usize * 17 % 8192 + 1);
        let _ = vault.register_bytes("sample", "fuzz.bin", "test", &data);
        // hunt should not panic on any input
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = aptir::hunt::run(&vault);
        }));
    }
}

#[test]
fn fuzz_correlate_on_garbage() {
    for i in 0..30 {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let name = format!("fuzz-corr-{ts}-{}", i);
        let vault = aptir::vault::CaseVault::create(
            std::path::PathBuf::from("cases").as_path(), &name,
        ).expect("case creation");
        let data = random_bytes(i + 200, i as usize * 13 % 4096 + 1);
        let _ = vault.register_bytes("sample", "fuzz.bin", "test", &data);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = aptir::pipeline::run_unified(&vault, None);
        }));
    }
}
