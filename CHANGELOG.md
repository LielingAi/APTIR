# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.3.0] — 2025-05-10

### Added
- **Web Dashboard** — Interactive dark-themed dashboard with findings table, correlations, evidence registry, and print-to-PDF button.
- **VirusTotal Integration** — Hash lookup via `aptir vt --hash <sha256>`, returns detection stats and threat labels.
- **Sigma Rule Export** — Auto-generated SIEM detection rules (process_creation, process_access) from findings.
- **Agent-first Design** — `aptir run` and `aptir analyze` now use Agent-driven investigation with deterministic fallback when LLM unavailable.
- **DeepSeek LLM Support** — Full compatibility with tool names using underscores.
- **Integration Tests** — 4 end-to-end scenarios (pipeline, analyze, hunt, report).
- **Fuzz Tests** — 12 fuzzing targets covering parsers, IOC extraction, SHA-256, EVTX (1260+ iterations, zero crashes).
- **lib.rs Separation** — Library/binary split enabling integration tests via public API.
- **LLM Graceful Degradation** — Agent returns partial findings when LLM fails mid-investigation.

### Changed
- Agent tool names: dots → underscores for DeepSeek/LLM compatibility.
- `aptir run` now Agent-first; deterministic pipeline as fallback.
- `aptir analyze` uses Agent when LLM available.
- `ureq` TLS: added `rustls` feature for HTTPS support.
- MSRV: bumped from 1.78 to 1.87.

### Fixed
- All production `.unwrap()` calls replaced with `expect()` or proper error handling.
- Clippy warnings reduced to zero.

---

## [0.3.2] — 2025-05-11

### Added
- **LLM Knowledge Injection** — Plugins can inject domain knowledge (`llm_knowledge`) and investigation SOPs (`llm_sop`) into LLM system/user prompts.
- **Smart Context Compression** — Conversation overflow triggers structured summarization instead of message deletion. Preserves severity, tool categories, MITRE techniques, CVEs, and IOCs in compressed context.
- **JSON-Aware Extraction** — Tool output parsing uses JSON structural analysis (sha256, process counts, findings, plugin results, sandbox events) before falling back to text heuristics.
- **Context Progress Logging** — Agent logs message count per iteration with overflow warnings.

### Changed
- Conversation trimming now summarizes instead of deleting messages.
- System prompt builder accepts plugin knowledge array.
- Agent tool count bumped to 16 (including `sandbox_submit_sample`).

---

## [0.3.1] — 2025-05-11

### Added
- **Plugin System (YAML)** — User-defined workflows orchestrating 15 tools in sequential steps with conditional execution (`run_if_findings`).
- **Plugin System (WASM)** — Sandboxed custom analysis via `.wasm` modules loaded with wasmtime. ABI convention: `analyze(ptr, len) -> encoded offset+len`.
- **LLM-Plugin Bridge** — Installed YAML plugins are automatically registered as Agent tools the LLM can discover and invoke during investigation.
- **MISP Integration** — Search and push attributes/events via `aptir misp search/push`.
- **GitHub CI/CD** — Push → test+build across Win/Linux/macOS. Tag → release bundles.
- **WASM Host Tests** — 4 test cases covering ABI convention, missing export, cross-engine flow, and file-not-found.

### Changed
- Architecture diagram updated to show Plugin Layer bridging Agent and Pipeline.
- Agent investigation now loads installed plugins as additional tools.
- README reorganized with plugin system section, LLM bridge documentation.

---

## [0.3.2] — 2025-05-11

### Added
- **Sandbox Integration** — `aptir sandbox submit --sample <file>` submits samples to CAPE or Hybrid Analysis sandbox for dynamic behavioral analysis.
- **Sandbox Agent Tool** — `sandbox_submit_sample` as the 16th agent tool (LLM can invoke during investigation).
- **Tool count** — Bumped from 15 to 16 built-in agent tools.

---

## [0.1.0] — 2025-05-06

### Added

#### Core Platform
- **Case Vault** — File-system based case repository with SHA-256 evidence hashing, JSONL manifest, and atomic write guarantees.
- **Evidence Collection** — Low-disturbance command output collection for Windows/Linux, supporting memory dumps, network captures, and sample files.
- **Unified Pipeline (L1→L5)** — Automatic orchestration across 5 analysis layers:
  - L1: Static evidence parsing (PE/ELF/PDF/Office/Mach-O)
  - L2: Dynamic analysis (Memory, Network, EVTX, Registry)
  - L3: Correlation & graph building
  - L4: Rules & YARA generation
  - L5: LLM-enhanced reasoning

#### Agent Framework
- **ReAct Investigation Engine** — Multi-turn reasoning loop with LLM-driven tool call planning.
- **Parallel Tool Execution** — Independent tools execute concurrently via `std::thread::scope`, reducing typical investigations from ~10 rounds to ~3-5 rounds.
- **Conversation Memory** — Sliding window trimming with configurable message limits.
- **Agent Memory** — Structured storage of IOCs, Techniques, and Findings per investigation.
- **Investigation Trace** — Complete audit trail (`trace.jsonl`) of every tool call, argument, and result.
- **Section Builder** — Structured chapter-based report generation (`InvestigationSection`).
- **Reflection Prompt** — System prompt includes reflection guidance for LLM self-correction.
- **Subgoal Decomposition** — LLM guided to break complex investigations into manageable subgoals.

#### LLM Client
- **Four Backend Support** — OpenAI, Claude, Ollama, and local CMD wrappers.
- **Function Calling** — OpenAI-style tool definition with JSON schema validation.
- **Retry with Exponential Backoff** — Automatic retry on transient errors, skipping non-retryable 4xx errors.
- **shlex Parsing** — Safe command-line argument parsing for spaces in paths (replaces `split_whitespace`).
- **Timeout Protection** — `mpsc::recv_timeout` prevents deadlocks in CMD backend.

#### Agent Tools (15 total)
- `evidence.parse_sample` — Static structure parsing
- `evidence.extract_iocs` — IOC extraction (URL/Hash/Domain/IP)
- `memory.list_processes` — Process listing
- `evtx.query_events` — Windows security event querying
- `correlate.list_records` — Correlation record query
- `knowledge.search_history` — Historical case recall via RAG
- `rules.generate_yara` — Automatic YARA rule generation
- `memory.analyze_injections` — Injection/hollowing/VAD analysis
- `network.analyze_pcap` — PCAP parsing (DNS/HTTP/TLS/DGA/C2)
- `behavior.detect_anomalies` — Behavioral anomaly detection with TTP mapping
- `hive.extract_persistence` — Registry persistence mechanism extraction
- `vulnerability.scan_sample` — Vulnerability scanning (ROP/stack overflow/CVE)
- `correlate.build_graph` — Active attack chain correlation graph computation
- `hunt.run_rules` — Hunting rule execution (IOC/Exploit Chain)
- `timeline.query` — Timeline query by time window or keyword

#### RAG & Knowledge Reuse
- **RAG Engine** — Similarity-based historical case retrieval by Technique and IOC.
- **Knowledge Search** — `knowledge.search_history` tool for cross-case intelligence.

#### Report Generation
- **Multi-format Output** — Markdown, HTML, ATT&CK Navigator layer, STIX 2.1 export.
- **Lab Export** — Password-protected ZIP export for safe sharing.

### Security
- **Path Traversal Fix** — `CaseVault::open` rejects `..` and path separators; `absolute_evidence_path` uses `canonicalize` + `starts_with` boundary check.
- **Atomic Write** — All file writes use temp-file + rename pattern to prevent truncation.
- **Race Condition Fix** — Correlation read-modify-write replaced with atomic append (`append_correlation`).
- **Zero Unsafe** — Production code contains zero `unsafe` blocks.
- **LLM Output Advisory** — LLM suggestions never directly execute; always routed through Agent framework with confirmation gates.

### Fixed
- Fixed `absorb_tool_result` typo bug (`"hashes"` → `"hashe"`) and added SHA-256 absorption.
- Fixed `ConversationMemory::trim` boundary error causing incorrect message dropping.
- Fixed 4xx error meaningless retry by marking `AptirError::Usage` as non-retryable.
- Fixed CMD backend timeout deadlock using `mpsc::recv_timeout`.

[0.1.0]: https://github.com/LielingAi/APTIR/releases/tag/v0.1.0
