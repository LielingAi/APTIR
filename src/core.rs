use std::error::Error;
use std::fmt::{Display, Formatter};
use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::util::now_unix_secs;

#[derive(Debug)]
pub enum AptirError {
    Io(io::Error),
    Json(serde_json::Error),
    Yaml(serde_yaml::Error),
    Zip(zip::result::ZipError),
    Usage(String),
    InvalidCase(String),
    Parse(String),
    Command(String),
    Crypto(String),
}

impl AptirError {
    pub fn usage(message: impl Into<String>) -> Self {
        Self::Usage(message.into())
    }
}

impl Display for AptirError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "{err}"),
            Self::Json(err) => write!(f, "{err}"),
            Self::Yaml(err) => write!(f, "{err}"),
            Self::Zip(err) => write!(f, "{err}"),
            Self::Usage(message)
            | Self::InvalidCase(message)
            | Self::Parse(message)
            | Self::Command(message)
            | Self::Crypto(message) => write!(f, "{message}"),
        }
    }
}

impl Error for AptirError {}

impl From<io::Error> for AptirError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_yaml::Error> for AptirError {
    fn from(value: serde_yaml::Error) -> Self {
        Self::Yaml(value)
    }
}

impl From<serde_json::Error> for AptirError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

impl From<zip::result::ZipError> for AptirError {
    fn from(value: zip::result::ZipError) -> Self {
        Self::Zip(value)
    }
}

// ============================================================================
// Case Infrastructure
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CaseInfo {
    pub case_id: String,
    pub name: String,
    pub created_at: u64,
    pub root: PathBuf,
}

impl CaseInfo {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn from_json(text: &str, root: PathBuf) -> Result<Self, AptirError> {
        let mut info: Self = serde_json::from_str(text)?;
        if info.case_id.is_empty() {
            return Err(AptirError::Parse("case.json missing case_id".to_string()));
        }
        info.root = root;
        Ok(info)
    }
}

// ============================================================================
// Evidence & Findings (existing, extended for TTP/exploit-chain mapping)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvidenceRecord {
    pub evidence_id: String,
    pub evidence_type: String,
    pub title: String,
    pub source: String,
    pub storage_path: String,
    pub sha256: String,
    pub size: u64,
    pub collected_at: u64,
    pub parent_evidence_id: Option<String>,
}

impl EvidenceRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        evidence_id: String,
        evidence_type: impl Into<String>,
        title: impl Into<String>,
        source: impl Into<String>,
        storage_path: impl Into<String>,
        sha256: String,
        size: u64,
        parent_evidence_id: Option<String>,
    ) -> Self {
        Self {
            evidence_id,
            evidence_type: evidence_type.into(),
            title: title.into(),
            source: source.into(),
            storage_path: storage_path.into(),
            sha256,
            size,
            collected_at: now_unix_secs(),
            parent_evidence_id,
        }
    }

    pub fn to_json_line(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn from_json_line(line: &str) -> Option<Self> {
        serde_json::from_str(line).ok()
    }
}

/// Extended Finding with explicit exploit-chain and TTP mapping fields.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(clippy::struct_field_names)]
pub struct Finding {
    pub finding_id: String,
    pub severity: String,
    pub title: String,
    pub description: String,
    pub evidence_refs: Vec<String>,
    pub attack_stage: String,
    pub technique: String,
    pub confidence: String,

    // --- NEW: exploit-chain / TTP fields (serde default for backward compat) ---
    #[serde(default)]
    pub chain_stage: Option<String>,
    #[serde(default)]
    pub suspected_cves: Vec<String>,
    #[serde(default)]
    pub procedure: String,
    #[serde(default)]
    pub iocs_extracted: Vec<IocRecord>,
}

impl Finding {
    pub fn to_json_line(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn from_json_line(line: &str) -> Option<Self> {
        serde_json::from_str(line).ok()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IocRecord {
    pub ioc_type: String,
    pub value: String,
    pub context: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub event_id: String,
    pub timestamp: u64,
    pub event_type: String,
    pub title: String,
    pub evidence_refs: Vec<String>,
    pub confidence: String,
}

impl TimelineEvent {
    pub fn to_json_line(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolCall {
    pub tool_call_id: String,
    pub tool: String,
    pub args: serde_json::Value,
    pub reason: String,
    pub requires_confirmation: bool,
    pub evidence_refs: Vec<String>,
}

impl ToolCall {
    pub fn to_json_line(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn from_json_line(line: &str) -> Option<Self> {
        serde_json::from_str(line).ok()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CorrelationRecord {
    pub correlation_id: String,
    pub correlation_type: String,
    pub key: String,
    pub linked_evidence: Vec<String>,
    pub linked_findings: Vec<String>,
    #[serde(default)]
    pub linked_behavior_events: Vec<String>,
    pub linked_samples: Vec<String>,
    pub linked_traffic: Vec<String>,
    pub confidence: String,
    pub description: String,
    // --- NEW: chain linkage ---
    #[serde(default)]
    pub chain_stage_link: Option<String>,
}

impl CorrelationRecord {
    pub fn to_json_line(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
    }

    #[allow(dead_code)]
    pub fn from_json_line(line: &str) -> Option<Self> {
        serde_json::from_str(line).ok()
    }
}

// ============================================================================
// NEW: Exploit Chain & TTP Core Types
// ============================================================================

/// The primary output artifact: a reconstructed exploit chain.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ExploitChain {
    pub chain_id: String,
    pub entry_point: EntryPoint,
    pub vulnerability: Option<VulnerabilityInfo>,
    pub stages: Vec<ExploitStage>,
    pub persistence: Vec<PersistenceMethod>,
    pub c2_channels: Vec<C2Channel>,
    pub confidence: String,
    pub narrative: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[derive(Default)]
pub enum EntryPoint {
    PhishingAttachment { file_type: String, lure: String },
    WebExploit { url: String, vector: String },
    USBRemovableMedia { device_id: String },
    SupplyChain { compromised_component: String },
    PhysicalAccess,
    #[default]
    Unknown,
}


#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExploitStage {
    pub stage_number: u8,
    pub stage_name: String,
    pub description: String,
    pub tactic: String,
    pub technique_id: String,
    pub technique_name: String,
    pub evidence_ids: Vec<String>,
    pub behavior_event_ids: Vec<String>,
    pub static_findings: Vec<String>,
    pub timestamp: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VulnerabilityInfo {
    pub suspected_cve: Option<String>,
    pub vulnerability_type: String,
    pub affected_component: String,
    pub trigger_condition: String,
    pub root_cause: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RopGadget {
    pub bytes: Vec<u8>,
    pub description: String,
    pub offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedInstruction {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub is_branch: bool,
    pub memory_access: Option<MemoryAccessInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryAccessInfo {
    pub base: Option<String>,
    pub index: Option<String>,
    pub displacement: i64,
    pub size: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistenceMethod {
    pub technique_id: String,
    pub location: String,
    pub command: String,
    pub evidence_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct C2Channel {
    pub protocol: String,
    pub destinations: Vec<String>,
    pub beacon_interval: Option<u64>,
    pub encryption: Option<String>,
}

// ============================================================================
// NEW: TTP Report
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct TtpReport {
    pub case_id: String,
    pub generated_at: u64,
    pub exploit_chains: Vec<ExploitChain>,
    pub attacker_profile: Option<AttackerProfile>,
    pub sophistication: String,
    pub threat_level: String,
    pub mitre_attack_mapping: Vec<MappedTechnique>,
    pub iocs: Vec<IndicatorOfCompromise>,
    pub recommended_detections: Vec<String>,
    pub recommended_mitigations: Vec<String>,
    pub confidence_summary: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttackerProfile {
    pub actor_type: String,
    pub attribution_hints: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MappedTechnique {
    pub tactic: String,
    pub technique_id: String,
    pub technique_name: String,
    pub procedures: Vec<String>,
    pub data_sources: Vec<String>,
    pub detection_logic: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IndicatorOfCompromise {
    pub ioc_type: String,
    pub value: String,
    pub context: String,
    pub confidence: String,
    pub first_seen: Option<u64>,
}

// ============================================================================
// NEW: Behavior Events (Sandbox Layer)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BehaviorEvent {
    pub event_id: String,
    pub timestamp_ms: u64,
    pub event_type: BehaviorType,
    pub process: ProcessInfo,
    pub details: serde_json::Value,
    #[serde(default)]
    pub llm_technique: Option<String>,
    #[serde(default)]
    pub static_ttps: Vec<StaticTtp>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum BehaviorType {
    ProcessCreated,
    ProcessTerminated,
    FileCreated,
    FileModified,
    FileDeleted,
    RegistrySet,
    RegistryDelete,
    NetworkConnect,
    DnsQuery,
    DllLoaded,
    PrivilegeChanged,
    MemoryAlloc,
    Other,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub image: String,
    pub cmdline: String,
    pub integrity: String,
    pub user: String,
}

// ============================================================================
// NEW: Parsed Sample (Static Analysis Layer)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ParsedSample {
    Pdf(PdfAnalysis),
    Office(OfficeAnalysis),
    Pe(PeAnalysis),
    Elf(ElfAnalysis),
    Macho(MachoAnalysis),
    Other { file_type: String, note: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StaticTtp {
    pub technique_id: String,
    pub technique_name: String,
    pub tactic: String,
    pub source: String, // e.g., "import_table", "section_entropy", "vba_macro"
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct PdfAnalysis {
    pub javascript: Vec<String>,
    pub embedded_files: Vec<EmbeddedFile>,
    pub suspicious_streams: Vec<SuspiciousStream>,
    pub urls: Vec<String>,
    pub open_actions: Vec<String>,
    pub has_embedded_javascript: bool,
    pub object_count: usize,
    #[serde(default)]
    pub llm_assessment: Option<String>,
    #[serde(default)]
    pub static_ttps: Vec<StaticTtp>,
    #[serde(default)]
    pub jbig2_detected: bool,
    #[serde(default)]
    pub u3d_detected: bool,
    #[serde(default)]
    pub swf_embedded: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EmbeddedFile {
    pub name: String,
    pub mime_type: String,
    pub size: usize,
    pub sha256: String,
    pub detected_real_type: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SuspiciousStream {
    pub id: u32,
    pub size: usize,
    pub entropy: f32,
    pub has_shellcode_pattern: bool,
    pub file_offset: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct OfficeAnalysis {
    pub vba_macros: Vec<VbaMacro>,
    pub external_links: Vec<String>,
    pub dde_fields: Vec<String>,
    pub remote_templates: Vec<String>,
    pub equation_native_detected: bool,
    pub ole_streams: Vec<String>,
    pub has_macros: bool,
    #[serde(default)]
    pub llm_assessment: Option<String>,
    #[serde(default)]
    pub static_ttps: Vec<StaticTtp>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VbaMacro {
    pub module_name: String,
    pub code: String,
    pub is_auto_open: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct CfgSummary {
    pub block_count: usize,
    pub function_count: usize,
    pub hook_count: usize,
    pub suspicious_functions: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImportEntry {
    pub dll_name: String,
    pub func_name: String,
    pub ordinal: Option<u16>,
    pub int_rva: u64,
    pub iat_rva: u64,
    pub iat_slot_rva: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExportEntry {
    pub func_name: String,
    pub ordinal: u32,
    pub rva: u64,
    pub forwarder: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct PeAnalysis {
    pub imports: Vec<String>,
    pub suspicious_apis: Vec<String>,
    pub resources: Vec<PeResource>,
    pub strings: Vec<ExtractedString>,
    pub is_packed: bool,
    pub packer_hint: Option<String>,
    pub sections: Vec<PeSection>,
    pub entry_point: u64,
    pub compile_time: u64,
    pub overlay_entropy: f32,
    #[serde(default)]
    pub llm_assessment: Option<String>,
    #[serde(default)]
    pub static_ttps: Vec<StaticTtp>,
    #[serde(default)]
    pub rop_gadget_count: usize,
    #[serde(default)]
    pub has_stack_pivot: bool,
    #[serde(default)]
    pub disassembled_instructions: Vec<DecodedInstruction>,
    #[serde(default)]
    pub cfg_summary: Option<CfgSummary>,
    #[serde(default)]
    pub import_entries: Vec<ImportEntry>,
    #[serde(default)]
    pub export_entries: Vec<ExportEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeResource {
    pub r#type: String,
    pub name: String,
    pub size: usize,
    pub entropy: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeSection {
    pub name: String,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub raw_addr: u32,
    pub entropy: f32,
    pub characteristics: u32,
    pub is_executable: bool,
    pub is_writable: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtractedString {
    pub value: String,
    pub category: String, // "url", "ip", "path", "registry", "base64", "other"
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ElfAnalysis {
    pub architecture: String,
    pub entry_point: u64,
    pub segments: Vec<ElfSegment>,
    pub sections: Vec<ElfSection>,
    pub imported_functions: Vec<String>,
    pub suspicious_features: Vec<String>,
    pub strings: Vec<ExtractedString>,
    pub is_stripped: bool,
    pub has_wx_segment: bool,
    pub high_entropy_sections: Vec<String>,
    #[serde(default)]
    pub llm_assessment: Option<String>,
    #[serde(default)]
    pub static_ttps: Vec<StaticTtp>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ElfSegment {
    pub seg_type: String,
    pub flags: String,
    pub vaddr: u64,
    pub memsz: u64,
    pub is_executable: bool,
    pub is_writable: bool,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ElfSection {
    pub name: String,
    pub sh_type: String,
    pub addr: u64,
    pub size: u64,
    pub entropy: f64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct MachoAnalysis {
    pub architecture: String,
    pub file_type: String,
    pub entry_point: u64,
    pub segments: Vec<MachoSegment>,
    pub imported_dylibs: Vec<String>,
    pub imported_symbols: Vec<String>,
    pub suspicious_features: Vec<String>,
    pub strings: Vec<ExtractedString>,
    pub has_code_signature: bool,
    pub is_encrypted: bool,
    #[serde(default)]
    pub llm_assessment: Option<String>,
    #[serde(default)]
    pub static_ttps: Vec<StaticTtp>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct MachoSegment {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub initprot: u32,
    pub maxprot: u32,
    pub is_executable: bool,
    pub is_writable: bool,
}

// ============================================================================
// NEW: Unified Analysis Output
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct AnalysisOutput {
    pub evidence: Vec<EvidenceRecord>,
    pub parsed_samples: Vec<(String, ParsedSample)>, // (evidence_id, parsed)
    pub findings: Vec<Finding>,
    pub behavior_events: Vec<BehaviorEvent>,
    pub correlations: Vec<CorrelationRecord>,
    pub exploit_chains: Vec<ExploitChain>,
    pub ttp_report: Option<TtpReport>,
    pub timeline: Vec<TimelineEvent>,
    pub network_analysis: Option<NetworkAnalysis>,
    pub memory_analysis: Option<MemoryAnalysis>,
    #[serde(default)]
    pub vulnerabilities: Vec<VulnerabilityInfo>,
}

// ============================================================================
// Network Analysis (PCAP / traffic parsing)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct NetworkAnalysis {
    pub flows: Vec<NetworkFlow>,
    pub dns_queries: Vec<DnsQuery>,
    pub http_requests: Vec<HttpRequest>,
    pub tls_handshakes: Vec<TlsHandshake>,
    pub tls_servers: Vec<TlsServerResponse>,
    pub suspicious_features: Vec<String>,
    pub iocs: Vec<IocRecord>,
    pub llm_narrative: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkFlow {
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: String,
    pub byte_count: u64,
    pub packet_count: u64,
    pub timestamp_start: u64,
    pub timestamp_end: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsQuery {
    pub timestamp: u64,
    pub query_name: String,
    pub query_type: String,
    pub response_ips: Vec<String>,
    pub is_dga: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HttpRequest {
    pub timestamp: u64,
    pub method: String,
    pub uri: String,
    pub host: String,
    pub user_agent: String,
    pub status_code: u16,
    pub request_body_sha256: Option<String>,
    pub response_body_sha256: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TlsHandshake {
    pub timestamp: u64,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub sni: String,
    pub ja3_fingerprint: String,
    pub ja3_hash: String,
    pub tls_version: String,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
    pub elliptic_curves: Vec<u16>,
    pub ec_point_formats: Vec<u8>,
}

/// TLS server response metadata.
///
/// ⚠️ Certificate fields (`certificate_subjects`, `certificate_issuers`) are
/// populated by a lightweight heuristic DER scanner, not a full ASN.1/X.509 parser.
/// See `extract_x509_cn_heuristic` for limitations.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TlsServerResponse {
    pub timestamp: u64,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub tls_version: String,
    pub cipher_suite: u16,
    pub certificate_subjects: Vec<String>,
    pub certificate_issuers: Vec<String>,
    pub is_self_signed: bool,
    pub has_expired_cert: bool,
    pub ja3s_fingerprint: String,
}

// ============================================================================
// Memory Forensics (raw dump / minidump parsing)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KernelModule {
    pub base_addr: u64,
    pub size: u32,
    pub name: String,
    pub full_path: String,
    pub entry_point: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct MemoryAnalysis {
    pub processes: Vec<MemProcess>,
    pub injected_modules: Vec<String>,
    pub network_indicators: Vec<IocRecord>,
    pub suspicious_regions: Vec<MemRegion>,
    pub strings: Vec<ExtractedString>,
    pub llm_narrative: Option<String>,
    #[serde(default)]
    pub kernel_modules: Vec<KernelModule>,
    #[serde(default)]
    /// Synthetic memory layouts reconstructed from minidump regions and raw PE scans.
    /// This is NOT a true Windows VAD (Virtual Address Descriptor) tree parse.
    /// It provides VAD-equivalent information for DFIR analysis without requiring
    /// full kernel structure knowledge.
    pub memory_layouts: Vec<ProcessMemoryLayout>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemProcess {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub cmdline: String,
    pub ppid: u32,
    pub base_addr: u64,
    pub memory_size: u64,
    pub is_injected: bool,
    pub has_hollowed_process: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemRegion {
    pub base_addr: u64,
    pub size: u64,
    pub protection: String,
    pub state: String,
    pub entropy: f64,
    pub has_pe_header: bool,
    pub has_shellcode_pattern: bool,
}

/// Synthetic memory layout node reconstructed from a `MemRegion`.
/// This is NOT a true Windows VAD (Virtual Address Descriptor) tree node.
/// Fields such as `tag` are inferred heuristically, not read from kernel memory.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemoryRegionNode {
    pub starting_vpn: u64,   // Virtual Page Number start
    pub ending_vpn: u64,     // Virtual Page Number end
    pub protection: String,  // Win32 protection (PAGE_EXECUTE_READWRITE etc.)
    pub tag: String,         // Inferred VAD-like tag (e.g., "VadS", "Vadl", "Vadm")
    pub is_private: bool,
    pub is_image: bool,
    pub is_mapped: bool,
    pub file_name: Option<String>, // Mapped file name if available
    pub contains_pe: bool,
    pub entropy: f64,
}

/// Synthetic memory layout for a single process.
/// This is NOT a true Windows VAD tree traversal result.
/// It groups existing `MemRegion`s by proximity to provide VAD-equivalent
/// information for DFIR analysis without requiring kernel structure knowledge.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcessMemoryLayout {
    pub pid: u32,
    pub process_name: String,
    pub nodes: Vec<MemoryRegionNode>,
}

// ============================================================================
// Legacy / Orphaned types (kept for backward compat, not actively used)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct SampleRecord {
    pub sample_id: String,
    pub file_path: String,
    pub sha256: String,
    pub collected_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct VulnerabilityEvidence {
    pub vuln_id: String,
    pub cve: String,
    pub description: String,
    pub affected_file: String,
    pub severity: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct TrafficRecord {
    pub record_id: String,
    pub protocol: String,
    pub source: String,
    pub destination: String,
    pub timestamp: u64,
    pub printable_payload: String,
}

// ── Volatility3 integration ──

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[allow(dead_code)]
pub struct Volatility3Report {
    pub plugin_name: String,
    pub processes: Vec<VolProcInfo>,
    pub malfind_hits: Vec<VolMalfindHit>,
    pub net_connections: Vec<VolNetConn>,
    pub dlls: Vec<VolDllInfo>,
    pub cmdlines: Vec<VolCmdline>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct VolProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub image: String,
    pub offset: u64,
    pub create_time: Option<String>,
    pub exit_time: Option<String>,
    pub wow64: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct VolMalfindHit {
    pub pid: u32,
    pub process_name: String,
    pub start_va: u64,
    pub size: usize,
    pub protection: String,
    pub tag: String,
    pub hex_dump: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct VolNetConn {
    pub offset: u64,
    pub pid: u32,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub protocol: String,
    pub owner: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct VolDllInfo {
    pub pid: u32,
    pub process_name: String,
    pub base: u64,
    pub size: usize,
    pub name: String,
    pub path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct VolCmdline {
    pub pid: u32,
    pub process_name: String,
    pub args: String,
}

// ── EVTX integration ──

#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct EvtxEventRecord {
    pub event_id: u32,
    pub timestamp: String,
    pub channel: String,
    pub level: String,
    pub computer: String,
    pub raw_data: serde_json::Value,
    pub parsed_message: String,
}

// ── Registry Hive integration ──

#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct RegistryEntry {
    pub hive_file: String,
    pub key_path: String,
    pub value_name: String,
    pub value_data: String,
    pub value_type: String,
    pub last_write_time: Option<String>,
}

// ── STIX 2.1 integration ──

#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct StixBundle {
    pub bundle: serde_json::Value,
}

