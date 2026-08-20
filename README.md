# APTIR — APT 级 DFIR 取证工作台

> **丢进可疑文件，30 秒内拿到完整攻击链报告。**
>
> A single-operator DFIR workbench. Drop a sample, get a full attack chain report.

[![CI](https://github.com/LielingAi/APTIR/actions/workflows/ci.yml/badge.svg)](https://github.com/LielingAi/APTIR/actions)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Tests](https://img.shields.io/badge/tests-138%20passed-brightgreen.svg)]()

> ⚠️ **免责声明**：本工具仅限**合法授权的安全研究、数字取证与攻防演练**使用。恶意样本请在隔离环境（虚拟机/沙箱）中处理。禁止对未授权目标使用，因不当使用产生的后果由使用者自行承担。

---

## 目录

1. [这是什么](#这是什么)
2. [功能特性](#功能特性)
3. [架构](#架构)
4. [快速开始](#快速开始)
5. [使用手册](#使用手册)
6. [核心能力](#核心能力)
7. [LLM 与外部集成](#llm-与外部集成)
8. [输出产物](#输出产物)
9. [文档](#文档)
10. [测试](#测试)
11. [法律边界](#法律边界)
12. [贡献](#贡献)
13. [License](#license)

---

## 这是什么

安全分析师每天面对大量可疑文件：邮件附件、U 盘文件、下载样本。传统流程要手动切换多个工具——IDA 看结构、strings 提 IOC、VirusTotal 查杀、YARA 写规则、Word 写报告，**一个样本 2–4 小时**。

APTIR 用一条命令替代整个流程：

```bash
aptir analyze --sample suspicious.dll
# → 30 秒后：HTML 报告 + ATT&CK 图层 + YARA + Sigma + STIX
```

**核心价值**：把「解析 → IOC → ATT&CK → 报告 → 规则」全流程收敛到一个单体工具。确定性分析（无 LLM）和 LLM 深度调查（Agent 自主规划）两条路径都可用。

---

## 功能特性

- **单样本分析** — 一条命令解析 PE/ELF/PDF/Office/Mach-O，提取 IOC，匹配漏洞链，生成完整报告
- **LLM Agent 调查** — ReAct 自主调查，16 个取证工具并行执行，自动规划调用链
- **确定性流水线** — L1→L4 离线分析，完全不依赖 LLM
- **YARA/IOC 狩猎** — 内置规则 + 自定义规则，命中即发现
- **6 格式报告** — Markdown / HTML / STIX 2.1 / ATT&CK Navigator / Sigma / YARA 一次生成
- **插件系统** — YAML 工作流编排 + WASM 沙箱自定义逻辑
- **加密实验包** — AES 加密 ZIP + SHA-256 链完整性验证
- **Web Dashboard** — 暗色主题仪表盘，浏览器查看 + 打印 PDF

---

## 架构

```
┌──────────────────────────────────────────────┐
│             CLI / Web Dashboard               │
│   analyze / run / serve / vt / plugin / ...  │
├──────────────────────────────────────────────┤
│        Agent Layer (ReAct + Plugins)          │
│  16 工具 + YAML/WASM 插件 → LLM 可自主调用    │
├──────────────────────────────────────────────┤
│          LLM Client (4 backends)              │
│  OpenAI / Claude / Ollama / Cmd               │
├──────────────────────────────────────────────┤
│       Unified Pipeline (L1→L5)                │
│  L1 静态解析 → L2 动态分析 → L3 关联          │
│  L4 规则匹配 → L5 LLM 增强（可选）            │
├──────────────────────────────────────────────┤
│         Case Vault (文件系统)                  │
│  evidence/ → normalized/ → reports/           │
└──────────────────────────────────────────────┘
```

**设计原则**：

- **确定性层永远独立** — LLM 不可用或失败时，L1-L4 正常工作（`run`/`analyze` 自动降级）
- **Agent 主导** — 有 LLM 时 Agent 自主规划调查路径
- **读写安全** — 高风险操作（如 `lab export`）需 CLI 人工确认
- **完整审计链** — 每步操作写入 JSONL trace
- **零 unsafe** — 生产代码无 `unsafe`

---

## 快速开始

### 安装

**从源码构建**（需要 Rust 1.87+）：

```bash
git clone https://github.com/LielingAi/APTIR
cd APTIR
cargo build --release
# 二进制: target/release/aptir (Linux/macOS) 或 aptir.exe (Windows)
```

**直接下载**：访问 [Releases](https://github.com/LielingAi/APTIR/releases) 下载对应平台二进制。

### 三步上手

```bash
# 1. 创建案件
aptir case new --name incident-2025-001

# 2. 丢样本分析（自动解析 + IOC + 漏洞链 + 报告）
aptir analyze --sample suspicious.dll

# 3. 浏览 Dashboard
aptir serve --case <案件ID>
# → 打开 http://127.0.0.1:8765
```

---

## 使用手册

```bash
aptir case new --name <name>               创建案件
aptir analyze --sample <file>              单样本快速分析（最常用）
aptir run --case <case>                    Agent 主导调查（有 LLM）/ 确定性流水线（无 LLM）
aptir agent investigate --case <case> --goal <text>  自定义调查目标
aptir agent tools                         列出 16 个 Agent 工具
aptir hunt run --case <case>               IOC/YARA 狩猎
aptir vt --hash <sha256>                   VirusTotal 查杀
aptir report generate --case <case>        生成 6 格式完整报告
aptir serve --case <case> [--addr 127.0.0.1:8765]  启动 Web Dashboard
aptir collect --case <case>                证据收集
aptir watch --case <case>                  文件监控 + 自动狩猎
aptir timeline build --case <case>         时间线构建
aptir status --case <case>                 案件状态
aptir lab export --case <case>             导出加密实验包
aptir lab verify --zip <zip>               验证包完整性
aptir config show / init                   配置管理
```

完整命令参考见 [docs/USAGE.md](docs/USAGE.md)。

---

## 核心能力

### Agent 工具集（16 个）

```
📁 样本分析     evidence_parse_sample / evidence_extract_iocs
🧠 内存取证     memory_list_processes / memory_analyze_injections
🌐 网络分析     network_analyze_pcap (DNS/HTTP/TLS/DGA/C2)
📊 行为检测     behavior_detect_anomalies / evtx_query_events
🔗 关联分析     correlate_list_records / correlate_build_graph
🛡️ 狩猎执行     hunt_run_rules
📅 时间线查询   timeline_query
🔑 持久化提取   hive_extract_persistence
🦠 漏洞扫描     vulnerability_scan_sample
🧠 知识召回     knowledge_search_history (RAG)
📜 YARA 生成    rules_generate_yara
🧪 沙箱执行     sandbox_submit_sample (CAPE/HA)
```

### 插件系统

用 YAML 编排 16 个工具固化分析工作流，或用 WASM 写自定义检测逻辑（沙箱安全执行）：

```yaml
# plugins/ransomware_triage.yml
name: ransomware_triage
version: "1.0"
description: "勒索应急七步流程"

steps:
  - tool: evidence_parse_sample
    args: { evidence_id: "$evidence_id" }
  - tool: evidence_extract_iocs
    args: { evidence_id: "$evidence_id" }
  - tool: memory_analyze_injections
    args: {}
    run_if_findings: true
  - tool: rules_generate_yara
    args: { target: "all" }
```

```bash
aptir plugin install --path plugins/ransomware_triage.yml
aptir plugin run --name ransomware_triage --case <案件ID>
```

- **LLM 桥接**：安装的插件自动注册为 Agent 工具，LLM 调查中可自主调用
- **LLM 知识注入**：插件可声明 `llm_knowledge`（领域 TTP/IOC）和 `llm_sop`（调查步骤），注入 LLM 提示
- 插件开发详见 [docs/PLUGIN_DEV.md](docs/PLUGIN_DEV.md)

---

## LLM 与外部集成

以下均为**可选**——不配置任何外部服务，确定性分析（analyze / hunt / report）完整可用。

### LLM（Agent 调查）

```bash
# DeepSeek（推荐）
export APTIR_LLM_PROVIDER=openai
export APTIR_LLM_URL=https://api.deepseek.com
export OPENAI_API_KEY=sk-xxxxxxxx
export APTIR_LLM_MODEL=deepseek-chat

# 或 OpenAI / Claude / Ollama（本地），见 docs/USAGE.md
```

不配 LLM 也能用——所有确定性分析功能完全不依赖 LLM。

### VirusTotal

```bash
export VT_API_KEY=xxxxxxxxxxxxxxxxxxxxx
aptir vt --hash <sha256>
```

### MISP

```bash
export MISP_URL=https://misp.example.com
export MISP_API_KEY=xxxxxxxxxxxxxxxxxxxxx
aptir misp search --type sha256 --value <hash>
aptir misp push --case <case>
```

### 沙箱（动态行为分析）

APTIR 不执行样本，但可对接外部沙箱：

```bash
export APTIR_CAPE_URL=http://192.168.1.100:8000   # CAPE（自建）
export APTIR_CAPE_API_KEY=xxx
# 或 export APTIR_HA_API_KEY=xxx                  # Hybrid Analysis（云端）

aptir sandbox submit --sample <file>
```

---

## 输出产物

```
cases/<案件ID>/
├── evidence/                    ← 原始证据
├── normalized/                  ← 分析产物
│   ├── findings.jsonl           ← 发现列表
│   ├── correlations.jsonl       ← 关联记录
│   ├── timeline.jsonl           ← 时间线
│   ├── generated_rules.yar      ← 自动 YARA
│   └── agent_investigation.json ← Agent 调查结果
└── reports/
    ├── report.md                ← Markdown 报告
    ├── report.html              ← HTML 报告（Dashboard 可查看）
    ├── sigma_rules.yml          ← Sigma SIEM 规则
    ├── stix_bundle.json         ← STIX 2.1 威胁情报
    └── attack_navigator_layer.json ← MITRE ATT&CK 图层
```

---

## 文档

- [使用手册](docs/USAGE.md) — 完整命令参考 + 配置指南
- [场景指南](docs/SCENARIOS.md) — 8 个实战场景
- [插件开发](docs/PLUGIN_DEV.md) — YAML/WASM 插件开发 + LLM 知识注入
- [产品文档](docs/PRODUCT.md) — 架构 / 安全 / 性能

---

## 测试

```bash
cargo test          # 138 测试（117 单元 + 12 Fuzz + 4 集成 + 4 WASM + 1 Web）
cargo clippy --all-targets --all-features -- -D warnings
cargo build --release
```

---

## 法律边界

- **仅限授权目标**：对任何系统的取证分析须事先取得合法授权，遵守当地法律法规
- **证据链合规**：取证结果若用于司法程序，须遵循证据链保存与交接规范
- **隔离处理**：恶意样本请在隔离环境（虚拟机/沙箱/断网环境）中分析，避免感染扩散
- **数据留存**：案件数据涉及隐私与合规，按组织策略留存与销毁

---

## 贡献

欢迎 Issue 和 PR。请先阅读 [CONTRIBUTING.md](CONTRIBUTING.md)，遵循 Conventional Commits 规范，新增功能附测试。

安全漏洞请**勿公开 Issue**，见 [SECURITY.md](SECURITY.md)。

---

## License

MIT OR Apache-2.0 双许可，可自由用于商业与开源项目。

- [LICENSE-MIT](LICENSE-MIT)
- [LICENSE-APACHE](LICENSE-APACHE)
