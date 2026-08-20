# APTIR — APT-grade DFIR Workbench

[![CI](https://github.com/LielingAi/APTIR/actions/workflows/ci.yml/badge.svg)](https://github.com/LielingAi/APTIR/actions)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-138%20passed-brightgreen.svg)]()

> **单兵 DFIR 取证工作台**：丢进样本，自动生成完整攻击链报告。
>
> A single-operator Digital Forensics and Incident Response workbench. Drop a sample, get a full attack chain report.

---

## 功能矩阵 / Features

| 能力 | 命令 | 说明 |
|------|------|------|
| **单样本分析** | `aptir analyze --sample <file>` | 自动解析 PE/ELF/PDF/Office/Mach-O，提取 IOC，匹配漏洞链，生成完整报告 |
| **Agent 调查** | `aptir run --case <case>` | LLM 驱动的 ReAct 自主调查，16 个取证工具，并行执行 |
| **确定性流水线** | `aptir run --case <case>` | L1→L4 离线分析，无需 LLM |
| **YARA/IOC 狩猎** | `aptir hunt run --case <case>` | 15 条内置规则 + 自定义规则 |
| **VirusTotal 查杀** | `aptir vt --hash <sha256>` | 一键查哈希，获取引擎检测率 |
| **Web Dashboard** | `aptir serve --case <case>` | 暗色主题仪表盘，浏览器查看 + 打印 PDF |
| **加密实验包** | `aptir lab export/verify` | AES 加密 ZIP + SHA-256 链完整性验证 |
| **报告生成** | `aptir report generate --case <case>` | MD / HTML / STIX 2.1 / ATT&CK Navigator / Sigma / YARA 六格式 |
| **证据收集** | `aptir collect --case <case>` | Windows/Linux 低扰动命令收集 |
| **文件监控** | `aptir watch --case <case>` | 目录变更 + 自动狩猎 |
| **时间线** | `aptir timeline build --case <case>` | 跨证据时间线聚合 |
| **插件系统** | `aptir plugin install/run/list` | YAML 工作流编排 + WASM 沙箱自定义 |
| **MISP 对接** | `aptir misp search/push` | 双向威胁情报同步 |
| **沙箱对接** | `aptir sandbox submit --sample <file>` | CAPE / Hybrid Analysis 动态行为分析 |

### Agent 工具集（16 个）

```
📁 样本分析        evidence_parse_sample / evidence_extract_iocs
🧠 内存取证        memory_list_processes / memory_analyze_injections
🌐 网络分析        network_analyze_pcap (DNS/HTTP/TLS/DGA/C2)
📊 行为检测        behavior_detect_anomalies / evtx_query_events
🔗 关联分析        correlate_list_records / correlate_build_graph
🛡️ 狩猎执行        hunt_run_rules
📅 时间线查询      timeline_query
🔑 持久化提取      hive_extract_persistence
🦠 漏洞扫描        vulnerability_scan_sample
🧠 知识召回        knowledge_search_history (RAG)
📜 YARA 生成       rules_generate_yara
🧪 沙箱执行        sandbox_submit_sample (CAPE/HA 动态分析)
🔌 你的插件        自定义 YAML/WASM 插件 (LLM 可自动调用)
```

### 插件系统 / Plugin System

用 YAML 编排 16 个工具，固化分析工作流：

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
  - tool: network_analyze_pcap
    args: {}
  - tool: rules_generate_yara
    args: { target: "all" }
```

```bash
aptir plugin install --path plugins/ransomware_triage.yml
aptir plugin run --name ransomware_triage --case <案件ID>
```

**WASM 插件**：用 Rust 写自定义检测逻辑，编译成 `.wasm`，沙箱安全执行。支持扩展新文件格式、新检测算法。

**LLM 桥接**：安装的插件自动注册为 Agent 工具——LLM 在调查中可以自主调用你的工作流。

**LLM 知识注入**：插件可声明 `llm_knowledge`（领域 TTP/IOC 知识）和 `llm_sop`（建议调查步骤），启动时注入 LLM 的系统提示。

**智能压缩**：对话超限时自动压缩早期消息，保留严重性/MITRE/CVE/IOC，94% 压缩率。

---


## 快速开始 / Quick Start

### 安装

**从源码构建**（需要 Rust 1.87+）：

```bash
git clone https://github.com/LielingAi/APTIR
cd aptir
cargo build --release
# 二进制: target/release/aptir (Linux/macOS) 或 aptir.exe (Windows)
```

**直接下载**（GitHub Releases）：

访问 [Releases](https://github.com/LielingAi/APTIR/releases) 下载对应平台：
- `aptir-windows-x86_64.exe.zip` — Windows
- `aptir-linux-x86_64.tar.gz` — Linux
- `aptir-macos-x86_64.tar.gz` — macOS

### 三步上手

```bash
# 1. 创建案件
aptir case new --name incident-2025-001

# 2. 丢样本分析（自动解析 + IOC 提取 + 漏洞链 + 报告）
aptir analyze --sample suspicious.dll

# 3. 浏览 Dashboard
aptir serve --case <案件ID>
# → 打开 http://127.0.0.1:8765
```

---

## 使用手册 / Usage

### 完整命令列表

```
aptir case new --name <name>             创建案件
aptir run --case <case>                  Agent 主导调查（有 LLM）/ 确定性流水线（无 LLM）
aptir analyze --sample <file>           单样本快速分析
aptir agent investigate --case <case> --goal <text>  自定义调查目标
aptir agent tools                       列出 16 个 Agent 工具
aptir hunt run --case <case>            IOC/YARA 狩猎
aptir vt --hash <sha256>                VirusTotal 查杀
aptir report generate --case <case>     生成 6 格式完整报告
aptir serve --case <case> [--addr 127.0.0.1:8765]  启动 Web Dashboard
aptir collect --case <case>             证据收集
aptir watch --case <case>               文件监控 + 自动狩猎
aptir timeline build --case <case>      时间线构建
aptir status --case <case>              案件状态
aptir lab export --case <case>          导出加密实验包
aptir lab verify --zip <zip>            验证包完整性
aptir config show / init                配置管理
```

### 输出产物

```
案件目录/ (cases/<案件ID>/)
├── evidence/                    ← 原始证据
├── normalized/                  ← 分析产物
│   ├── findings.jsonl           ← 发现列表
│   ├── correlations.jsonl      ← 关联记录
│   ├── timeline.jsonl          ← 时间线
│   ├── generated_rules.yar     ← 自动 YARA
│   └── agent_investigation.json ← Agent 调查结果
└── reports/
    ├── report.md                ← Markdown 报告
    ├── report.html              ← HTML 报告（Dashboard 可查看）
    ├── sigma_rules.yml          ← Sigma SIEM 规则
    ├── stix_bundle.json         ← STIX 2.1 威胁情报
    ├── taxii_collection_info.json
    └── attack_navigator_layer.json  ← MITRE ATT&CK 图层
```

---

## LLM 配置 / LLM Configuration

Agent 调查需要 LLM。支持 4 个后端：

### DeepSeek（推荐）

```bash
export APTIR_LLM_PROVIDER=openai
export APTIR_LLM_URL=https://api.deepseek.com
export OPENAI_API_KEY=sk-xxxxxxxx
export APTIR_LLM_MODEL=deepseek-chat
```

### OpenAI

```bash
export APTIR_LLM_PROVIDER=openai
export OPENAI_API_KEY=sk-xxxxxxxx
export APTIR_LLM_MODEL=gpt-4o-mini
```

### Claude

```bash
export APTIR_LLM_PROVIDER=claude
export ANTHROPIC_API_KEY=sk-ant-xxxxxxxx
export APTIR_LLM_MODEL=claude-3-haiku-20240307
```

### Ollama（本地）

```bash
export APTIR_LLM_PROVIDER=ollama
export APTIR_LLM_URL=http://localhost:11434
export APTIR_LLM_MODEL=llama3
```

### 自定义命令

```bash
export APTIR_LLM_CMD=your-llm-wrapper
```

**不配 LLM 也能用**——所有确定性分析功能（analyze / hunt / report）完全不依赖 LLM。

---

## VirusTotal 配置

```bash
export VT_API_KEY=xxxxxxxxxxxxxxxxxxxxx
aptir vt --hash <sha256>
```

免费 Key: https://www.virustotal.com/gui/my-apikey

## MISP 配置

```bash
export MISP_URL=https://misp.example.com
export MISP_API_KEY=xxxxxxxxxxxxxxxxxxxxx
aptir misp search --type sha256 --value <hash>   # IOC 查询
aptir misp push --case <case>                     # 发现推送到 MISP
```

## 沙箱配置 / Sandbox

APTIR 不执行样本，但可对接外部沙箱做动态行为分析：

```bash
# CAPE Sandbox（自建）
export APTIR_CAPE_URL=http://192.168.1.100:8000
export APTIR_CAPE_API_KEY=xxx

# 或 Hybrid Analysis（云端）
export APTIR_HA_API_KEY=xxx

# CLI 直接提交
aptir sandbox submit --sample <file>

# 或配置自动提交（aptir run 时自动触发）
export APTIR_AUTO_SANDBOX=1
```

---

## 配置文件 / aptir.toml

```toml
cases_dir = "cases"
rules_dir = "rules"
output_format = "jsonl"

[scan_depth]
max_file_size_mb = 10
max_depth = 20

[pipeline]
strict = true
default_mode = "full"

[report]
generate_html = true
generate_markdown = true

[hunting]
yara_enabled = true
proc_enabled = true
```

---

## 架构 / Architecture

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
│       Unified Pipeline (L1→L4)                │
│  L1 静态解析 → L2 动态分析 → L3 关联         │
│  L4 规则匹配 →（L5 LLM 增强，可选）           │
├──────────────────────────────────────────────┤
│         Case Vault (文件系统)                  │
│  evidence/ → normalized/ → reports/           │
└──────────────────────────────────────────────┘
```

**设计原则**：
- **确定性层永远独立**：LLM 不可用时 L1-L4 正常工作
- **Agent 主导**：有 LLM 时 Agent 自主规划调查路径
- **读写安全**：高风险操作需 CLI 人工确认
- **完整审计链**：每步操作写入 JSONL trace
- **零 unsafe**：生产代码无 unsafe，130 测试覆盖

---

## 文档 / Documentation

- [使用手册](docs/USAGE.md) — 完整命令参考 + 配置指南
- [场景指南](docs/SCENARIOS.md) — 8 个实战场景
- [插件开发](docs/PLUGIN_DEV.md) — YAML/WASM 插件开发 + LLM 知识注入
- [产品文档](docs/PRODUCT.md) — 架构 / 安全 / 性能

## 测试 / Testing

```bash
cargo test          # 138 测试（117 单元 + 12 Fuzz + 4 集成 + 4 WASM + 1 Web）
cargo clippy --all-targets --all-features -- -D warnings  # 零警告
cargo build --release  # 单文件二进制
```

---

## 许可证 / License

MIT OR Apache-2.0

---

## 安全 / Security

见 [SECURITY.md](./SECURITY.md)。漏洞请邮件 [security@example.com](mailto:security@example.com)，勿公开 Issue。
