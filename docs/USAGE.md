# APTIR 使用手册

## 安装

```bash
# 源码编译
git clone https://github.com/LielingAi/APTIR
cd aptir
cargo build --release
# 二进制: target/release/aptir (Linux/macOS) 或 aptir.exe (Windows)

# 直接下载
# GitHub Releases: https://github.com/LielingAi/APTIR/releases
```

## 环境要求

- Rust 1.87+
- 操作系统: Windows / Linux / macOS

---

## 快速上手

```bash
# 1. 单样本分析（最快）
aptir analyze --sample suspicious.dll

# 2. 查看 Dashboard
aptir serve --case <案件ID>
# 浏览器打开 http://127.0.0.1:8765

# 3. 生成完整报告
aptir report generate --case <案件ID>
```

---

## 完整命令参考

### case — 案件管理

```bash
# 创建案件
aptir case new --name incident-2025-001

# 查看案件状态
aptir status --case <案件ID>
```

案件目录结构：
```
cases/<案件ID>/
├── evidence/raw/        ← 原始证据文件
├── normalized/          ← 分析产物
├── reports/             ← 报告输出
├── agent/               ← Agent 调查记录
└── manifest.jsonl       ← 证据清单
```

### run — 调查执行

```bash
# Agent 主导调查（需 LLM）
aptir run --case <案件ID>

# 确定性流水线（无需 LLM）
# 当 LLM 不可用时自动回退
```

### analyze — 单样本分析

```bash
# 自动创建临时案件 + 全流水线分析 + 生成报告
aptir analyze --sample <文件路径>
aptir analyze --sample ransomware.exe
aptir analyze --sample document.pdf
```

### agent — LLM 调查

```bash
# 自定义调查目标
aptir agent investigate --case <case> --goal "分析持久化机制并提取所有 IOC"

# 限制迭代次数
aptir agent investigate --case <case> --goal "..." --max-iter 5

# 查看 16 个可用工具
aptir agent tools
```

### hunt — IOC/YARA 狩猎

```bash
# 对案件执行狩猎规则
aptir hunt run --case <案件ID>
```

### vt — VirusTotal 查杀

```bash
# 配置 API Key
export VT_API_KEY=xxx

# 哈希查杀
aptir vt --hash <sha256>
```

### misp — 威胁情报

```bash
# 配置
export MISP_URL=https://misp.example.com
export MISP_API_KEY=xxx

# IOC 查询
aptir misp search --type sha256 --value <hash>
aptir misp search --type ip --value 1.2.3.4
aptir misp search --type domain --value evil.com

# 发现推送到 MISP
aptir misp push --case <case>
```

### sandbox — 动态分析

```bash
# CAPE
export APTIR_CAPE_URL=http://192.168.1.100:8000
export APTIR_CAPE_API_KEY=xxx

# Hybrid Analysis
export APTIR_HA_API_KEY=xxx

# CLI 提交
aptir sandbox submit --sample <file>
```

### plugin — 插件管理

```bash
# 安装插件
aptir plugin install --path plugins/my_workflow.yml

# 查看已安装
aptir plugin list

# 执行插件
aptir plugin run --case <case> --name <插件名>
```

### report — 报告生成

```bash
# 生成 6 格式报告
aptir report generate --case <案件ID>

# 输出:
# reports/report.md              ← Markdown
# reports/report.html            ← HTML
# reports/sigma_rules.yml        ← Sigma SIEM 规则
# reports/stix_bundle.json       ← STIX 2.1
# reports/attack_navigator_layer.json  ← ATT&CK
# reports/generated_rules.yar    ← 自动 YARA
```

### serve — Web Dashboard

```bash
aptir serve --case <案件ID>
# 默认 http://127.0.0.1:8765

aptir serve --case <case> --addr 0.0.0.0:8080
```

Dashboard 功能：
- 案件总览（证据 / 发现 / 关联统计）
- Findings 表格（严重性 / 技术 / 置信度）
- 关联关系图
- 证据注册表
- ATT&CK Navigator 链接
- Sigma / STIX 下载
- 打印 PDF

### lab — 实验包

```bash
# 导出加密包
aptir lab export --case <case> --out case.zip --password xxx

# 验证链完整性
aptir lab verify --zip case.zip --password xxx
```

### 其他命令

```bash
aptir collect --case <case>              # 证据收集
aptir watch --case <case>                # 文件监控
aptir timeline build --case <case>       # 时间线构建
aptir proc scan --case <case>            # 进程扫描
aptir config show                        # 查看配置
aptir config init                        # 初始化配置
aptir tools list                         # 工具目录
aptir tools plan --case <case>           # 生成分析计划
```

---

## LLM 配置

### DeepSeek（推荐）

```bash
export APTIR_LLM_PROVIDER=openai
export APTIR_LLM_URL=https://api.deepseek.com
export OPENAI_API_KEY=sk-xxx
export APTIR_LLM_MODEL=deepseek-chat
```

### OpenAI

```bash
export APTIR_LLM_PROVIDER=openai
export OPENAI_API_KEY=sk-xxx
export APTIR_LLM_MODEL=gpt-4o-mini
```

### Claude

```bash
export APTIR_LLM_PROVIDER=claude
export ANTHROPIC_API_KEY=sk-ant-xxx
export APTIR_LLM_MODEL=claude-3-haiku-20240307
```

### Ollama（本地）

```bash
export APTIR_LLM_PROVIDER=ollama
export APTIR_LLM_URL=http://localhost:11434
export APTIR_LLM_MODEL=llama3
```

**无需 LLM**：所有确定性分析（analyze / hunt / report）完全不依赖 LLM。

---

## 配置文件

```toml
# aptir.toml
cases_dir = "cases"
rules_dir = "rules"

[pipeline]
strict = true
default_mode = "full"

[report]
generate_html = true
generate_markdown = true
```

---

## 插件开发

### YAML 插件

```yaml
name: my_workflow
version: "1.0"
description: "我的分析流程"

llm_knowledge: |
  领域知识，注入 LLM 系统提示

llm_sop: |
  建议的调查步骤

steps:
  - tool: evidence_parse_sample
    args:
      evidence_id: "$evidence_id"
  - tool: evidence_extract_iocs
    args:
      evidence_id: "$evidence_id"
```

### WASM 插件

```rust
// 编译: cargo build --target wasm32-unknown-unknown --release
// 输出: target/wasm32-unknown-unknown/release/my_plugin.wasm

#[no_mangle]
pub extern "C" fn analyze(ptr: i32, len: i32) -> i32 {
    // 读取输入、处理、返回编码结果
}
```

---

## 输出产物说明

| 文件 | 格式 | 用途 |
|------|------|------|
| `report.md` | Markdown | 人类可读报告 |
| `report.html` | HTML | 浏览器查看 + 打印 PDF |
| `sigma_rules.yml` | YAML | SIEM 检测规则 |
| `stix_bundle.json` | JSON | 威胁情报平台 (MISP/OpenCTI) |
| `attack_navigator_layer.json` | JSON | MITRE ATT&CK Navigator |
| `generated_rules.yar` | YARA | 自动生成的检测规则 |
