# APTIR 使用手册

> 完整命令参考与配置指南。快速上手见 [README](../README.md)。

## 常见任务速查

| 任务 | 命令 |
|------|------|
| 快速鉴定一个文件 | `aptir analyze --sample <file>` |
| 创建案件 | `aptir case new --name <name>` |
| 完整调查 | `aptir run --case <case>` |
| 查看案件状态 | `aptir status --case <case>` |
| 生成 6 格式报告 | `aptir report generate --case <case>` |
| 浏览 Dashboard | `aptir serve --case <case>` |
| 哈希查杀 | `aptir vt --hash <sha256>` |
| 导出加密实验包 | `aptir lab export --case <case>` |

---

## 完整命令参考

### 案件管理

```bash
aptir case new --name <name>          # 创建案件
aptir status --case <case>            # 查看状态（证据/发现/报告统计）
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

### 单样本分析

```bash
aptir analyze --sample <file>   # 自动创建临时案件 + 全流水线 + 生成报告
```

支持 PE / ELF / PDF / Office / Mach-O 等 16 种文件格式。有 LLM 时走 Agent 调查，无 LLM 时自动降级确定性流水线。

### 调查执行

```bash
aptir run --case <case>            # Agent 主导（有 LLM）/ 确定性流水线（无 LLM）
aptir agent investigate --case <case> --goal "<目标>"   # 自定义调查目标
aptir agent investigate --case <case> --goal "..." --max-iter 5   # 限制迭代
aptir agent tools                  # 列出 16 个 Agent 工具
aptir investigate --case <case>    # 旧版离线调查（legacy）
```

### 狩猎 / 收集 / 监控

```bash
aptir hunt run --case <case>            # IOC/YARA 狩猎
aptir collect --case <case> --profile full   # 证据收集（quick/full）
aptir watch --case <case>               # 文件监控 + 自动狩猎
aptir timeline build --case <case>      # 时间线构建
aptir proc scan --case <case>           # 进程扫描
```

### 报告 / 实验包

```bash
aptir report generate --case <case>     # 生成 6 格式报告
aptir lab export --case <case> --out case.zip --password xxx   # 导出加密包
aptir lab verify --zip case.zip --password xxx                  # 验证链完整性
```

### 配置

```bash
aptir config show    # 查看当前配置（JSON）
aptir config init    # 生成 aptir.toml
aptir tools list     # 工具目录
aptir tools plan --case <case>   # 生成分析计划
```

---

## LLM 配置

Agent 调查需要 LLM。支持 4 个后端，通过环境变量配置。

| Provider | 环境变量 |
|----------|---------|
| DeepSeek（推荐） | `APTIR_LLM_PROVIDER=openai` + `APTIR_LLM_URL` + `OPENAI_API_KEY` |
| OpenAI | `APTIR_LLM_PROVIDER=openai` + `OPENAI_API_KEY` |
| Claude | `APTIR_LLM_PROVIDER=claude` + `ANTHROPIC_API_KEY` |
| Ollama（本地） | `APTIR_LLM_PROVIDER=ollama` + `APTIR_LLM_URL` |
| 自定义命令 | `APTIR_LLM_CMD` |

示例（DeepSeek）：

```bash
export APTIR_LLM_PROVIDER=openai
export APTIR_LLM_URL=https://api.deepseek.com
export OPENAI_API_KEY=sk-xxxxxxxx
export APTIR_LLM_MODEL=deepseek-chat
```

**不配 LLM 也能用** — 确定性分析（analyze / hunt / report）完全不依赖 LLM；`run`/`analyze` 在 LLM 不可用或调用失败时自动降级确定性流水线。

---

## 外部集成

### VirusTotal

```bash
export VT_API_KEY=xxx
aptir vt --hash <sha256>
```

免费 Key: https://www.virustotal.com/gui/my-apikey

### MISP

```bash
export MISP_URL=https://misp.example.com
export MISP_API_KEY=xxx
aptir misp search --type sha256 --value <hash>   # IOC 查询
aptir misp search --type ip --value 1.2.3.4
aptir misp push --case <case>                    # 发现推送
```

### 沙箱（CAPE / Hybrid Analysis）

```bash
export APTIR_CAPE_URL=http://192.168.1.100:8000
export APTIR_CAPE_API_KEY=xxx
# 或 export APTIR_HA_API_KEY=xxx

aptir sandbox submit --sample <file>    # 提交动态分析
export APTIR_AUTO_SANDBOX=1             # run 时自动提交
```

---

## 配置文件

`aptir.toml`（`aptir config init` 生成）：

```toml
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

## 输出产物

| 文件 | 格式 | 用途 |
|------|------|------|
| `report.md` | Markdown | 人类可读报告 |
| `report.html` | HTML | 浏览器查看 + 打印 PDF |
| `sigma_rules.yml` | YAML | SIEM 检测规则 |
| `stix_bundle.json` | JSON | 威胁情报平台（MISP/OpenCTI） |
| `attack_navigator_layer.json` | JSON | MITRE ATT&CK Navigator |
| `generated_rules.yar` | YARA | 自动生成的检测规则 |
