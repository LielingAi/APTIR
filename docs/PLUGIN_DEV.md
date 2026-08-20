# APTIR 插件开发指南

插件是 APTIR 的扩展机制：用 YAML 编排 16 个工具固化工作流，或用 WASM 写自定义分析逻辑。

## 快速开始

```bash
aptir plugin install --path plugins/my_plugin.yml   # 1. 安装
aptir plugin run --name my_plugin --case <案件ID>    # 2. 执行
aptir run --case <案件ID>                            # 3. 或让 Agent 自主调用
```

---

## 一、YAML 插件

### 完整结构

```yaml
name: ransomware_triage      # 必填，唯一标识 [a-zA-Z0-9_-]
version: "1.0"               # 必填，语义版本
description: "勒索应急分析"   # 可选

# === LLM 知识注入（可选）===
llm_knowledge: |             # 注入 LLM 系统提示：领域 TTP / IOC / 攻击路径
  你正在调查疑似勒索样本，重点关注 Run 键、加密行为、C2 通信模式

llm_sop: |                   # 注入 LLM 调查目标：建议步骤
  1. 解析文件结构
  2. 提取 IOC
  3. 检查注入和持久化

# === 工作流步骤（必填）===
steps:
  - label: "解析样本"         # 可选，日志友好名
    tool: evidence_parse_sample
    args:
      evidence_id: "$evidence_id"   # 自动替换为实际证据 ID

  - tool: evidence_extract_iocs
    args: { evidence_id: "$evidence_id" }

  - tool: memory_analyze_injections
    args: {}                 # 无参工具给空对象
    run_if_findings: true    # 前面有发现才执行

  - tool: rules_generate_yara
    args: { target: "all" }
```

### 可用工具（16 个）

| 工具名 | 用途 | 参数 |
|------|------|------|
| `evidence_parse_sample` | 解析 PE/ELF/PDF/Office/Mach-O | `evidence_id` |
| `evidence_extract_iocs` | 提取 URL/Hash/IP | `evidence_id` |
| `memory_list_processes` | 进程列表 | `limit: 50` |
| `memory_analyze_injections` | 注入/镂空检测 | `{}` |
| `network_analyze_pcap` | PCAP 流量分析 | `{}` |
| `behavior_detect_anomalies` | 行为异常检测 | `{}` |
| `evtx_query_events` | EVTX 安全事件 | `limit: 20` |
| `hive_extract_persistence` | 注册表持久化 | `{}` |
| `vulnerability_scan_sample` | 漏洞/CVE/ROP 扫描 | `{}` |
| `correlate_list_records` | 关联记录查询 | `limit: 20` |
| `correlate_build_graph` | 攻击链图构建 | `{}` |
| `hunt_run_rules` | IOC 狩猎规则 | `{}` |
| `timeline_query` | 时间线查询 | `{}` |
| `knowledge_search_history` | 历史案件 RAG | `technique`, `ioc_value` |
| `rules_generate_yara` | YARA 规则生成 | `target: all/network/memory` |
| `sandbox_submit_sample` | 沙箱提交 | `evidence_id` |

### 参数规则

- `$evidence_id` — 自动替换为实际证据 ID
- `{}` — 空参数，用工具默认行为
- `run_if_findings: true` — 前几步没发现则跳过此步
- 步骤从上到下顺序执行

---

## 二、WASM 插件

WASM 插件用 Rust 编写，编译为 `.wasm`，在 wasmtime 沙箱中执行。

### 接口约定

```
导出函数: analyze(ptr: i32, len: i32) -> i32

可导入 host 函数（按声明权限暴露）:
  host_read_file(name, buf) -> bytes_written   [需: read_file]
  host_http_get(url, buf) -> status_code        [需: network]
  host_log(msg)                                 [始终可用]

返回值编码: 高 16 位 = 输出偏移, 低 16 位 = 输出字节长度
```

### 能力声明

```yaml
# plugins/manifest.yml
permissions: [read_file, network]   # 未声明的能力调用返回 -1（权限拒绝）
```

### 最小示例

```rust
// my_plugin/src/lib.rs
#![no_std]
use core::panic::PanicInfo;

#[no_mangle]
pub extern "C" fn analyze(_ptr: i32, _len: i32) -> i32 {
    let out = b"OK";
    (64i32 << 16) | (out.len() as i32 & 0xFFFF)   // 返回 (offset<<16) | len
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! { loop {} }
```

编译：`cargo build --release --target wasm32-unknown-unknown`，然后 `aptir plugin install --path <file>.wasm`。

### 返回值规范

插件应返回 JSON 字符串：

```json
{
  "plugin": "plugin_name",
  "score": 85,
  "threat": "medium",
  "finding": "检测到金融木马特征",
  "iocs": ["url:evil.com", "hash:abc123"],
  "mitre": ["T1555", "T1041"]
}
```

---

## 三、LLM 知识注入

| 字段 | 注入位置 | 写什么 |
|------|---------|--------|
| `llm_knowledge` | 系统提示 | 领域 TTP、IOC 模式、攻击路径（500 字内，给具体技术 ID） |
| `llm_sop` | 调查目标 | 建议步骤清单（≤10 条，每条一行） |

两者分工：`llm_knowledge` 告诉 LLM「这是什么威胁」，`llm_sop` 告诉 LLM「按什么步骤查」。不要写「请调用工具 X」——那是步骤（`llm_sop`）的职责。

---

## 四、最佳实践

```yaml
# ✅ 合理使用 run_if_findings
steps:
  - tool: evidence_parse_sample      # 总是执行
  - tool: memory_analyze_injections  # 有发现才查
    run_if_findings: true

# ❌ 不必要步骤
steps:
  - tool: memory_list_processes      # 没内存 dump，永远空返回
```

- **参数**：用 `$evidence_id`，不要硬编码 `EVID-000001`（只在特定案件有效）
- **命名**：描述性名称（`lazarus_hunter`），不要 `scan`/`test`/`plugin1`
- **版本**：语义版本 `1.0.0` → `1.1.0`（加步骤）→ `2.0.0`（改逻辑）

---

## 五、调试

```bash
aptir plugin run --name my_plugin --case <case>
# [plugin] step '文件解析' OK
# [plugin] step 'IOC 提取' OK
# [plugin] skip step '注入检测': no findings
# [plugin] step 'YARA 生成' error: ...
```

| 错误 | 原因 | 解决 |
|------|------|------|
| `unknown tool` | 工具名拼写错误 | `aptir agent tools` 核对 |
| `evidence not found` | 案件无证据 | 先 `aptir analyze --sample` |
| `no findings` | 工具没产生发现 | 样本格式不对 |
| `plugin name collision` | 名字与内置工具冲突 | 改名 |

---

## 分享插件

只需分享 `.yml` 或 `.wasm` 文件，接收方 `aptir plugin install --path <file>` 即可。
