# APTIR 插件开发指南

插件是 APTIR 的扩展机制。你可以用 YAML（编排 16 个工具）或 WASM（自定义分析逻辑）来扩展 APTIR 的能力。

---

## 快速开始

```bash
# 1. 写一个插件 (YAML 文件)
# 2. 安装
aptir plugin install --path plugins/my_plugin.yml

# 3. 执行
aptir plugin run --name my_plugin --case <案件ID>

# 或让 LLM Agent 自主调用
aptir run --case <案件ID>  # Agent 会看到你的插件作为第 17 个工具
```

---

## 一、YAML 插件

### 基础结构

```yaml
name: 插件名             # 必填，唯一标识，只能包含 [a-zA-Z0-9_-]
version: "1.0"           # 必填，语义版本
description: "描述"       # 可选，一句话说明用途
steps:                    # 必填，至少 1 个步骤
  - tool: 工具名
    args:
      参数: 值
```

### 完整字段

```yaml
name: ransomware_triage
version: "2.0"
description: "勒索软件应急分析流程"

# === LLM 知识注入 ===
llm_knowledge: |
  当 LLM Agent 加载此插件时，这段文本会注入系统提示。
  你可以写：
  - 目标组织/威胁的 TTP
  - 已知 IOC 特征
  - 典型攻击路径
  - 分析注意事项

llm_sop: |
  当 LLM Agent 加载此插件时，这段文本附加在调查目标后面。
  你可以写：
  - 建议的调查步骤顺序
  - 关键检查点
  - 常见误区

# === 工作流步骤 ===
steps:
  - label: "解析样本"       # 可选，日志中显示的友好名称
    tool: evidence_parse_sample
    args:
      evidence_id: "$evidence_id"  # 自动替换为实际证据 ID
    # run_if_findings: true       # 可选，前面有发现才执行

  - label: "提取 IOC"
    tool: evidence_extract_iocs
    args:
      evidence_id: "$evidence_id"

  - tool: memory_analyze_injections
    args: {}                       # 无参数工具直接给空对象
    run_if_findings: true

  - tool: rules_generate_yara
    args:
      target: "all"
```

### 可用工具（16 个）

| 工具名 | 用途 | 参数 |
|------|------|------|
| `evidence_parse_sample` | 解析 PE/ELF/PDF/Office/Mach-O | `evidence_id: "$evidence_id"` |
| `evidence_extract_iocs` | 提取 URL/Hash/IP | `evidence_id: "$evidence_id"` |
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
| `rules_generate_yara` | YARA 规则生成 | `target: "all"/"network"/"memory"` |
| `sandbox_submit_sample` | 沙箱提交 (需确认) | `evidence_id: "$evidence_id"` |

### 参数规则

- `$evidence_id` — 自动替换为案件中的实际证据 ID
- `{}` — 空参数，使用工具默认行为
- `run_if_findings: true` — 条件执行：前几步没发现，跳过此步
- 步骤从上到下顺序执行

### 完整示例

```yaml
name: apt_hunting
version: "1.0"
description: "APT 组织专项调查"

llm_knowledge: |
  你正在调查疑似 Lazarus APT 样本。
  已知 TTP: T1566.001 (鱼叉钓鱼), T1055.001 (进程注入), T1547.001 (注册表持久化)
  典型 IOC: .space/.info 域名, RC4 加密 C2, 203.0.113.x 范围 IP
  重点关注: 文档内嵌对象、Run 键、C2 通信模式

llm_sop: |
  1. 解析文件结构
  2. 提取所有 IOC
  3. 比对历史案件
  4. 执行 Lazarus 专项规则
  5. 检查注入和持久化
  6. 生成 YARA 规则

steps:
  - label: "文件解析"
    tool: evidence_parse_sample
    args:
      evidence_id: "$evidence_id"

  - label: "IOC 提取"
    tool: evidence_extract_iocs
    args:
      evidence_id: "$evidence_id"

  - label: "历史比对"
    tool: knowledge_search_history
    args: {}

  - label: "规则狩猎"
    tool: hunt_run_rules
    args: {}
    run_if_findings: true

  - label: "注入检测"
    tool: memory_analyze_injections
    args: {}
    run_if_findings: true

  - label: "YARA 生成"
    tool: rules_generate_yara
    args:
      target: "all"
```

---

## 二、WASM 插件

WASM 插件用 Rust 编写，编译为 `.wasm`，在 wasmtime 沙箱中执行。

### 接口约定

```
导出函数: analyze(ptr: i32, len: i32) -> i32

可导入的 host 函数 (按需声明权限):
  host_read_file(name_ptr, name_len, buf_ptr, buf_cap) -> bytes_written  [需: read_file]
  host_http_get(url_ptr, url_len, buf_ptr, buf_cap) -> status_code         [需: network]
  host_log(msg_ptr, msg_len)                                               [始终可用]

返回值编码:
  高 16 位 = 输出偏移, 低 16 位 = 输出字节长度
```

### 能力声明

```yaml
# plugins/manifest.yml 中声明
permissions: [read_file, network]
```

未声明的能力 → 主机返回 -1（权限拒绝）。既保持沙箱隔离，又允许插件读取证据、发起网络请求。

### 开发步骤

```bash
# 1. 安装 WASM 编译目标
rustup target add wasm32-unknown-unknown

# 2. 创建项目
cargo init --lib my_plugin
cd my_plugin

# 3. 编辑 Cargo.toml
# [lib]
# crate-type = ["cdylib"]

# 4. 编写代码

# 5. 编译
cargo build --release --target wasm32-unknown-unknown

# 6. 安装到 APTIR
cp target/wasm32-unknown-unknown/release/my_plugin.wasm \
   ~/aptir/plugins/
aptir plugin install --path plugins/my_plugin.wasm
```

### 最小示例

```rust
// my_plugin/src/lib.rs
#![no_std]
use core::panic::PanicInfo;

#[no_mangle]
pub extern "C" fn analyze(_ptr: i32, _len: i32) -> i32 {
    // 输出: 偏移 64, 长度 2, 内容 "OK"
    let out = b"OK";
    // 返回值编码: (offset << 16) | len
    (64i32 << 16) | (out.len() as i32 & 0xFFFF)
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}
```

### 返回值规范

插件应该返回 JSON 字符串：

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

## 三、LLM 知识注入详解

### llm_knowledge（注入 System Prompt）

```
插件加载 → llm_knowledge 提取 → 附加到系统提示

最终 LLM 看到:
  "你是 DFIR 调查员..."
  ---
  "## Domain Knowledge from 'apt_hunting':
   你正在调查疑似 Lazarus APT 样本..."
```

**最佳实践**：
- 写你知道的 TTP、IOC 模式、攻击路径
- 控制在 500 字以内（避免 token 浪费）
- 给具体的技术 ID 和域名/IP 范围
- 不要写"请调用工具 X"——那是 llm_sop 的职责

### llm_sop（注入 User Prompt）

```
插件加载 → llm_sop 提取 → 附加到调查目标

最终 LLM 看到:
  "Investigation goal: 分析样本..."
  "## Suggested SOP from 'apt_hunting':
   1. 解析文件结构
   2. 提取所有 IOC..."
```

**最佳实践**：
- 写步骤编号清单
- 每条一行，简短明确
- 不要超过 10 条
- 包含关键的"不要做什么"

---

## 四、最佳实践

### 工具选择

```yaml
# ✅ 好: 合理使用 run_if_findings
steps:
  - tool: evidence_parse_sample     # 总是执行
  - tool: memory_analyze_injections # 有发现才查注入
    run_if_findings: true

# ❌ 差: 不必要的步骤
steps:
  - tool: memory_list_processes    # 没有内存 dump，永远空返回
```

### 参数传递

```yaml
# ✅ 用 $evidence_id
steps:
  - tool: evidence_parse_sample
    args:
      evidence_id: "$evidence_id"

# ❌ 硬编码
steps:
  - tool: evidence_parse_sample
    args:
      evidence_id: "EVID-000001"    # 只在特定案件有效！
```

### 命名规范

```yaml
# ✅ 描述性名称
name: ransomware_triage
name: lazarus_hunter
name: financial_malware_scan

# ❌ 模糊名称
name: scan
name: test
name: plugin1
```

### 版本管理

```yaml
# 语义版本
version: "1.0.0"   # 初始
version: "1.1.0"   # 加了新步骤
version: "2.0.0"   # 改了步骤顺序或逻辑
```

---

## 五、调试

### 查看插件日志

```bash
# 执行插件时会输出每步结果
aptir plugin run --name my_plugin --case <case>

# 输出:
# [plugin] step '文件解析' OK
# [plugin] step 'IOC 提取' OK
# [plugin] skip step '注入检测': no findings
# [plugin] step 'YARA 生成' error: ...
```

### 测试插件

```bash
# 1. 先跑确定性流水线产生发现
aptir run --case test-case

# 2. 再跑插件
aptir plugin run --name my_plugin --case test-case

# 3. 如果依赖 LLM，装好 LLM 后用 Agent 测试
aptir run --case test-case  # Agent 会自动加载插件
```

### 常见错误

| 错误 | 原因 | 解决 |
|------|------|------|
| `unknown tool` | 工具名拼写错误 | 查看 `aptir agent tools` |
| `evidence not found` | 案件中没有证据 | 先用 `aptir analyze --sample` |
| `no findings` | 工具没产生发现 | 样本可能不是预期的格式 |
| `plugin name collision` | 名字和内置工具冲突 | 改名 |

---

## 六、分享插件

```bash
# 1. 打包为可分享的文件
# 只需要 .yml 或 .wasm 文件

# 2. 接收方安装
aptir plugin install --path plugins/received_plugin.yml

# 3. 列出已安装
aptir plugin list
# → ransomware_triage v1.0 (YAML) — 勒索软件应急分析流程

# 4. 使用
aptir plugin run --name ransomware_triage --case <case>
```

---

## 七、完整参考

| 概念 | 详见 |
|------|------|
| 使用手册 | [USAGE.md](USAGE.md) |
| 场景指南 | [SCENARIOS.md](SCENARIOS.md) |
| 产品文档 | [PRODUCT.md](PRODUCT.md) |
| Agent 工具列表 | `aptir agent tools` |
| 插件列表 | `aptir plugin list` |
