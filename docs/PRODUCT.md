# APTIR — 产品介绍

> **单兵 DFIR 取证工作台** | v0.3.2 | MIT/Apache-2.0

---

## 一句话

丢进恶意样本，30 秒内拿到完整攻击链报告——PE 结构、IOC、MITRE ATT&CK 映射、YARA 规则、Sigma SIEM 规则、STIX 威胁情报，全部自动生成。

---

## 解决什么问题

安全分析师每天面对大量可疑文件：邮件附件、U 盘文件、下载样本。传统流程需要手动切换多个工具：IDA 看结构、strings 提 IOC、VirusTotal 查杀、YARA 写规则、Word 写报告——**一个样本 2-4 小时**。

APTIR 用一条命令替代整个流程：

```bash
aptir analyze --sample suspicious.dll
# → 30 秒后：HTML 报告 + ATT&CK 图层 + YARA 规则 + Sigma 规则 + STIX 情报
```

---

## 目标用户

| 用户 | 痛点 | APTIR 怎么帮 |
|------|------|-------------|
| **SOC 分析师** | 每天处理大量告警附件，鉴定效率低 | 一条命令 30 秒出结果 |
| **DFIR 顾问** | 客户要完整报告，手工写耗时 | 自动生成 MD/HTML/STIX/Sigma/YARA 六格式 |
| **威胁情报团队** | 手动提取 IOC，格式不统一 | 自动提取 + STIX 标准化 + MISP 对接 |
| **红队** | 不确定载荷是否被 YARA/行为规则检出 | 上场前自检，改到零发现 |
| **安全讲师** | 需要直观演示攻击链 | Web Dashboard 投影，展示完整分析过程 |

---

## 核心能力

### 🔬 智能分析

| 能力 | 说明 |
|------|------|
| **16 文件格式** | PE / ELF / Mach-O / PDF / Office / 脚本 / 文本 |
| **自动 IOC 提取** | URL / IP / 域名 / 哈希 / 邮箱 |
| **漏洞利用识别** | 19 条漏洞链规则，自动匹配 CVE |
| **内存取证** | 进程列表 / 注入检测 / VAD 遍历 / 镂空检测 |
| **网络分析** | PCAP 解析 → DNS / HTTP / TLS / DGA / C2 |
| **EVTX 日志** | Windows 安全事件 ID 自动解析 |
| **注册表分析** | Run / RunOnce / Services 持久化提取 |

### 🤖 LLM Agent 调查

配置 LLM 后，Agent 自主执行多轮调查：

```
用户: "分析这个样本的持久化机制"
  ↓
Agent: → evidence_parse_sample (解析 PE 结构)
      → evidence_extract_iocs (提取 IOC)
      → hive_extract_persistence (查注册表)
      → memory_analyze_injections (查注入)
      → correlate_build_graph (构建攻击链)
      → rules_generate_yara (生成规则)
  ↓
Agent: "发现 T1547.001 注册表持久化 + T1055 进程注入，
        置信度 high。建议部署以下 YARA 规则..."
```

**16 个取证工具**，Agent 自主规划调用顺序，支持并行执行。

**不配 LLM 也能用**——全部确定性分析独立工作。

### 📊 全格式报告

一次分析，自动产出 6 种格式：

| 格式 | 用途 |
|------|------|
| `report.md` | 人类可读报告 |
| `report.html` | 浏览器查看 + 打印 PDF |
| `sigma_rules.yml` | 直接导入 SIEM (Splunk/Elastic/Wazuh) |
| `stix_bundle.json` | 导入 MISP / OpenCTI |
| `attack_navigator_layer.json` | MITRE ATT&CK Navigator 可视化 |
| `generated_rules.yar` | 部署到端点防护 |

### 🔌 开放集成

| 集成 | 说明 |
|------|------|
| **VirusTotal** | 一键哈希查杀 |
| **MISP** | IOC 双向同步 |
| **CAPE / Hybrid Analysis** | 沙箱动态行为分析 |
| **DeepSeek / OpenAI / Claude / Ollama** | 4 LLM 后端 |
| **Web Dashboard** | 内置 Web 服务器，浏览器即用 |
| **插件系统** | YAML 工作流 + WASM 自定义逻辑 |

---

## 对比竞品

| | APTIR | CyberChef | Capa (FLARE) | YARA | Velociraptor |
|------|:---:|:---:|:---:|:---:|:---:|
| 文件结构解析 | ✅ 16 种格式 | ❌ | ✅ PE | ❌ | ❌ |
| IOC 自动提取 | ✅ | ❌ | ❌ | ❌ | ❌ |
| MITRE ATT&CK 映射 | ✅ | ❌ | ✅ | ❌ | ❌ |
| LLM Agent 调查 | ✅ | ❌ | ❌ | ❌ | ❌ |
| 多格式报告 | ✅ 6 种 | ❌ | ❌ | ❌ | ❌ |
| 沙箱集成 | ✅ | ❌ | ❌ | ❌ | ❌ |
| 插件系统 | ✅ | ❌ | ❌ | ❌ | ❌ |
| 单机运行 | ✅ | ✅ | ✅ | ✅ | ❌ |
| 部署复杂度 | 1 文件 | 1 网页 | Python | 1 文件 | 集群 |

**APTIR 是唯一覆盖"解析→IOC→ATT&CK→报告→规则"全流程的单体工具。**

---

## 技术亮点

### ReAct Agent + 并行工具执行

采用 ReAct（Reasoning + Acting）架构，LLM 自主规划工具调用链。当 LLM 请求多个独立工具时，Agent 通过 `std::thread::scope` 并行执行——将典型调查从约 10 轮缩短到 3-5 轮。

### 确定性优先，LLM 增强

L1-L4 取证层不依赖 LLM。LLM 作为可选的增强层（L5），不可用或失败时不影响核心分析。Agent 中途 LLM 失败会降级返回部分发现，而非崩溃。

### 插件注入 LLM 知识

YAML 插件可声明 `llm_knowledge`（领域 TTP/IOC）和 `llm_sop`（调查步骤），启动时自动注入 LLM 系统提示。插件作者的专业经验直接变成 Agent 的调查能力。

### 结构化上下文压缩

对话超限时不是简单删除旧消息，而是提取关键事实（工具类别、严重性、MITRE、CVE、IOC）并压缩为结构化摘要，94% 压缩率同时保留核心证据。

### WASM 沙箱 + 能力模型

插件系统支持双轨扩展：YAML 编排 16 个工具，WASM 运行自定义逻辑。

WASM 插件并非不能访问资源——而是通过**声明式能力模型**按需获取：

```yaml
# 插件 manifest 声明所需权限
permissions: [read_file, network]
```

主机根据声明在 wasmtime 沙箱中暴露对应的 host function：
- `host_read_file` — 读取案件证据文件
- `host_http_get` — HTTP 请求（VirusTotal 查杀、MISP 查询等）
- `host_log` — 日志输出

未声明的能力调用返回 `-1`（权限拒绝）。这样既保持了沙箱隔离，又允许插件完成有意义的分析任务。

### 文件系统 Case Vault

案件以文件系统目录存储，SHA-256 证据哈希 + JSONL 审计清单。加密实验包通过 AES-CTR + 链哈希实现完整性验证——接收方可独立验证包未被篡改。

---

## License

MIT OR Apache-2.0，可自由用于商业和开源项目。

---

## 链接

- [使用手册](USAGE.md)
- [场景指南](SCENARIOS.md)
- [插件开发](PLUGIN_DEV.md)
- [GitHub](https://github.com/LielingAi/APTIR)
- [安全报告](mailto:security@example.com)
