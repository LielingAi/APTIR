# APTIR — 产品介绍

> **单兵 DFIR 取证工作台** | v0.3.2 | MIT/Apache-2.0

## 解决什么问题

安全分析师每天面对大量可疑文件。传统流程要手动切换多个工具——IDA 看结构、strings 提 IOC、VirusTotal 查杀、YARA 写规则、Word 写报告，**一个样本 2–4 小时**。

APTIR 用一条命令替代整个流程：

```bash
aptir analyze --sample suspicious.dll
# → 30 秒后：HTML 报告 + ATT&CK 图层 + YARA + Sigma + STIX
```

## 目标用户

| 用户 | 痛点 | APTIR 怎么帮 |
|------|------|-------------|
| **SOC 分析师** | 每天处理大量告警附件，鉴定效率低 | 一条命令 30 秒出结果 |
| **DFIR 顾问** | 客户要完整报告，手工写耗时 | 自动生成 6 格式报告 |
| **威胁情报团队** | 手动提取 IOC，格式不统一 | 自动提取 + STIX 标准化 + MISP 对接 |
| **红队** | 不确定载荷是否被 YARA/行为规则检出 | 上场前自检，改到零发现 |
| **安全讲师** | 需要直观演示攻击链 | Web Dashboard 投影，展示完整分析过程 |

## 核心能力

### 智能分析

| 能力 | 说明 |
|------|------|
| **16 文件格式** | PE / ELF / Mach-O / PDF / Office / 脚本 / 文本 |
| **自动 IOC 提取** | URL / IP / 域名 / 哈希 / 邮箱 |
| **漏洞利用识别** | 19 条漏洞链规则，自动匹配 CVE |
| **内存取证** | 进程列表 / 注入检测 / VAD 遍历 / 镂空检测 |
| **网络分析** | PCAP 解析 → DNS / HTTP / TLS / DGA / C2 |
| **EVTX 日志** | Windows 安全事件 ID 自动解析 |
| **注册表分析** | Run / RunOnce / Services 持久化提取 |

### LLM Agent 调查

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
Agent: "发现 T1547.001 注册表持久化 + T1055 进程注入，置信度 high"
```

16 个取证工具，Agent 自主规划调用顺序，支持并行执行。**不配 LLM 也能用**——确定性分析独立工作。

## 对比竞品

| | APTIR | CyberChef | Capa (FLARE) | YARA | Velociraptor |
|------|:---:|:---:|:---:|:---:|:---:|
| 文件结构解析 | ✅ 16 种 | ❌ | ✅ PE | ❌ | ❌ |
| IOC 自动提取 | ✅ | ❌ | ❌ | ❌ | ❌ |
| MITRE ATT&CK 映射 | ✅ | ❌ | ✅ | ❌ | ❌ |
| LLM Agent 调查 | ✅ | ❌ | ❌ | ❌ | ❌ |
| 多格式报告 | ✅ 6 种 | ❌ | ❌ | ❌ | ❌ |
| 沙箱集成 | ✅ | ❌ | ❌ | ❌ | ❌ |
| 插件系统 | ✅ | ❌ | ❌ | ❌ | ❌ |
| 单机运行 | ✅ | ✅ | ✅ | ✅ | ❌ |
| 部署复杂度 | 1 文件 | 1 网页 | Python | 1 文件 | 集群 |

**APTIR 是唯一覆盖「解析→IOC→ATT&CK→报告→规则」全流程的单体工具。**

## 技术亮点

### ReAct Agent + 并行工具执行

采用 ReAct（Reasoning + Acting）架构，LLM 自主规划工具调用链。独立工具通过 `std::thread::scope` 并行执行——将典型调查从约 10 轮缩短到 3–5 轮。

### 确定性优先，LLM 增强

L1-L4 取证层不依赖 LLM。LLM 作为可选增强层（L5），不可用或失败时自动降级确定性流水线，不影响核心分析。

### 插件注入 LLM 知识

YAML 插件可声明 `llm_knowledge`（领域 TTP/IOC）和 `llm_sop`（调查步骤），启动时自动注入 LLM 提示。插件作者的专业经验直接变成 Agent 的调查能力。

### 结构化上下文压缩

对话超限时提取关键事实（工具类别、严重性、MITRE、CVE、IOC）压缩为结构化摘要，94% 压缩率同时保留核心证据。

### WASM 沙箱 + 能力模型

插件支持双轨扩展：YAML 编排 16 个工具，WASM 运行自定义逻辑。WASM 通过**声明式能力模型**按需获取资源：

```yaml
permissions: [read_file, network]   # 插件 manifest 声明所需权限
```

主机根据声明在 wasmtime 沙箱中暴露对应 host function；未声明的能力调用返回 `-1`（权限拒绝）。既保持沙箱隔离，又允许插件完成有意义的分析。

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
