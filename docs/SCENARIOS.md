# APTIR 场景指南

8 个实战场景，覆盖从快速鉴定到 APT 专项调查的典型用法。

---

## 场景 1：邮件附件快速鉴定

**角色**：SOC 一级分析师 · **无需 LLM**

```bash
aptir analyze --sample attachment.pdf
# → detected file type: PDF
# → [HIGH] PDF with JavaScript and Embedded Executable
#     Technique: T1204.001 | Tactic: execution
#     Suspected CVEs: CVE-2023-26369
```

**产出**：HTML 报告 + ATT&CK 图层 + 自动 YARA。

## 场景 2：APT 组织专项调查

**角色**：威胁情报分析师 · **需 LLM**

```bash
aptir plugin install --path plugins/lazarus_hunter.yml   # 装领域知识插件
aptir case new --name lazarus-investigation
aptir run --case <case>   # Agent 自动加载插件，比对历史案件，执行专项规则
```

**产出**：攻击链 + MITRE 映射 + 组织匹配度 + STIX 导出。

## 场景 3：勒索软件应急响应

**角色**：DFIR 顾问 · **无需 LLM**

```bash
aptir case new --name ransomware-2025-q2
aptir collect --case <case> --profile full   # 收集证据
aptir run --case <case>                      # 确定性流水线分析
aptir report generate --case <case>          # 生成客户报告
aptir lab export --case <case> --out ransomware_report.zip --password xxx
```

**产出**：MD/HTML 报告 + 加密证据包（链完整性可验证）。

## 场景 4：红队载荷自检

**角色**：红队队员 · **无需 LLM**

```bash
aptir analyze --sample loader.dll
aptir analyze --sample dropper.exe
# → [CRITICAL] Mimikatz credential theft → 需要混淆
# → no exploit chain indicators detected → 安全
```

**产出**：每个文件的检出清单，改到零发现。

## 场景 5：威胁情报生产

**角色**：威胁情报团队 · **无需 LLM**

```bash
for f in samples/*; do aptir analyze --sample "$f"; done
# sigma_rules.yml → SIEM / stix_bundle.json → MISP / generated_rules.yar → 端点
```

**产出**：每个样本自动生成 6 种格式情报。

## 场景 6：MISP 联动调查

**角色**：威胁情报平台运营 · **无需 LLM**

```bash
aptir misp search --type sha256 --value abc123...   # 查已知 IOC
aptir analyze --sample unknown.exe                   # 分析样本
aptir misp push --case <case>                        # 推送发现
```

**产出**：IOC 双向同步。

## 场景 7：安全教学演示

**角色**：安全讲师 · **无需 LLM**

```bash
aptir analyze --sample apt_sample.exe
aptir serve --case <case>   # 投影 Dashboard，展示文件结构/ATT&CK/关联图/YARA/Sigma/STIX
```

## 场景 8：自定义工作流（插件）

**角色**：DFIR 研究员 · **LLM 可选**

```yaml
# plugins/financial_malware.yml
name: financial_malware_scan
version: "1.0"
llm_knowledge: |
  金融木马 TTP: T1555 凭证窃取, T1113 屏幕截图, T1041 C2 数据外传...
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
aptir plugin install --path plugins/financial_malware.yml
aptir plugin run --name financial_malware_scan --case <case>
```

---

## 场景矩阵

| 角色 | 命令 | LLM | 关键产出 |
|------|------|:---:|------|
| SOC 分析师 | `analyze --sample` | ❌ | HTML 报告 + ATT&CK |
| 威胁情报 | `run` + LLM | ✅ | 攻击链 + STIX + Sigma |
| DFIR 顾问 | `run` + `lab export` | ❌ | 加密证据包 |
| 红队 | `analyze --sample` | ❌ | 检出清单 |
| SOC 运营 | `misp search/push` | ❌ | 威胁情报同步 |
| 讲师 | `serve` | ❌ | 交互式 Dashboard |
| 研究员 | `plugin install/run` | ✅ | 自定义工作流 |
