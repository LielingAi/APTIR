# APTIR 场景指南

---

## 场景 1：邮件附件快速鉴定

**角色**：SOC 一级分析师  
**目标**：30 秒内判断邮件附件是否恶意  
**不需要 LLM**

```bash
# 一条命令
aptir analyze --sample attachment.pdf

# 输出:
# [analyze] detected file type: PDF
# [analyze] 2 exploit chain match(es):
#   [HIGH] PDF with JavaScript and Embedded Executable
#     Technique: T1204.001 | Tactic: execution
#     Suspected CVEs: CVE-2023-26369
# [analyze] navigator: cases/.../attack_navigator_layer.json
#
# → 浏览器打开 http://127.0.0.1:8765 看完整报告
```

**产出**：HTML 报告 + MITRE ATT&CK 图层 + 自动 YARA 规则。

---

## 场景 2：APT 组织专项调查

**角色**：威胁情报分析师  
**目标**：判断样本是否属于 Lazarus 组织  
**需要 LLM**

```bash
# 1. 安装领域知识插件
aptir plugin install --path plugins/lazarus_hunter.yml

# 2. 创建案件 + 放入样本
aptir case new --name lazarus-investigation

# 3. Agent 调查（自动加载 lazarus_hunter 领域知识）
aptir run --case <case>

# Agent 自主执行:
#  → 解析样本结构
#  → 提取 IOC
#  → 比对历史案件 (RAG)
#  → 执行 Lazarus 专项狩猎规则
#  → 生成 YARA 检测规则
#  → 输出结构化调查报告
```

**产出**：完整的攻击链 + MITRE 映射 + Lazarus 组织匹配度 + STIX 导出。

---

## 场景 3：勒索软件应急响应

**角色**：DFIR 顾问  
**目标**：4 小时内交付客户应急报告  
**不需要 LLM**

```bash
# 1. 创建案件 + 收集证据
aptir case new --name ransomware-2025-q2
aptir collect --case <case> --profile full

# 2. 确定性流水线分析
aptir run --case <case>

# 3. 查看结果
aptir status --case <case>
# evidence records: 5
# findings: 12
# correlations: 8

# 4. 生成客户报告
aptir report generate --case <case>

# 5. 导出加密实验包（发给客户/保险公司）
aptir lab export --case <case> --out ransomware_report.zip --password xxx
```

**产出**：Markdown 报告 + HTML 报告 + 加密证据包（链完整性可验证）。

---

## 场景 4：红队载荷自检

**角色**：红队队员  
**目标**：行动前确认载荷不被 YARA/行为规则检出  
**不需要 LLM**

```bash
# 检查每个 payload
aptir analyze --sample loader.dll
aptir analyze --sample dropper.exe
aptir analyze --sample payload.docx

# 看发现
# → [CRITICAL] Mimikatz credential theft → 不能直接用，需要混淆
# → [HIGH] PowerShell obfuscation detected → 换编码方式
# → no exploit chain indicators detected → 这个安全
```

**产出**：每个文件的检出清单，改到零发现为止。

---

## 场景 5：威胁情报生产

**角色**：威胁情报团队  
**目标**：从样本批量生产 STIX/Sigma/YARA 规则  
**不需要 LLM**

```bash
# 批量分析样本目录
for f in samples/*; do
    aptir analyze --sample "$f"
done

# 提取产物:
# reports/sigma_rules.yml     → 喂给 SIEM
# reports/stix_bundle.json    → 喂给 MISP/OpenCTI
# reports/generated_rules.yar → 部署到端点
```

**产出**：每个样本自动生成 6 种格式的威胁情报。

---

## 场景 6：MISP 联动调查

**角色**：威胁情报平台运营  
**目标**：查 IOC + 推送发现到 MISP  
**不需要 LLM**

```bash
# 1. 查已知 IOC
aptir misp search --type sha256 --value abc123...
# → 3 results, event: 12345

# 2. 分析样本
aptir analyze --sample unknown.exe

# 3. 推送发现到 MISP
aptir misp push --case <case>
# → MISP event created: 12346
```

---

## 场景 7：安全教学演示

**角色**：安全讲师  
**目标**：带学生看完整攻击链  
**不需要 LLM**

```bash
# 准备一个 APT 样本
aptir analyze --sample apt_sample.exe

# 打开 Dashboard 投影
aptir serve --case <case>

# 展示:
# - 文件结构分析 (PE/ELF/PDF 解析)
# - IOC 提取结果
# - MITRE ATT&CK 技术映射
# - 攻击链关联图
# - 自动生成的 YARA/Sigma 规则
# - STIX 2.1 威胁情报格式
```

---

## 场景 8：自定义工作流（插件）

**角色**：DFIR 研究员  
**目标**：固化一套分析 SOP 为可分享的插件  
**需要 LLM (可选)**

```yaml
# plugins/financial_malware.yml
name: financial_malware_scan
version: "1.0"
description: "金融恶意软件专项分析"

llm_knowledge: |
  金融木马 TTP: T1555 凭证窃取, T1113 屏幕截图,
  T1041 C2 数据外传...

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
# 安装 + 使用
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
| 讲师 | `serve` | ❌ | 交互式教学 Dashboard |
| 研究员 | `plugin install/run` | ✅ | 自定义工作流 |

---

## 沙箱执行（进阶）

```bash
# 自建 CAPE 沙箱
export APTIR_CAPE_URL=http://192.168.1.100:8000
export APTIR_CAPE_API_KEY=xxx
export APTIR_AUTO_SANDBOX=1

# 现在 aptir run 会自动提交样本到沙箱
# 行为分析结果（进程树 + API 调用 + 网络 + DNS）
# 自动合并到分析流水线

# 或手动提交
aptir sandbox submit --sample <file>
```
