# 安全政策 / Security Policy

## 支持的版本 / Supported Versions

| 版本 | 支持状态 |
|------|---------|
| 0.1.x | ✅ 活跃支持 |

## 报告漏洞 / Reporting a Vulnerability

**请勿在公开 Issue 或讨论中报告安全漏洞。**

**Please do not report security vulnerabilities through public GitHub issues or discussions.**

### 报告渠道 / Reporting Channel

请通过电子邮件私下报告：

- 安全团队邮箱：[security@example.com](mailto:security@example.com)
- （在项目有明确维护者邮箱前，此邮箱为占位符，请替换为实际维护者邮箱）

### 报告内容 / What to Include

- 漏洞类型（如路径遍历、RCE、信息泄露）
- 影响版本
- 复现步骤或 PoC
- 可能的修复建议（可选）

### 响应时间 / Response Timeline

| 阶段 | 时间 |
|------|------|
| 确认收到 | 72 小时内 |
| 初步评估 | 7 天内 |
| 修复发布 | 根据严重程度，30-90 天内 |

---

## 安全实践 / Security Practices

### 设计原则 / Design Principles

- **确定性层独立**: L1-L4 取证层不依赖 LLM，LLM 故障不影响核心功能
- **操作审批**: 高风险操作（如 lab export）需人工 `y/N` 确认
- **路径安全**: 所有文件路径操作均经过规范化与边界校验
- **零 unsafe**: 生产代码中零 `unsafe` 使用
- **审计追踪**: 每步操作写入 JSONL 审计日志

### 已知限制 / Known Limitations

| 问题 | 状态 | 说明 |
|------|------|------|
| yara-x / wasmtime CRITICAL | ⚠️ 阻塞中 | 等待 yara-x 1.16.0 发布修复 |
| LLM 输出不可信 | ⚠️ 设计如此 | LLM 建议需人工审核，不直接执行 |

### 安全相关依赖 / Security-Relevant Dependencies

| 依赖 | 用途 | 关注点 |
|------|------|--------|
| `yara-x` | YARA 规则引擎 | 待 1.16.0 修复 wasmtime CRITICAL |
| `ureq` | HTTP 客户端 | 定期更新以获取安全补丁 |
| `evtx` | Windows 事件日志 | 定期更新以获取安全补丁 |

---

## 漏洞披露政策 / Disclosure Policy

- 确认漏洞后，维护者将在 90 天内（严重漏洞 30 天内）发布修复
- 修复发布后，漏洞详情将公开披露（CVE 编号如适用）
- 报告者将获得致谢（如希望公开身份）
