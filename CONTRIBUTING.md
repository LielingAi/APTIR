# 贡献指南 / Contributing Guide

感谢您对 APTIR 的兴趣！本指南帮助您快速上手贡献。

Thank you for your interest in APTIR! This guide helps you get started contributing.

---

## 环境设置 Environment Setup

```bash
# 克隆仓库
git clone https://github.com/LielingAi/APTIR.git
cd aptir

# 检查 Rust 版本（需 1.78+）
rustc --version

# 运行测试
cargo test

# 运行 Clippy（零警告）
cargo clippy --all-targets --all-features -- -D warnings
```

## 报告问题 / Reporting Issues

### Bug 报告 Bug Reports

请包含以下信息：
- 操作系统和版本
- Rust 版本 (`rustc --version`)
- 复现步骤
- 预期行为与实际行为
- 相关日志或错误输出

### 功能请求 Feature Requests

请描述：
- 使用场景
- 期望的功能行为
- 可能涉及的现有模块

### 安全漏洞 Security Vulnerabilities

**请勿在公开 Issue 中报告安全漏洞。**

请通过电子邮件发送至：[security@example.com](mailto:security@example.com)。

详情见 [SECURITY.md](./SECURITY.md)。

---

## 代码贡献 / Code Contributions

### 开发流程 Development Workflow

1. **Fork 仓库** / Fork the repository
2. **创建分支** / Create a branch: `git checkout -b feature/your-feature`
3. **编写代码** / Write code with tests
4. **确保检查通过** / Ensure checks pass:
   ```bash
   cargo test
   cargo clippy --all-targets --all-features -- -D warnings
   ```
5. **提交 PR** / Open a Pull Request

### 代码规范 Code Standards

| 规则 | Rule | 说明 |
|------|------|------|
| **零 unsafe** | Zero unsafe | 生产代码禁止使用 `unsafe` |
| **零 unwrap** | Zero unwrap | 生产代码禁止使用 `unwrap()` 和 `expect()`；使用 `?` 或显式错误处理 |
| **零 warnings** | Zero warnings | `cargo clippy --all-targets --all-features -- -D warnings` 必须全绿 |
| **测试覆盖** | Test coverage | 新增功能必须附带单元测试 |
| **文档** | Documentation | 公共 API 须有 `///` 文档注释 |

### 提交信息规范 Commit Message Style

遵循 [Conventional Commits](https://www.conventionalcommits.org/) 规范：

```
feat(agent): 添加并行工具执行支持
fix(vault): 修复路径遍历漏洞
docs(readme): 更新快速开始指南
test(memory): 添加注入检测单元测试
refactor(llm): 统一错误处理模式
```

### PR 模板 Pull Request Template

PR 描述请包含：
- **变更动机** / Motivation: 为什么需要这个变更
- **变更内容** / Changes: 具体改了什么
- **测试** / Testing: 如何验证的
- **影响范围** / Impact: 是否破坏向后兼容

---

## 项目结构 / Project Structure

```
src/
  main.rs           → CLI 入口
  vault.rs          → 案件仓库（CaseVault）
  agents/
    mod.rs          → ReAct Agent 主循环
    tool_registry.rs → 工具注册表（16 个工具）
    layer_tools.rs  → L1-L4 Layer 适配工具
    types.rs        → Agent 共享类型
  skills/
    llm_client.rs   → LLM 客户端（4 后端）
  layers/           → 确定性取证层（L1-L4）
  evidence/         → 证据解析器
  report/           → 报告生成器
  ...
```

---

## 社区行为准则 / Code of Conduct

- 尊重所有参与者
- 建设性地提出批评
- 关注技术问题而非个人
- 帮助新贡献者融入

---

## 许可证 / License

所有贡献均按照项目的 [MIT OR Apache-2.0](LICENSE-MIT) 双许可证发布。

By contributing, you agree that your contributions will be licensed under the project's dual [MIT OR Apache-2.0](LICENSE-MIT) license.
