use crate::agents::tool_registry::AgentTool;
use crate::agents::types::ToolResult;
use crate::core::AptirError;
use crate::vault::CaseVault;
use log::{info, warn};

/// Execute a tool with human-in-the-loop guard for high-impact operations.
pub fn execute_with_guard(
    vault: &CaseVault,
    tool: &dyn AgentTool,
    args: &serde_json::Value,
) -> Result<ToolResult, AptirError> {
    if tool.requires_confirmation() {
        // CLI approval prompt
        let prompt_text = format!(
            "\n[APPROVAL REQUIRED]\nTool: {}\nArgs: {}\nReason: {}\nExecute? [y/N]: ",
            tool.name(),
            args,
            tool.description()
        );
        if !prompt_user(&prompt_text) {
            warn!("tool execution declined by user: {}", tool.name());
            return Ok(ToolResult::error("declined by operator"));
        }
    }

    info!("executing tool: {} args={}", tool.name(), args);
    let result = tool.execute(vault, args);
    match &result {
        Ok(r) => info!("tool {} succeeded: {}", tool.name(), r.summary),
        Err(e) => warn!("tool {} failed: {e}", tool.name()),
    }
    result
}

fn prompt_user(text: &str) -> bool {
    use std::io::{self, Write};
    let mut stdout = io::stdout();
    let _ = stdout.write_all(text.as_bytes());
    let _ = stdout.flush();
    let mut input = String::new();
    if io::stdin().read_line(&mut input).is_err() {
        return false;
    }
    let trimmed = input.trim().to_ascii_lowercase();
    trimmed == "y" || trimmed == "yes"
}
