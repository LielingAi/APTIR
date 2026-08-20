/// Bridge: expose YAML plugins as Agent tools that the LLM can invoke.
use crate::agents::tool_registry::AgentTool;
use crate::agents::types::ToolResult;
use crate::core::AptirError;
use crate::plugins::yaml_plugin::YamlPlugin;
use crate::vault::CaseVault;

/// Wraps a YAML plugin as a callable AgentTool.
/// The plugin is owned and executed as a sub-workflow.
pub struct PluginAgentTool {
    plugin: YamlPlugin,
}

impl PluginAgentTool {
    pub fn new(plugin: YamlPlugin) -> Self {
        Self { plugin }
    }
}

impl AgentTool for PluginAgentTool {
    fn name(&self) -> &str {
        &self.plugin.name
    }

    fn description(&self) -> &str {
        &self.plugin.description
    }

    fn parameters_schema(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {}
        })
    }

    fn requires_confirmation(&self) -> bool {
        false
    }

    fn execute(&self, vault: &CaseVault, _args: &serde_json::Value) -> Result<ToolResult, AptirError> {
        let result = self.plugin.run(vault)?;
        let data = serde_json::json!({
            "plugin": result.plugin_name,
            "steps_executed": result.steps_executed,
            "steps_failed": result.steps_failed,
            "findings_count": result.findings_count,
            "output": result.output,
        });
        Ok(ToolResult::new(data))
    }
}
