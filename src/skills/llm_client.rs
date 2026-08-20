use std::env;
use std::io::Write;
use std::time::Duration;
use crate::core::AptirError;

// ============================================================================
// Function Calling Types
// ============================================================================

/// A chat message for LLM conversation with tool support.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ChatMessage {
    pub role: String,
    pub content: Option<String>,
    /// For assistant messages that request tool calls.
    pub tool_calls: Option<Vec<LlmToolCall>>,
    /// For tool result messages; must match the `id` of the tool call.
    pub tool_call_id: Option<String>,
}

#[allow(dead_code)]
impl ChatMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self { role: "system".to_string(), content: Some(content.into()), tool_calls: None, tool_call_id: None }
    }
    pub fn user(content: impl Into<String>) -> Self {
        Self { role: "user".to_string(), content: Some(content.into()), tool_calls: None, tool_call_id: None }
    }
    pub fn assistant(content: impl Into<String>) -> Self {
        Self { role: "assistant".to_string(), content: Some(content.into()), tool_calls: None, tool_call_id: None }
    }
    pub fn tool(tool_call_id: impl Into<String>, content: impl Into<String>) -> Self {
        Self { role: "tool".to_string(), content: Some(content.into()), tool_calls: None, tool_call_id: Some(tool_call_id.into()) }
    }
    pub fn assistant_with_tools(content: Option<String>, tool_calls: Vec<LlmToolCall>) -> Self {
        Self { role: "assistant".to_string(), content, tool_calls: Some(tool_calls), tool_call_id: None }
    }
}

/// Definition of a tool that an LLM can call.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct LlmToolDefinition {
    pub name: String,
    pub description: String,
    pub parameters: serde_json::Value,
}

#[allow(dead_code)]
impl LlmToolDefinition {
    pub fn new(name: impl Into<String>, description: impl Into<String>, parameters: serde_json::Value) -> Self {
        Self { name: name.into(), description: description.into(), parameters }
    }

    pub fn to_openai_tool(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            }
        })
    }

    pub fn to_claude_tool(&self) -> serde_json::Value {
        serde_json::json!({
            "name": self.name,
            "description": self.description,
            "input_schema": self.parameters,
        })
    }

    pub fn to_ollama_tool(&self) -> serde_json::Value {
        self.to_openai_tool()
    }
}

/// A tool call requested by the LLM.
#[derive(Debug, Clone, PartialEq)]
#[allow(dead_code)]
pub struct LlmToolCall {
    pub id: String,
    pub function: String,
    pub arguments: serde_json::Value,
}

/// Unified response from an LLM that may contain text and/or tool calls.
#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub struct LlmResponse {
    pub content: Option<String>,
    pub tool_calls: Vec<LlmToolCall>,
}

#[allow(dead_code)]
impl LlmResponse {
    pub fn has_tool_calls(&self) -> bool {
        !self.tool_calls.is_empty()
    }
}

// ============================================================================
// LlmClient
// ============================================================================

/// Unified LLM client supporting multiple backends via native HTTP APIs.
///
/// # Configuration via environment variables
///
/// | Variable | Description | Default |
/// |----------|-------------|---------|
/// | `APTIR_LLM_PROVIDER` | Backend to use: `openai`, `claude`, `ollama`, or `cmd` | auto-detected |
/// | `APTIR_LLM_API_KEY`  | API key (used for OpenAI/Claude when provider-specific key is absent) | 鈥?|
/// | `APTIR_LLM_MODEL`    | Model name | `gpt-4o-mini` / `claude-3-haiku-20240307` / `llama3` |
/// | `APTIR_LLM_URL`      | Custom base URL for the provider | provider default |
/// | `APTIR_LLM_CMD`      | External command line (only used when provider=`cmd`) | 鈥?|
/// | `APTIR_LLM_TIMEOUT`  | Request timeout in seconds | 120 |
///
/// ## Provider-specific API keys
/// - `OpenAI`: `OPENAI_API_KEY` (preferred) or `APTIR_LLM_API_KEY`
/// - Claude: `ANTHROPIC_API_KEY` (preferred) or `APTIR_LLM_API_KEY`
///
/// ## Auto-detection order (when `APTIR_LLM_PROVIDER` is unset)
/// 1. If `APTIR_LLM_CMD` is set 鈫?`cmd`
/// 2. If `ANTHROPIC_API_KEY` is set 鈫?`claude`
/// 3. If `OPENAI_API_KEY` is set 鈫?`openai`
/// 4. Otherwise 鈫?`cmd`
///
/// HTTP API calls are retried up to 3 times with exponential backoff (1s, 2s, 4s).
pub struct LlmClient {
    provider: LlmProvider,
    model: String,
    api_key: Option<String>,
    base_url: String,
    timeout_secs: u64,
    cmd: Option<String>, // fallback for provider=cmd
}

enum LlmProvider {
    OpenAI,
    Claude,
    Ollama,
    Cmd,
}

impl LlmClient {
    pub fn from_env() -> Self {
        let provider = match env::var("APTIR_LLM_PROVIDER").as_deref() {
            Ok("openai") => LlmProvider::OpenAI,
            Ok("claude") => LlmProvider::Claude,
            Ok("ollama") => LlmProvider::Ollama,
            Ok("cmd") => LlmProvider::Cmd,
            _ => {
                if env::var("APTIR_LLM_CMD").is_ok() {
                    LlmProvider::Cmd
                } else if env::var("ANTHROPIC_API_KEY").is_ok() {
                    LlmProvider::Claude
                } else if env::var("OPENAI_API_KEY").is_ok() {
                    LlmProvider::OpenAI
                } else {
                    LlmProvider::Cmd
                }
            }
        };

        let model = env::var("APTIR_LLM_MODEL").unwrap_or_else(|_| match provider {
            LlmProvider::OpenAI => "gpt-4o-mini".to_string(),
            LlmProvider::Claude => "claude-3-haiku-20240307".to_string(),
            LlmProvider::Ollama => "llama3".to_string(),
            LlmProvider::Cmd => String::new(),
        });

        let api_key = match provider {
            LlmProvider::OpenAI => env::var("OPENAI_API_KEY").ok().or_else(|| env::var("APTIR_LLM_API_KEY").ok()),
            LlmProvider::Claude => env::var("ANTHROPIC_API_KEY").ok().or_else(|| env::var("APTIR_LLM_API_KEY").ok()),
            _ => None,
        };

        let base_url = env::var("APTIR_LLM_URL").unwrap_or_else(|_| match provider {
            LlmProvider::OpenAI => "https://api.openai.com".to_string(),
            LlmProvider::Claude => "https://api.anthropic.com".to_string(),
            LlmProvider::Ollama => "http://localhost:11434".to_string(),
            LlmProvider::Cmd => String::new(),
        });

        let timeout_secs = env::var("APTIR_LLM_TIMEOUT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(120);

        let cmd = env::var("APTIR_LLM_CMD").ok();

        Self { provider, model, api_key, base_url, timeout_secs, cmd }
    }

    pub fn is_available(&self) -> bool {
        match self.provider {
            LlmProvider::Cmd => self.cmd.is_some(),
            LlmProvider::Ollama => true,
            _ => self.api_key.is_some(),
        }
    }

    /// Legacy text-only query. Backward compatible.
    pub fn query(&self, prompt: &str) -> Result<String, AptirError> {
        match self.provider {
            LlmProvider::OpenAI => self.query_openai(prompt),
            LlmProvider::Claude => self.query_claude(prompt),
            LlmProvider::Ollama => self.query_ollama(prompt),
            LlmProvider::Cmd => self.query_cmd(prompt),
        }
    }

    /// Send a structured prompt with system context.
    #[allow(dead_code)]
    pub fn query_with_context(&self, system: &str, user_prompt: &str) -> Result<String, AptirError> {
        let full_prompt = format!("{system}\n\n{user_prompt}");
        self.query(&full_prompt)
    }

    /// Query with tool calling support.
    ///
    /// # Arguments
    /// * `messages` - Conversation history including system/user/assistant/tool roles
    /// * `tools` - Available tools the LLM may choose to invoke
    ///
    /// # Returns
    /// `LlmResponse` containing optional text content and zero or more tool call requests.
    #[allow(dead_code)]
    pub fn query_with_tools(
        &self,
        messages: &[ChatMessage],
        tools: &[LlmToolDefinition],
    ) -> Result<LlmResponse, AptirError> {
        match self.provider {
            LlmProvider::OpenAI => self.query_openai_tools(messages, tools),
            LlmProvider::Claude => self.query_claude_tools(messages, tools),
            LlmProvider::Ollama => self.query_ollama_tools(messages, tools),
            LlmProvider::Cmd => self.query_cmd_tools(messages, tools),
        }
    }

    // ========================================================================
    // Legacy provider-specific text-only queries
    // ========================================================================

    fn query_openai(&self, prompt: &str) -> Result<String, AptirError> {
        let api_key = self.api_key.as_ref().ok_or_else(|| AptirError::Command("OPENAI_API_KEY not set".to_string()))?;
        let url = format!("{}/v1/chat/completions", self.base_url);
        let body = serde_json::json!({
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.3,
            "max_tokens": 2048,
        });
        let headers = vec![
            ("Authorization".to_string(), format!("Bearer {api_key}")),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];
        let json = post_json(&url, &body, &headers, self.timeout_secs)?;
        extract_openai_content(&json)
    }

    fn query_claude(&self, prompt: &str) -> Result<String, AptirError> {
        let api_key = self.api_key.as_ref().ok_or_else(|| AptirError::Command("ANTHROPIC_API_KEY not set".to_string()))?;
        let url = format!("{}/v1/messages", self.base_url);
        let body = serde_json::json!({
            "model": self.model,
            "max_tokens": 2048,
            "temperature": 0.3,
            "messages": [{"role": "user", "content": prompt}],
        });
        let headers = vec![
            ("x-api-key".to_string(), api_key.clone()),
            ("anthropic-version".to_string(), "2023-06-01".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];
        let json = post_json(&url, &body, &headers, self.timeout_secs)?;
        extract_claude_content(&json)
    }

    fn query_ollama(&self, prompt: &str) -> Result<String, AptirError> {
        let url = format!("{}/api/generate", self.base_url);
        let body = serde_json::json!({
            "model": self.model,
            "prompt": prompt,
            "stream": false,
            "options": {
                "temperature": 0.3,
                "num_predict": 2048,
            }
        });
        let headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        let json = post_json(&url, &body, &headers, self.timeout_secs)?;
        json.get("response")
            .and_then(|v| v.as_str())
            .map(std::string::ToString::to_string)
            .ok_or_else(|| AptirError::Command("Ollama response missing 'response' field".to_string()))
    }

    fn query_cmd(&self, prompt: &str) -> Result<String, AptirError> {
        let cmd = self.cmd.as_ref().ok_or_else(|| AptirError::Command("APTIR_LLM_CMD not set".to_string()))?;
        run_external_llm(cmd, prompt, self.timeout_secs)
    }

    // ========================================================================
    // Tool-enabled provider-specific queries
    // ========================================================================

    #[allow(dead_code)]
    fn query_openai_tools(&self, messages: &[ChatMessage], tools: &[LlmToolDefinition]) -> Result<LlmResponse, AptirError> {
        let api_key = self.api_key.as_ref().ok_or_else(|| AptirError::Command("OPENAI_API_KEY not set".to_string()))?;
        let url = format!("{}/v1/chat/completions", self.base_url);

        let msgs: Vec<serde_json::Value> = messages.iter().map(|m| {
            let mut obj = serde_json::json!({
                "role": m.role,
                "content": m.content.as_deref().unwrap_or(""),
            });
            if let Some(tc) = &m.tool_calls {
                obj["tool_calls"] = serde_json::json!(
                    tc.iter().map(|t| serde_json::json!({
                        "id": t.id,
                        "type": "function",
                        "function": {
                            "name": t.function,
                            "arguments": t.arguments.to_string(),
                        }
                    })).collect::<Vec<_>>()
                );
            }
            if let Some(tid) = &m.tool_call_id {
                obj["tool_call_id"] = serde_json::json!(tid);
            }
            obj
        }).collect();

        let mut body = serde_json::json!({
            "model": self.model,
            "messages": msgs,
            "temperature": 0.3,
            "max_tokens": 2048,
        });

        if !tools.is_empty() {
            body["tools"] = serde_json::json!(tools.iter().map(|t| t.to_openai_tool()).collect::<Vec<_>>());
        }

        let headers = vec![
            ("Authorization".to_string(), format!("Bearer {api_key}")),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];

        let json = post_json(&url, &body, &headers, self.timeout_secs)?;
        extract_openai_response(&json)
    }

    #[allow(dead_code)]
    fn query_claude_tools(&self, messages: &[ChatMessage], tools: &[LlmToolDefinition]) -> Result<LlmResponse, AptirError> {
        let api_key = self.api_key.as_ref().ok_or_else(|| AptirError::Command("ANTHROPIC_API_KEY not set".to_string()))?;
        let url = format!("{}/v1/messages", self.base_url);

        let msgs: Vec<serde_json::Value> = messages.iter().map(|m| {
            if m.role == "tool" {
                serde_json::json!({
                    "role": "user",
                    "content": [{
                        "type": "tool_result",
                        "tool_use_id": m.tool_call_id.as_deref().unwrap_or(""),
                        "content": m.content.as_deref().unwrap_or(""),
                    }]
                })
            } else if let Some(tc) = &m.tool_calls {
                let mut content = vec![];
                if let Some(text) = &m.content {
                    content.push(serde_json::json!({"type": "text", "text": text}));
                }
                for t in tc {
                    content.push(serde_json::json!({
                        "type": "tool_use",
                        "id": t.id,
                        "name": t.function,
                        "input": t.arguments,
                    }));
                }
                serde_json::json!({ "role": "assistant", "content": content })
            } else {
                serde_json::json!({
                    "role": m.role,
                    "content": m.content.as_deref().unwrap_or(""),
                })
            }
        }).collect();

        let mut body = serde_json::json!({
            "model": self.model,
            "max_tokens": 2048,
            "temperature": 0.3,
            "messages": msgs,
        });

        if !tools.is_empty() {
            body["tools"] = serde_json::json!(tools.iter().map(|t| t.to_claude_tool()).collect::<Vec<_>>());
        }

        let headers = vec![
            ("x-api-key".to_string(), api_key.clone()),
            ("anthropic-version".to_string(), "2023-06-01".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];

        let json = post_json(&url, &body, &headers, self.timeout_secs)?;
        extract_claude_response(&json)
    }

    #[allow(dead_code)]
    fn query_ollama_tools(&self, messages: &[ChatMessage], tools: &[LlmToolDefinition]) -> Result<LlmResponse, AptirError> {
        let url = format!("{}/api/chat", self.base_url);

        let msgs: Vec<serde_json::Value> = messages.iter().map(|m| {
            if m.role == "tool" {
                serde_json::json!({
                    "role": "user",
                    "content": format!("[Tool result for {}] {}", m.tool_call_id.as_deref().unwrap_or(""), m.content.as_deref().unwrap_or("")),
                })
            } else {
                serde_json::json!({
                    "role": m.role,
                    "content": m.content.as_deref().unwrap_or(""),
                })
            }
        }).collect();

        let mut body = serde_json::json!({
            "model": self.model,
            "messages": msgs,
            "stream": false,
            "options": {
                "temperature": 0.3,
                "num_predict": 2048,
            }
        });

        if !tools.is_empty() {
            body["tools"] = serde_json::json!(tools.iter().map(|t| t.to_ollama_tool()).collect::<Vec<_>>());
        }

        let headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        let json = post_json(&url, &body, &headers, self.timeout_secs)?;

        let message = json.get("message").ok_or_else(|| AptirError::Command("Ollama response missing message".to_string()))?;
        let content = message.get("content").and_then(|c| c.as_str()).map(std::string::ToString::to_string);

        let tool_calls = if let Some(arr) = message.get("tool_calls").and_then(|tc| tc.as_array()) {
            let parsed: Vec<LlmToolCall> = arr.iter().filter_map(|tc| {
                let func = tc.get("function")?;
                let name = func.get("name")?.as_str()?.to_string();
                let args = func.get("arguments").cloned().unwrap_or_else(|| serde_json::json!({}));
                Some(LlmToolCall { id: format!("ollama_{name}"), function: name, arguments: args })
            }).collect();
            if !arr.is_empty() && parsed.is_empty() {
                return Err(AptirError::Command("LLM returned malformed tool_calls".to_string()));
            }
            parsed
        } else {
            Vec::new()
        };

        Ok(LlmResponse { content, tool_calls })
    }

    #[allow(dead_code)]
    fn query_cmd_tools(&self, messages: &[ChatMessage], tools: &[LlmToolDefinition]) -> Result<LlmResponse, AptirError> {
        let cmd = self.cmd.as_ref().ok_or_else(|| AptirError::Command("APTIR_LLM_CMD not set".to_string()))?;

        let mut prompt = String::new();
        prompt.push_str("You are a DFIR assistant with access to tools.\n\n");
        prompt.push_str("Available tools:\n");
        for tool in tools {
            prompt.push_str(&format!("- {}: {}\n", tool.name, tool.description));
            prompt.push_str(&format!("  Parameters schema: {}\n", tool.parameters));
        }
        prompt.push_str("\nWhen you need to use a tool, output ONLY a JSON object in this exact format:\n");
        prompt.push_str("{\"tool_calls\": [{\"id\": \"1\", \"function\": \"tool_name\", \"arguments\": {\"param\": \"value\"}}]}\n");
        prompt.push_str("\nWhen you have a final answer, output ONLY a JSON object in this format:\n");
        prompt.push_str("{\"content\": \"Your final answer here.\"}\n\n");
        prompt.push_str("Conversation:\n");
        for msg in messages {
            prompt.push_str(&format!("{}: {}\n", msg.role, msg.content.as_deref().unwrap_or("")));
        }

        let raw = run_external_llm(cmd, &prompt, self.timeout_secs)?;

        // Try to parse as JSON response
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) {
            let content = json.get("content").and_then(|c| c.as_str()).map(std::string::ToString::to_string);
            let tool_calls = if let Some(arr) = json.get("tool_calls").and_then(|tc| tc.as_array()) {
                let parsed: Vec<LlmToolCall> = arr.iter().filter_map(|tc| {
                    Some(LlmToolCall {
                        id: tc.get("id")?.as_str()?.to_string(),
                        function: tc.get("function")?.as_str()?.to_string(),
                        arguments: tc.get("arguments").cloned().unwrap_or_else(|| serde_json::json!({})),
                    })
                }).collect();
                if !arr.is_empty() && parsed.is_empty() {
                    return Err(AptirError::Command("LLM returned malformed tool_calls".to_string()));
                }
                parsed
            } else {
                Vec::new()
            };
            return Ok(LlmResponse { content, tool_calls });
        }

        // Fallback: treat entire output as content
        Ok(LlmResponse { content: Some(raw), tool_calls: Vec::new() })
    }
}

// ============================================================================
// HTTP helpers
// ============================================================================

fn post_json(
    url: &str,
    body: &serde_json::Value,
    headers: &[(String, String)],
    timeout_secs: u64,
) -> Result<serde_json::Value, AptirError> {
    with_retry(
        || {
            let mut req = ureq::post(url)
                .config()
                .timeout_global(Some(Duration::from_secs(timeout_secs)))
                .build();
            for (k, v) in headers {
                req = req.header(k, v);
            }
            let mut response = match req.send_json(body.clone()) {
                Ok(r) => r,
                Err(ureq::Error::StatusCode(code)) if (400..500).contains(&code) => {
                    return Err(AptirError::usage(format!("HTTP {code}")));
                }
                Err(e) => return Err(AptirError::Command(format!("HTTP error: {e}"))),
            };
            response.body_mut().read_json()
                .map_err(|e| AptirError::Command(format!("JSON parse error: {e}")))
        },
        3,
    )
}

fn with_retry<T, F>(mut f: F, max_retries: u32) -> Result<T, AptirError>
where
    F: FnMut() -> Result<T, AptirError>,
{
    let mut last_err = None;
    for attempt in 0..max_retries {
        match f() {
            Ok(result) => return Ok(result),
            Err(e) => {
                // Do not retry client errors (4xx) or usage errors.
                if matches!(e, AptirError::Usage(_)) {
                    return Err(e);
                }
                last_err = Some(e);
                if attempt < max_retries - 1 {
                    std::thread::sleep(Duration::from_secs(2u64.pow(attempt)));
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| AptirError::Command("LLM query failed after retries".to_string())))
}

// ============================================================================
// Response extractors
// ============================================================================

fn extract_openai_content(json: &serde_json::Value) -> Result<String, AptirError> {
    json.get("choices")
        .and_then(|c| c.as_array())
        .and_then(|c| c.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|c| c.as_str())
        .map(std::string::ToString::to_string)
        .ok_or_else(|| AptirError::Command("OpenAI response missing content".to_string()))
}

fn extract_claude_content(json: &serde_json::Value) -> Result<String, AptirError> {
    json.get("content")
        .and_then(|c| c.as_array())
        .and_then(|c| c.first())
        .and_then(|c| c.get("text"))
        .and_then(|t| t.as_str())
        .map(std::string::ToString::to_string)
        .ok_or_else(|| AptirError::Command("Claude response missing content".to_string()))
}

#[allow(dead_code)]
fn extract_openai_response(json: &serde_json::Value) -> Result<LlmResponse, AptirError> {
    let message = json.get("choices")
        .and_then(|c| c.as_array())
        .and_then(|c| c.first())
        .and_then(|c| c.get("message"))
        .ok_or_else(|| AptirError::Command("OpenAI response missing message".to_string()))?;

    let content = message.get("content")
        .and_then(|c| c.as_str())
        .map(std::string::ToString::to_string);

    let tool_calls = if let Some(arr) = message.get("tool_calls").and_then(|tc| tc.as_array()) {
        let parsed: Vec<LlmToolCall> = arr.iter().filter_map(|tc| {
            let id = tc.get("id")?.as_str()?.to_string();
            let func = tc.get("function")?;
            let name = func.get("name")?.as_str()?.to_string();
            let args_str = func.get("arguments")?.as_str()?;
            let args = serde_json::from_str(args_str).unwrap_or_else(|_| serde_json::json!({}));
            Some(LlmToolCall { id, function: name, arguments: args })
        }).collect();
        if !arr.is_empty() && parsed.is_empty() {
            return Err(AptirError::Command("LLM returned malformed tool_calls".to_string()));
        }
        parsed
    } else {
        Vec::new()
    };

    Ok(LlmResponse { content, tool_calls })
}

#[allow(dead_code)]
fn extract_claude_response(json: &serde_json::Value) -> Result<LlmResponse, AptirError> {
    let content_arr = json.get("content")
        .and_then(|c| c.as_array())
        .ok_or_else(|| AptirError::Command("Claude response missing content".to_string()))?;

    let mut text_parts = Vec::new();
    let mut tool_calls = Vec::new();

    for block in content_arr {
        match block.get("type").and_then(|t| t.as_str()) {
            Some("text") => {
                if let Some(t) = block.get("text").and_then(|t| t.as_str()) {
                    text_parts.push(t);
                }
            }
            Some("tool_use") => {
                let id = block.get("id").and_then(|i| i.as_str()).unwrap_or("").to_string();
                let name = block.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
                let input = block.get("input").cloned().unwrap_or_else(|| serde_json::json!({}));
                tool_calls.push(LlmToolCall { id, function: name, arguments: input });
            }
            _ => {}
        }
    }

    let content = if text_parts.is_empty() { None } else { Some(text_parts.join("\n")) };
    Ok(LlmResponse { content, tool_calls })
}

// ============================================================================
// External command helper
// ============================================================================

fn run_external_llm(command_line: &str, prompt: &str, timeout_secs: u64) -> Result<String, AptirError> {
    use std::sync::mpsc;

    let (tx, rx) = mpsc::channel();
    let cmd = command_line.to_string();
    let prompt = prompt.to_string();

    std::thread::spawn(move || {
        let _ = tx.send(run_external_llm_inner(&cmd, &prompt));
    });

    match rx.recv_timeout(Duration::from_secs(timeout_secs)) {
        Ok(result) => result,
        Err(_) => Err(AptirError::Command(format!(
            "LLM command timed out after {timeout_secs}s"
        ))),
    }
}

fn run_external_llm_inner(command_line: &str, prompt: &str) -> Result<String, AptirError> {
    use std::process::{Command, Stdio};

    let parts = shlex::split(command_line)
        .ok_or_else(|| AptirError::Command("invalid APTIR_LLM_CMD syntax".to_string()))?;
    let program = parts.first()
        .ok_or_else(|| AptirError::Command("APTIR_LLM_CMD is empty".to_string()))?;
    let args = &parts[1..];

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| AptirError::Command(format!("failed to start LLM command: {err}")))?;

    let mut stdin = child.stdin.take().ok_or_else(|| {
        AptirError::Command("failed to open stdin for LLM command".to_string())
    })?;
    let prompt_owned = prompt.to_string();
    std::thread::spawn(move || {
        let _ = stdin.write_all(prompt_owned.as_bytes());
    });

    let output = child.wait_with_output().map_err(AptirError::Io)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr_preview = &stderr[..stderr.len().min(512)];
        return Err(AptirError::Command(format!(
            "LLM command exited with {}; stderr={stderr_preview}",
            output.status,
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chat_message_constructors() {
        let sys = ChatMessage::system("You are a helper");
        assert_eq!(sys.role, "system");
        assert_eq!(sys.content, Some("You are a helper".to_string()));

        let user = ChatMessage::user("Hello");
        assert_eq!(user.role, "user");

        let tool_msg = ChatMessage::tool("call_1", "{\"result\": 42}");
        assert_eq!(tool_msg.role, "tool");
        assert_eq!(tool_msg.tool_call_id, Some("call_1".to_string()));
    }

    #[test]
    fn test_llm_tool_definition_schema() {
        let tool = LlmToolDefinition::new(
            "evidence_parse_sample",
            "Parse a sample by ID",
            serde_json::json!({
                "type": "object",
                "properties": {
                    "sample_id": {"type": "string"}
                },
                "required": ["sample_id"]
            }),
        );
        let openai = tool.to_openai_tool();
        assert_eq!(openai["type"], "function");
        assert_eq!(openai["function"]["name"], "evidence_parse_sample");

        let claude = tool.to_claude_tool();
        assert_eq!(claude["name"], "evidence_parse_sample");
        assert!(claude.get("input_schema").is_some());
    }

    #[test]
    fn test_extract_openai_response_text_only() {
        let json = serde_json::json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "Hello world"
                }
            }]
        });
        let resp = extract_openai_response(&json).unwrap();
        assert_eq!(resp.content, Some("Hello world".to_string()));
        assert!(!resp.has_tool_calls());
    }

    #[test]
    fn test_extract_openai_response_with_tools() {
        let json = serde_json::json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_abc",
                        "type": "function",
                        "function": {
                            "name": "evidence_parse_sample",
                            "arguments": "{\"sample_id\":\"E001\"}"
                        }
                    }]
                }
            }]
        });
        let resp = extract_openai_response(&json).unwrap();
        assert!(resp.content.is_none());
        assert!(resp.has_tool_calls());
        assert_eq!(resp.tool_calls[0].id, "call_abc");
        assert_eq!(resp.tool_calls[0].function, "evidence_parse_sample");
        assert_eq!(resp.tool_calls[0].arguments["sample_id"], "E001");
    }

    #[test]
    fn test_extract_claude_response_text_only() {
        let json = serde_json::json!({
            "content": [{"type": "text", "text": "Hello from Claude"}]
        });
        let resp = extract_claude_response(&json).unwrap();
        assert_eq!(resp.content, Some("Hello from Claude".to_string()));
        assert!(!resp.has_tool_calls());
    }

    #[test]
    fn test_extract_claude_response_with_tool_use() {
        let json = serde_json::json!({
            "content": [
                {"type": "text", "text": "I'll check that."},
                {"type": "tool_use", "id": "tu_01", "name": "memory.scan_process", "input": {"pid": 1234}}
            ]
        });
        let resp = extract_claude_response(&json).unwrap();
        assert_eq!(resp.content, Some("I'll check that.".to_string()));
        assert!(resp.has_tool_calls());
        assert_eq!(resp.tool_calls[0].id, "tu_01");
        assert_eq!(resp.tool_calls[0].function, "memory.scan_process");
        assert_eq!(resp.tool_calls[0].arguments["pid"], 1234);
    }

    #[test]
    fn test_extract_openai_content_legacy() {
        let json = serde_json::json!({
            "choices": [{"message": {"content": "Legacy text"}}]
        });
        assert_eq!(extract_openai_content(&json).unwrap(), "Legacy text");
    }

    #[test]
    fn test_extract_claude_content_legacy() {
        let json = serde_json::json!({
            "content": [{"type": "text", "text": "Legacy text"}]
        });
        assert_eq!(extract_claude_content(&json).unwrap(), "Legacy text");
    }

    #[test]
    fn test_cmd_tools_json_parsing() {
        let raw = r#"{"tool_calls": [{"id": "1", "function": "test.tool", "arguments": {"x": 1}}]}"#;
        let json: serde_json::Value = serde_json::from_str(raw).unwrap();
        let content = json.get("content").and_then(|c| c.as_str()).map(std::string::ToString::to_string);
        let tool_calls = json.get("tool_calls")
            .and_then(|tc| tc.as_array())
            .map(|arr| arr.iter().filter_map(|tc| {
                Some(LlmToolCall {
                    id: tc.get("id")?.as_str()?.to_string(),
                    function: tc.get("function")?.as_str()?.to_string(),
                    arguments: tc.get("arguments").cloned().unwrap_or_else(|| serde_json::json!({})),
                })
            }).collect::<Vec<_>>()).unwrap_or_default();

        assert!(content.is_none());
        assert_eq!(tool_calls.len(), 1);
        assert_eq!(tool_calls[0].function, "test.tool");
        assert_eq!(tool_calls[0].arguments["x"], 1);
    }
}

