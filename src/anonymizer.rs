//! Deterministic allowlist-based session anonymizer (`/dump [all|anon]`, `oms anonymize`).
//!
//! Scrubs paths, usernames, hostnames, emails, IP addresses, URLs, and credentials using stable
//! salted pseudonyms (`user_1`, `repo_1`, `host_1`, `email_1@example.invalid`, `ip_1`, `url_1`,
//! `secret_1`), and fails closed on unknown JSON record fields (`CS-34`, `CS-54`).

mod patterns;
mod scrub;

use serde_json::{Map, Value};

pub use crate::anonymizer::scrub::{AnonymizeStats, PseudonymCategory, PseudonymStyle};
use crate::{
    anonymizer::{
        patterns::{
            is_safe_metadata_string, is_secret_assignment_key, is_secret_token,
            is_sensitive_header_name, looks_like_domain_or_host, looks_like_email,
            looks_like_filesystem_path, looks_like_url, split_ip_token,
        },
        scrub::PseudonymTable,
    },
    error::SessionOpsError,
    types::{
        ImportedBranch, ImportedBranchId, ImportedMessage, ImportedMessageId, ImportedSession,
        ImportedSessionId, MessageContentBlock, SecretSalt, SubagentTrace,
    },
};

/// Advisory banner shown wherever anonymized session exports are generated.
pub const ANONYMIZED_REVIEW_NOTE: &str = "Paths, usernames, hostnames, emails, IPs, URLs, and credentials were replaced with deterministic salted pseudonyms; review before external sharing.";

/// Maximum byte size accepted by [`SessionAnonymizer::anonymize_jsonl`] by default (32 MiB).
pub const DEFAULT_MAX_ANONYMIZE_BYTES: usize = 32 * 1024 * 1024;

/// Mode selected by `/dump [all|anon]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DumpMode {
    /// Export full session content without anonymization (`/dump all`).
    All,
    /// Export anonymized session content (`/dump anon`).
    Anon,
}

/// Parsed `/dump` slash command invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpCommand {
    /// Selected dump mode (`All` or `Anon`).
    pub mode: DumpMode,
    /// Optional relative or explicit output filename requested with `--output`.
    pub output_path: Option<String>,
}

/// Parse `/dump [all|anon] [--output <path>]` or `oms anonymize` style arguments.
pub fn parse_dump_command(input: &str) -> Result<DumpCommand, SessionOpsError> {
    let tokens: Vec<&str> = input.split_whitespace().collect();
    let Some(&first) = tokens.first() else {
        return Err(SessionOpsError::InvalidInput(
            "empty /dump command".to_owned(),
        ));
    };
    let start_idx =
        usize::from(first.eq_ignore_ascii_case("/dump") || first.eq_ignore_ascii_case("dump"));
    let mut mode: Option<DumpMode> = None;
    let mut output_path: Option<String> = None;
    let mut idx = start_idx;
    while let Some(&arg) = tokens.get(idx) {
        match arg {
            "all" | "--all" => {
                if mode.is_some() {
                    return Err(SessionOpsError::InvalidInput(
                        "cannot combine multiple dump modes (`all` and `anon`)".to_owned(),
                    ));
                }
                mode = Some(DumpMode::All);
            }
            "anon" | "--anon" => {
                if mode.is_some() {
                    return Err(SessionOpsError::InvalidInput(
                        "cannot combine multiple dump modes (`all` and `anon`)".to_owned(),
                    ));
                }
                mode = Some(DumpMode::Anon);
            }
            "--output" | "-o" => {
                idx = idx.saturating_add(1);
                let Some(&target) = tokens.get(idx) else {
                    return Err(SessionOpsError::InvalidInput(
                        "--output requires a file path argument".to_owned(),
                    ));
                };
                if target.starts_with('-') || target.contains('\0') {
                    return Err(SessionOpsError::InvalidInput(
                        "invalid --output file path".to_owned(),
                    ));
                }
                output_path = Some(target.to_owned());
            }
            other => {
                return Err(SessionOpsError::InvalidInput(format!(
                    "unrecognized /dump argument `{other}` (expected `all`, `anon`, or `--output <path>`)"
                )));
            }
        }
        idx = idx.saturating_add(1);
    }

    Ok(DumpCommand {
        // Default fail-safe mode when `/dump` is invoked bare: `Anon`.
        mode: mode.unwrap_or(DumpMode::Anon),
        output_path,
    })
}

/// Strategy applied to free-text fields (`text`, `thinking`, `output`, `summary`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TextAnonymizePolicy {
    /// Scrub paths, usernames, hostnames, emails, IPs, URLs, and credentials while keeping
    /// surrounding structure readable.
    #[default]
    ScrubPii,
    /// Replace entire prose fields with size-annotated `[redacted placeholder_N: ...]` envelopes.
    RedactEnvelope,
}

/// Configuration for [`SessionAnonymizer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnonymizerConfig {
    /// Secret salt keying the HMAC-SHA256 pseudonym lookup table (redacted in `Debug`).
    pub salt: SecretSalt,
    /// Pseudonym output style (`Sequential` -> `user_1`, or `SaltedHash` -> `user_a1b2c3d4`).
    pub style: PseudonymStyle,
    /// Handling of prose text fields.
    pub text_policy: TextAnonymizePolicy,
    /// Additional known usernames to scrub unconditionally even outside path syntax.
    pub known_usernames: Vec<String>,
    /// Additional known hostnames to scrub unconditionally.
    pub known_hostnames: Vec<String>,
    /// Additional known repository or project names to scrub unconditionally.
    pub known_repos: Vec<String>,
}

impl AnonymizerConfig {
    /// Construct a default configuration with an explicit [`SecretSalt`].
    pub fn with_salt(salt: SecretSalt) -> Self {
        Self {
            salt,
            style: PseudonymStyle::Sequential,
            text_policy: TextAnonymizePolicy::ScrubPii,
            known_usernames: Vec::new(),
            known_hostnames: Vec::new(),
            known_repos: Vec::new(),
        }
    }
}

/// Deterministic allowlist-based session anonymizer.
pub struct SessionAnonymizer {
    config: AnonymizerConfig,
    table: PseudonymTable,
}

impl std::fmt::Debug for SessionAnonymizer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionAnonymizer")
            .field("style", &self.config.style)
            .field("text_policy", &self.config.text_policy)
            .field("stats", &self.table.stats)
            .finish()
    }
}

impl SessionAnonymizer {
    /// Create a new [`SessionAnonymizer`] from `config`.
    pub fn new(config: AnonymizerConfig) -> Self {
        let table = PseudonymTable::new(config.salt.clone(), config.style);
        Self { config, table }
    }

    /// Return cumulative anonymization statistics recorded by this instance.
    pub fn stats(&self) -> &AnonymizeStats {
        &self.table.stats
    }

    /// Deterministically anonymize a filesystem path.
    pub fn anonymize_path(&mut self, raw_path: &str) -> String {
        self.table.scrub_path(raw_path)
    }

    /// Deterministically anonymize a shell command while keeping allowlisted programs and flags.
    pub fn anonymize_shell_command(&mut self, command: &str) -> String {
        self.table.scrub_shell_command(
            command,
            &self.config.known_usernames,
            &self.config.known_hostnames,
            &self.config.known_repos,
        )
    }

    /// Deterministically scrub PII and credentials from arbitrary text according to policy.
    pub fn anonymize_text(&mut self, text: &str) -> String {
        match self.config.text_policy {
            TextAnonymizePolicy::RedactEnvelope => self.table.redact_envelope(text),
            TextAnonymizePolicy::ScrubPii => self.table.scrub_free_text(
                text,
                &self.config.known_usernames,
                &self.config.known_hostnames,
                &self.config.known_repos,
            ),
        }
    }

    /// Anonymize a normalized [`ImportedSession`] end-to-end (metadata, messages, tools, traces).
    pub fn anonymize_session(&mut self, session: &ImportedSession) -> ImportedSession {
        let anonymized_id = self.anonymize_session_id(&session.id);
        let anonymized_cwd = session.cwd.as_deref().map(|cwd| self.anonymize_path(cwd));
        let anonymized_title = session
            .title
            .as_deref()
            .map(|title| self.anonymize_text(title));
        let anonymized_messages = session
            .messages
            .iter()
            .map(|message| self.anonymize_message(message))
            .collect();
        let anonymized_branches = session
            .branches
            .iter()
            .map(|branch| self.anonymize_branch(branch))
            .collect();
        let anonymized_active_branch = self.anonymize_branch_id(&session.active_branch_id);
        let anonymized_traces = session
            .subagent_traces
            .iter()
            .map(|trace| self.anonymize_subagent_trace(trace))
            .collect();
        let anonymized_warnings = session
            .warnings
            .iter()
            .map(|warning| self.anonymize_text(warning))
            .collect();

        ImportedSession {
            id: anonymized_id,
            source: session.source,
            title: anonymized_title,
            cwd: anonymized_cwd,
            created_at_ms: session.created_at_ms,
            modified_at_ms: session.modified_at_ms,
            forked_from: session
                .forked_from
                .as_deref()
                .map(|parent| self.table.pseudonym(PseudonymCategory::Placeholder, parent)),
            messages: anonymized_messages,
            branches: anonymized_branches,
            active_branch_id: anonymized_active_branch,
            subagent_traces: anonymized_traces,
            warnings: anonymized_warnings,
        }
    }

    /// Anonymize a single raw session JSON record using strict field-allowlist rules (`CS-34`).
    ///
    /// Unknown keys are tokenized (`field_N`) and their values become opaque redaction envelopes so
    /// unlisted extension payloads can never leak sensitive data.
    pub fn anonymize_json_record(&mut self, value: &Value) -> Value {
        match value {
            Value::Object(map) => Value::Object(self.anonymize_json_object(map)),
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|item| self.anonymize_json_record(item))
                    .collect(),
            ),
            Value::String(text) => Value::String(self.anonymize_text(text)),
            Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
        }
    }

    /// Anonymize a multi-line JSONL session transcript bounded by `max_bytes`.
    pub fn anonymize_jsonl(
        &mut self,
        input: &str,
        max_bytes: usize,
    ) -> Result<String, SessionOpsError> {
        if input.len() > max_bytes {
            return Err(SessionOpsError::LimitExceeded {
                resource: "anonymize_jsonl_bytes",
                observed: u64::try_from(input.len()).unwrap_or(u64::MAX),
                max: u64::try_from(max_bytes).unwrap_or(u64::MAX),
            });
        }
        let mut out_lines = Vec::new();
        for (line_idx, raw_line) in input.lines().enumerate() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed: Value = serde_json::from_str(trimmed).map_err(|err| {
                SessionOpsError::Parse(format!(
                    "invalid JSON on line {}: {err}",
                    line_idx.saturating_add(1)
                ))
            })?;
            let anonymized = self.anonymize_json_record(&parsed);
            let encoded = serde_json::to_string(&anonymized).map_err(|err| {
                SessionOpsError::Parse(format!("failed to encode anonymized JSONL: {err}"))
            })?;
            out_lines.push(encoded);
        }
        Ok(out_lines.join("\n"))
    }

    fn anonymize_message(&mut self, message: &ImportedMessage) -> ImportedMessage {
        let id = self.anonymize_message_id(&message.id);
        let parent_id = message
            .parent_id
            .as_ref()
            .map(|parent| self.anonymize_message_id(parent));
        let branch_id = self.anonymize_branch_id(&message.branch_id);
        let model = message
            .model
            .as_deref()
            .map(|model_val| self.anonymize_metadata_string("model", model_val));
        let stop_reason = message
            .stop_reason
            .as_deref()
            .map(|reason| self.anonymize_metadata_string("stop_reason", reason));
        let blocks = message
            .blocks
            .iter()
            .map(|block| self.anonymize_content_block(block))
            .collect();
        let error_message = message
            .error_message
            .as_deref()
            .map(|err| self.anonymize_text(err));
        ImportedMessage {
            id,
            parent_id,
            branch_id,
            role: message.role,
            timestamp_ms: message.timestamp_ms,
            model,
            stop_reason,
            blocks,
            usage: message.usage,
            is_meta: message.is_meta,
            error_message,
        }
    }

    fn anonymize_content_block(&mut self, block: &MessageContentBlock) -> MessageContentBlock {
        match block {
            MessageContentBlock::Text { text } => MessageContentBlock::Text {
                text: self.anonymize_text(text),
            },
            MessageContentBlock::Thinking { thinking } => MessageContentBlock::Thinking {
                thinking: self.anonymize_text(thinking),
            },
            MessageContentBlock::ToolUse {
                call_id,
                name,
                arguments,
            } => MessageContentBlock::ToolUse {
                call_id: self.anonymize_metadata_string("call_id", call_id),
                name: anonymize_tool_name(name, &mut self.table),
                arguments: self.anonymize_tool_arguments(arguments),
            },
            MessageContentBlock::ToolResult {
                call_id,
                tool_name,
                output,
                is_error,
            } => MessageContentBlock::ToolResult {
                call_id: self.anonymize_metadata_string("call_id", call_id),
                tool_name: anonymize_tool_name(tool_name, &mut self.table),
                output: self.anonymize_text(output),
                is_error: *is_error,
            },
            MessageContentBlock::Attachment {
                mime_type,
                description,
                byte_len,
            } => MessageContentBlock::Attachment {
                mime_type: self.anonymize_metadata_string("mime_type", mime_type),
                description: description.as_deref().map(|desc| self.anonymize_text(desc)),
                byte_len: *byte_len,
            },
        }
    }

    fn anonymize_subagent_trace(&mut self, trace: &SubagentTrace) -> SubagentTrace {
        SubagentTrace {
            trace_id: self.anonymize_metadata_string("id", &trace.trace_id),
            agent_name: self
                .table
                .pseudonym(PseudonymCategory::Placeholder, &trace.agent_name),
            parent_message_id: trace
                .parent_message_id
                .as_ref()
                .map(|parent| self.anonymize_message_id(parent)),
            started_at_ms: trace.started_at_ms,
            finished_at_ms: trace.finished_at_ms,
            status: self.anonymize_metadata_string("status", &trace.status),
            summary: trace.summary.as_deref().map(|sum| self.anonymize_text(sum)),
            messages: trace
                .messages
                .iter()
                .map(|msg| self.anonymize_message(msg))
                .collect(),
        }
    }

    fn anonymize_branch(&mut self, branch: &ImportedBranch) -> ImportedBranch {
        ImportedBranch {
            id: self.anonymize_branch_id(&branch.id),
            name: self.anonymize_metadata_string("branch_id", &branch.name),
            fork_from_message_id: branch
                .fork_from_message_id
                .as_ref()
                .map(|id| self.anonymize_message_id(id)),
            head_message_id: branch
                .head_message_id
                .as_ref()
                .map(|id| self.anonymize_message_id(id)),
            message_count: branch.message_count,
        }
    }

    fn anonymize_metadata_string(&mut self, key: &str, text: &str) -> String {
        if is_safe_metadata_string(key, text, &self.config) {
            text.to_owned()
        } else {
            self.scrub_unsafe_metadata_string(text)
        }
    }

    fn anonymize_session_id(&mut self, id: &ImportedSessionId) -> ImportedSessionId {
        let raw = id.as_str();
        if is_safe_metadata_string("session_id", raw, &self.config) {
            return id.clone();
        }
        let scrubbed = self.scrub_unsafe_metadata_string(raw);
        ImportedSessionId::new(scrubbed).unwrap_or_else(|_| {
            ImportedSessionId::from_safe_pseudonym(
                self.table.pseudonym(PseudonymCategory::Placeholder, raw),
            )
        })
    }

    fn anonymize_branch_id(&mut self, id: &ImportedBranchId) -> ImportedBranchId {
        let raw = id.as_str();
        if is_safe_metadata_string("branch_id", raw, &self.config) {
            return id.clone();
        }
        let scrubbed = self.scrub_unsafe_metadata_string(raw);
        ImportedBranchId::new(scrubbed).unwrap_or_else(|_| {
            ImportedBranchId::from_safe_pseudonym(
                self.table.pseudonym(PseudonymCategory::Placeholder, raw),
            )
        })
    }

    fn anonymize_message_id(&mut self, id: &ImportedMessageId) -> ImportedMessageId {
        let raw = id.as_str();
        if is_safe_metadata_string("id", raw, &self.config) {
            return id.clone();
        }
        let scrubbed = self.scrub_unsafe_metadata_string(raw);
        ImportedMessageId::new(scrubbed).unwrap_or_else(|_| {
            ImportedMessageId::from_safe_pseudonym(
                self.table.pseudonym(PseudonymCategory::Placeholder, raw),
            )
        })
    }

    fn anonymize_tool_arguments(&mut self, args: &Value) -> Value {
        match args {
            Value::Object(map) => {
                let sensitive_pair_value = ["name", "header", "key"].iter().any(|name_key| {
                    map.get(*name_key)
                        .and_then(Value::as_str)
                        .is_some_and(|declared| {
                            is_secret_assignment_key(declared) || is_sensitive_header_name(declared)
                        })
                });
                let mut out = Map::new();
                for (key, val) in map {
                    let lower_key = key.to_ascii_lowercase();
                    let is_secret_key = is_secret_assignment_key(key)
                        || is_sensitive_header_name(key)
                        || (sensitive_pair_value && matches!(lower_key.as_str(), "value" | "val"));
                    let scrubbed_val = if is_secret_key {
                        self.anonymize_secret_value(val)
                    } else {
                        match lower_key.as_str() {
                            "path" | "file_path" | "cwd" | "dir" | "directory" | "target" => {
                                if let Some(raw_path) = val.as_str() {
                                    Value::String(self.anonymize_path(raw_path))
                                } else {
                                    self.anonymize_tool_arguments(val)
                                }
                            }
                            "command" | "cmd" => {
                                if let Some(cmd) = val.as_str() {
                                    Value::String(self.anonymize_shell_command(cmd))
                                } else {
                                    self.anonymize_tool_arguments(val)
                                }
                            }
                            "url" | "uri" | "href" => {
                                if let Some(raw_url) = val.as_str() {
                                    Value::String(self.table.scrub_url(raw_url))
                                } else {
                                    self.anonymize_tool_arguments(val)
                                }
                            }
                            "limit" | "offset" | "timeout" | "start_line" | "end_line" => {
                                if val.is_number() || val.is_null() {
                                    val.clone()
                                } else {
                                    self.anonymize_tool_arguments(val)
                                }
                            }
                            _ => self.anonymize_tool_arguments(val),
                        }
                    };
                    out.insert(key.clone(), scrubbed_val);
                }
                Value::Object(out)
            }
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|item| self.anonymize_tool_arguments(item))
                    .collect(),
            ),
            Value::String(text) => {
                if looks_like_filesystem_path(text) {
                    Value::String(self.anonymize_path(text))
                } else {
                    Value::String(self.anonymize_text(text))
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => args.clone(),
        }
    }

    fn anonymize_secret_value(&mut self, value: &Value) -> Value {
        match value {
            Value::String(raw) => {
                if raw.is_empty() {
                    Value::String(String::new())
                } else {
                    self.table.stats.credentials_scrubbed =
                        self.table.stats.credentials_scrubbed.saturating_add(1);
                    Value::String(self.table.pseudonym(PseudonymCategory::Secret, raw))
                }
            }
            Value::Number(num) => {
                self.table.stats.credentials_scrubbed =
                    self.table.stats.credentials_scrubbed.saturating_add(1);
                let raw = num.to_string();
                Value::String(self.table.pseudonym(PseudonymCategory::Secret, &raw))
            }
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|item| self.anonymize_secret_value(item))
                    .collect(),
            ),
            Value::Object(map) => {
                let mut out = Map::new();
                for (nested_key, nested_val) in map {
                    out.insert(nested_key.clone(), self.anonymize_secret_value(nested_val));
                }
                Value::Object(out)
            }
            Value::Null | Value::Bool(_) => value.clone(),
        }
    }

    fn anonymize_json_object(&mut self, map: &Map<String, Value>) -> Map<String, Value> {
        let mut out = Map::new();
        for (key, val) in map {
            match classify_field_rule(key) {
                FieldRule::KeepMetadata => {
                    let safe_val = self.keep_safe_metadata(key, val);
                    out.insert(key.clone(), safe_val);
                }
                FieldRule::Path => {
                    let mapped = match val {
                        Value::String(path_str) => Value::String(self.anonymize_path(path_str)),
                        Value::Array(items) => Value::Array(
                            items
                                .iter()
                                .map(|item| match item.as_str() {
                                    Some(path_str) => Value::String(self.anonymize_path(path_str)),
                                    None => Value::String(self.anonymize_opaque(item)),
                                })
                                .collect(),
                        ),
                        other => Value::String(self.anonymize_opaque(other)),
                    };
                    out.insert(key.clone(), mapped);
                }
                FieldRule::Url => {
                    let mapped = match val {
                        Value::String(url_str) => Value::String(self.table.scrub_url(url_str)),
                        Value::Array(items) => Value::Array(
                            items
                                .iter()
                                .map(|item| match item.as_str() {
                                    Some(url_str) => Value::String(self.table.scrub_url(url_str)),
                                    None => Value::String(self.anonymize_opaque(item)),
                                })
                                .collect(),
                        ),
                        other => Value::String(self.anonymize_opaque(other)),
                    };
                    out.insert(key.clone(), mapped);
                }
                FieldRule::Command => {
                    let mapped = match val.as_str() {
                        Some(cmd) => Value::String(self.anonymize_shell_command(cmd)),
                        None => Value::String(self.anonymize_opaque(val)),
                    };
                    out.insert(key.clone(), mapped);
                }
                FieldRule::Text => {
                    let mapped = match val {
                        Value::String(text) => Value::String(self.anonymize_text(text)),
                        Value::Array(items) => Value::Array(
                            items
                                .iter()
                                .map(|item| self.anonymize_json_record(item))
                                .collect(),
                        ),
                        Value::Object(nested) => Value::Object(self.anonymize_json_object(nested)),
                        Value::Null | Value::Bool(_) | Value::Number(_) => val.clone(),
                    };
                    out.insert(key.clone(), mapped);
                }
                FieldRule::ToolName => {
                    let mapped = match val.as_str() {
                        Some(name) => Value::String(anonymize_tool_name(name, &mut self.table)),
                        None => Value::String(self.anonymize_opaque(val)),
                    };
                    out.insert(key.clone(), mapped);
                }
                FieldRule::ToolArgs => {
                    out.insert(key.clone(), self.anonymize_tool_arguments(val));
                }
                FieldRule::Struct => {
                    out.insert(key.clone(), self.anonymize_json_record(val));
                }
                FieldRule::UnknownOpaque => {
                    self.table.stats.opaque_fields_scrubbed =
                        self.table.stats.opaque_fields_scrubbed.saturating_add(1);
                    let safe_key = self.table.pseudonym(PseudonymCategory::Field, key);
                    let opaque_val = self.anonymize_opaque(val);
                    out.insert(safe_key, Value::String(opaque_val));
                }
            }
        }
        out
    }

    fn anonymize_opaque(&mut self, value: &Value) -> String {
        let serialized = match value {
            Value::String(text) => text.clone(),
            other => serde_json::to_string(other).unwrap_or_default(),
        };
        let token = self
            .table
            .pseudonym(PseudonymCategory::Placeholder, &serialized);
        format!("[opaque {token}: {} bytes]", serialized.len())
    }

    fn keep_safe_metadata(&mut self, key: &str, val: &Value) -> Value {
        match val {
            Value::Null | Value::Bool(_) | Value::Number(_) => val.clone(),
            Value::String(text) => {
                if is_safe_metadata_string(key, text, &self.config) {
                    Value::String(text.clone())
                } else {
                    Value::String(self.scrub_unsafe_metadata_string(text))
                }
            }
            other => Value::String(self.table.redact_envelope(&other.to_string())),
        }
    }

    fn scrub_unsafe_metadata_string(&mut self, text: &str) -> String {
        if looks_like_url(text) {
            return self.table.scrub_url(text);
        }
        if is_secret_token(text) {
            self.table.stats.credentials_scrubbed =
                self.table.stats.credentials_scrubbed.saturating_add(1);
            return self.table.pseudonym(PseudonymCategory::Secret, text);
        }
        if looks_like_email(text) {
            self.table.stats.emails_scrubbed = self.table.stats.emails_scrubbed.saturating_add(1);
            return self.table.pseudonym(PseudonymCategory::Email, text);
        }
        if split_ip_token(text).is_some() {
            self.table.stats.ips_scrubbed = self.table.stats.ips_scrubbed.saturating_add(1);
            return self.table.pseudonym(PseudonymCategory::Ip, text);
        }
        if looks_like_filesystem_path(text) {
            return self.table.scrub_path(text);
        }
        if looks_like_domain_or_host(text) {
            self.table.stats.hostnames_scrubbed =
                self.table.stats.hostnames_scrubbed.saturating_add(1);
            return self.table.pseudonym(PseudonymCategory::Host, text);
        }
        self.table.pseudonym(PseudonymCategory::Placeholder, text)
    }
}

#[derive(Debug, Clone, Copy)]
enum FieldRule {
    KeepMetadata,
    Path,
    Url,
    Command,
    Text,
    ToolName,
    ToolArgs,
    Struct,
    UnknownOpaque,
}

fn classify_field_rule(key: &str) -> FieldRule {
    match key {
        "type"
        | "role"
        | "id"
        | "uuid"
        | "parentId"
        | "parentUuid"
        | "branch_id"
        | "sessionId"
        | "session_id"
        | "toolCallId"
        | "tool_use_id"
        | "call_id"
        | "model"
        | "provider"
        | "api"
        | "stopReason"
        | "stop_reason"
        | "timestamp"
        | "created_at"
        | "updated_at"
        | "timestamp_ms"
        | "version"
        | "status"
        | "isError"
        | "is_error"
        | "isMeta"
        | "isSidechain"
        | "exitCode"
        | "exit_code"
        | "input_tokens"
        | "output_tokens"
        | "cache_read_input_tokens"
        | "cache_creation_input_tokens"
        | "total_tokens"
        | "duration_ms"
        | "step_index" => FieldRule::KeepMetadata,
        "cwd" | "path" | "paths" | "file" | "files" | "file_path" | "workspace" => FieldRule::Path,
        "url" => FieldRule::Url,
        "command" | "cmd" => FieldRule::Command,
        "text" | "content" | "thinking" | "output" | "summary" | "title" | "customTitle"
        | "aiTitle" | "error" | "errorMessage" | "display" | "prompt" => FieldRule::Text,
        "name" | "toolName" | "tool_name" => FieldRule::ToolName,
        "arguments" | "args" | "input" => FieldRule::ToolArgs,
        "message" | "payload" | "usage" | "blocks" | "tool_calls" => FieldRule::Struct,
        _ => FieldRule::UnknownOpaque,
    }
}

const BUILTIN_TOOL_NAMES: &[&str] = &[
    "read",
    "write",
    "edit",
    "bash",
    "grep",
    "glob",
    "find",
    "web_search",
    "fetch",
    "task",
    "todo",
    "git",
    "eval",
    "ast_grep",
    "ast_edit",
    "local_shell",
    "apply_patch",
    "read_file",
    "write_file",
    "edit_file",
    "run_command",
];

fn anonymize_tool_name(name: &str, table: &mut PseudonymTable) -> String {
    if BUILTIN_TOOL_NAMES.contains(&name) {
        name.to_owned()
    } else {
        table.pseudonym(PseudonymCategory::Placeholder, name)
    }
}
