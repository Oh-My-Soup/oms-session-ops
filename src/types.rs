//! Shared typed identifiers, bounded session domain models, and secret-redacting wrappers
//! (`CS-27`, `CS-34`, `CS-36`, `CS-54`, `CS-82`).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use crate::error::SessionOpsError;

/// Maximum length in bytes of bounded string identifiers.
pub const MAX_IDENTIFIER_LEN: usize = 256;

/// Maximum length in bytes of a [`ServiceId`].
pub const MAX_SERVICE_ID_LEN: usize = 128;

/// Maximum length in bytes of a [`SkillName`].
pub const MAX_SKILL_NAME_LEN: usize = 100;

/// Reserved Windows device names rejected as filesystem path components (`CS-34`).
const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

fn validate_bounded_id(raw: &str, field: &'static str) -> Result<(), SessionOpsError> {
    if raw.is_empty() {
        return Err(SessionOpsError::InvalidIdentifier {
            field,
            reason: "must not be empty".to_owned(),
        });
    }
    if raw.len() > MAX_IDENTIFIER_LEN {
        return Err(SessionOpsError::InvalidIdentifier {
            field,
            reason: format!("length {} exceeds max {MAX_IDENTIFIER_LEN}", raw.len()),
        });
    }
    if raw.trim() != raw {
        return Err(SessionOpsError::InvalidIdentifier {
            field,
            reason: "must not have leading or trailing whitespace".to_owned(),
        });
    }
    if raw.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(SessionOpsError::InvalidIdentifier {
            field,
            reason: "must not contain NUL or ASCII control characters".to_owned(),
        });
    }
    Ok(())
}

macro_rules! define_typed_id {
    ($(#[$meta:meta])* $name:ident, $field:expr, $reject_path_chars:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Validate and construct a new typed identifier.
            pub fn new(value: impl Into<String>) -> Result<Self, SessionOpsError> {
                let raw = value.into();
                validate_bounded_id(&raw, $field)?;
                if $reject_path_chars
                    && (raw.contains('/')
                        || raw.contains('\\')
                        || raw.contains("..")
                        || raw == ".")
                {
                    return Err(SessionOpsError::InvalidIdentifier {
                        field: $field,
                        reason: "must not contain path separators or traversal segments".to_owned(),
                    });
                }
                Ok(Self(raw))
            }

            /// Borrow the underlying validated string slice.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Construct directly from an internally generated ASCII pseudonym (`[a-z0-9_]+`).
            pub(crate) fn from_safe_pseudonym(value: String) -> Self {
                debug_assert!(validate_bounded_id(&value, $field).is_ok());
                Self(value)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let raw = String::deserialize(deserializer)?;
                Self::new(raw).map_err(serde::de::Error::custom)
            }
        }
    };
}

define_typed_id!(
    /// Validated identifier of an imported or archived session.
    ImportedSessionId,
    "imported_session_id",
    true
);

define_typed_id!(
    /// Validated identifier of a message node within an imported session tree.
    ImportedMessageId,
    "imported_message_id",
    false
);

define_typed_id!(
    /// Validated identifier of a conversation branch within an imported session.
    ImportedBranchId,
    "imported_branch_id",
    true
);

/// Validated service identifier suitable for `systemd`, `launchd`, and `WinSW` unit names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ServiceId(String);

impl ServiceId {
    /// Validate and construct a [`ServiceId`].
    ///
    /// Permits ASCII alphanumerics, `.`, `-`, `_`, and `@` (1..=128 bytes); rejects leading `-` or
    /// `.`, `..`, path separators, whitespace, and control bytes.
    pub fn new(value: impl Into<String>) -> Result<Self, SessionOpsError> {
        let raw = value.into();
        if raw.is_empty() || raw.len() > MAX_SERVICE_ID_LEN {
            return Err(SessionOpsError::InvalidIdentifier {
                field: "service_id",
                reason: format!("length must be between 1 and {MAX_SERVICE_ID_LEN} bytes"),
            });
        }
        if raw.starts_with('-') || raw.starts_with('.') || raw.contains("..") {
            return Err(SessionOpsError::InvalidIdentifier {
                field: "service_id",
                reason: "must not start with `-` or `.` or contain `..`".to_owned(),
            });
        }
        if !raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'@'))
        {
            return Err(SessionOpsError::InvalidIdentifier {
                field: "service_id",
                reason: "contains disallowed characters".to_owned(),
            });
        }
        if is_windows_reserved_stem(&raw) {
            return Err(SessionOpsError::InvalidIdentifier {
                field: "service_id",
                reason: "conflicts with a Windows reserved device name".to_owned(),
            });
        }
        Ok(Self(raw))
    }

    /// Borrow the underlying validated service identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ServiceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ServiceId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

/// Validated skill identifier: either a bare local name (`my-skill`) or a scoped registry name
/// (`@scope/my-skill`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct SkillName(String);

impl SkillName {
    /// Validate and construct a [`SkillName`].
    pub fn new(value: impl Into<String>) -> Result<Self, SessionOpsError> {
        let raw = value.into();
        if raw.is_empty() || raw.len() > MAX_SKILL_NAME_LEN {
            return Err(SessionOpsError::InvalidIdentifier {
                field: "skill_name",
                reason: format!("length must be between 1 and {MAX_SKILL_NAME_LEN} bytes"),
            });
        }
        if let Some(rest) = raw.strip_prefix('@') {
            let Some((scope, local)) = rest.split_once('/') else {
                return Err(SessionOpsError::InvalidIdentifier {
                    field: "skill_name",
                    reason: "scoped skill name must have `@scope/name` form".to_owned(),
                });
            };
            if local.contains('/') {
                return Err(SessionOpsError::InvalidIdentifier {
                    field: "skill_name",
                    reason: "scoped skill name must contain only one `/`".to_owned(),
                });
            }
            validate_skill_segment(scope, "skill_name")?;
            validate_skill_segment(local, "skill_name")?;
        } else {
            validate_skill_segment(&raw, "skill_name")?;
        }
        Ok(Self(raw))
    }

    /// Borrow the canonical skill identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Return a strictly confined relative storage directory path under the skills root.
    ///
    /// Bare names map to `<name>`; scoped `@scope/name` maps to `@scope/<name>`.
    pub fn relative_storage_dir(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SkillName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SkillName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

fn validate_skill_segment(segment: &str, field: &'static str) -> Result<(), SessionOpsError> {
    if segment.is_empty() || segment.len() > 64 {
        return Err(SessionOpsError::InvalidIdentifier {
            field,
            reason: "segment length must be between 1 and 64 bytes".to_owned(),
        });
    }
    let Some(first) = segment.bytes().next() else {
        return Err(SessionOpsError::InvalidIdentifier {
            field,
            reason: "segment must not be empty".to_owned(),
        });
    };
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(SessionOpsError::InvalidIdentifier {
            field,
            reason: "segment must begin with lowercase ASCII letter or digit".to_owned(),
        });
    }
    if !segment.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
    }) {
        return Err(SessionOpsError::InvalidIdentifier {
            field,
            reason: "segment may contain only lowercase ASCII alphanumerics, `-`, or `_`"
                .to_owned(),
        });
    }
    if is_windows_reserved_stem(segment) {
        return Err(SessionOpsError::InvalidIdentifier {
            field,
            reason: "segment conflicts with a Windows reserved device name".to_owned(),
        });
    }
    Ok(())
}

/// Check whether a filename stem conflicts with a Windows reserved device name.
pub(crate) fn is_windows_reserved_stem(component: &str) -> bool {
    let stem = component.split('.').next().unwrap_or(component);
    let lower = stem.to_ascii_lowercase();
    WINDOWS_RESERVED_NAMES.contains(&lower.as_str())
}

/// Originating session source for [`ImportedSession`] records, offline HTML exports, and archive
/// search hits.
///
/// External coding-agent sources ([`Self::Claude`], [`Self::Codex`], [`Self::Antigravity`]) are
/// accepted by [`crate::importers`]. [`Self::Oms`] represents a native OMS session (for example
/// when exporting or indexing OMS-managed sessions) and is rejected by foreign-transcript
/// importers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForeignSource {
    /// Anthropic Claude Code (`@claude`).
    Claude,
    /// `OpenAI` Codex CLI (`@codex`).
    Codex,
    /// Google Antigravity CLI (`@agy`).
    Antigravity,
    /// Native OMS session (`@oms`).
    Oms,
}

impl ForeignSource {
    /// Parse a source tag or slug (`@claude`, `claude`, `@codex`, `codex`, `@agy`, `agy`,
    /// `antigravity`, `@oms`, `oms`).
    pub fn parse_tag(raw: &str) -> Result<Self, SessionOpsError> {
        let normalized = raw.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "@claude" | "claude" => Ok(Self::Claude),
            "@codex" | "codex" => Ok(Self::Codex),
            "@agy" | "agy" | "antigravity" => Ok(Self::Antigravity),
            "@oms" | "oms" => Ok(Self::Oms),
            _ => Err(SessionOpsError::InvalidInput(format!(
                "unsupported session source `{raw}` (expected @claude, @codex, @agy, or @oms)"
            ))),
        }
    }

    /// Canonical `@`-prefixed source tag.
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Claude => "@claude",
            Self::Codex => "@codex",
            Self::Antigravity => "@agy",
            Self::Oms => "@oms",
        }
    }

    /// Human-readable display name of the source.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code",
            Self::Codex => "OpenAI Codex",
            Self::Antigravity => "Antigravity",
            Self::Oms => "OMS",
        }
    }

    /// Stable lowercase database / serialization slug.
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
            Self::Oms => "oms",
        }
    }
}

impl fmt::Display for ForeignSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.tag())
    }
}

/// Role of a normalized message inside an [`ImportedSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageRole {
    /// User prompt or input turn.
    User,
    /// Model assistant response turn.
    Assistant,
    /// Tool execution result message.
    ToolResult,
    /// Interactive shell command run by the user (e.g. Claude `!` mode).
    BashExecution,
    /// Context compaction checkpoint summary.
    Compaction,
    /// System or harness-injected contextual note.
    System,
}

impl MessageRole {
    /// Stable lowercase slug used in SQLite storage and HTML attributes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::ToolResult => "tool_result",
            Self::BashExecution => "bash_execution",
            Self::Compaction => "compaction",
            Self::System => "system",
        }
    }

    /// Parse a stored role slug.
    pub fn parse_slug(raw: &str) -> Result<Self, SessionOpsError> {
        match raw {
            "user" => Ok(Self::User),
            "assistant" => Ok(Self::Assistant),
            "tool_result" => Ok(Self::ToolResult),
            "bash_execution" => Ok(Self::BashExecution),
            "compaction" => Ok(Self::Compaction),
            "system" => Ok(Self::System),
            _ => Err(SessionOpsError::Parse(format!(
                "unknown message role `{raw}`"
            ))),
        }
    }
}

/// Structured content block carried by an [`ImportedMessage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MessageContentBlock {
    /// Plain or Markdown text content.
    Text {
        /// Text body.
        text: String,
    },
    /// Model reasoning / thinking block.
    Thinking {
        /// Thinking text.
        thinking: String,
    },
    /// Tool call requested by the assistant.
    ToolUse {
        /// Provider or synthetic call correlation identifier.
        call_id: String,
        /// Invoked tool name.
        name: String,
        /// Structured tool call arguments.
        arguments: serde_json::Value,
    },
    /// Output returned from a tool call.
    ToolResult {
        /// Correlation identifier matching [`Self::ToolUse::call_id`].
        call_id: String,
        /// Resolved tool name.
        tool_name: String,
        /// Rendered tool output text.
        output: String,
        /// Whether the tool reported an error.
        is_error: bool,
    },
    /// Non-embedded image or media attachment summary.
    Attachment {
        /// Declared MIME type.
        mime_type: String,
        /// Optional human-readable description or path note.
        description: Option<String>,
        /// Encoded byte count if known.
        byte_len: usize,
    },
}

/// Token usage counters attached to an assistant turn.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    /// Uncached input tokens.
    pub input_tokens: u64,
    /// Output tokens generated.
    pub output_tokens: u64,
    /// Prompt-cache read tokens.
    pub cache_read_tokens: u64,
    /// Prompt-cache write tokens.
    pub cache_write_tokens: u64,
    /// Total tokens across all buckets.
    pub total_tokens: u64,
}

impl TokenUsage {
    /// Construct [`TokenUsage`] computing `total_tokens` via checked arithmetic (`CS-36`).
    pub fn checked_new(
        input_tokens: u64,
        output_tokens: u64,
        cache_read_tokens: u64,
        cache_write_tokens: u64,
    ) -> Result<Self, SessionOpsError> {
        let total_tokens = input_tokens
            .checked_add(output_tokens)
            .and_then(|sum| sum.checked_add(cache_read_tokens))
            .and_then(|sum| sum.checked_add(cache_write_tokens))
            .ok_or(SessionOpsError::ArithmeticOverflow("token_usage_total"))?;
        Ok(Self {
            input_tokens,
            output_tokens,
            cache_read_tokens,
            cache_write_tokens,
            total_tokens,
        })
    }
}

/// A single normalized message entry in an [`ImportedSession`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedMessage {
    /// Stable message identifier within the session.
    pub id: ImportedMessageId,
    /// Optional parent message identifier forming the conversation tree.
    pub parent_id: Option<ImportedMessageId>,
    /// Branch to which this message belongs.
    pub branch_id: ImportedBranchId,
    /// Message role.
    pub role: MessageRole,
    /// Timestamp in Unix epoch milliseconds.
    pub timestamp_ms: i64,
    /// Optional model identifier active on this message.
    pub model: Option<String>,
    /// Optional stop reason (`stop`, `tool_use`, `length`, `error`, `aborted`).
    pub stop_reason: Option<String>,
    /// Ordered content blocks.
    pub blocks: Vec<MessageContentBlock>,
    /// Optional token accounting.
    pub usage: Option<TokenUsage>,
    /// Whether the message is harness/meta context hidden from primary user turns.
    pub is_meta: bool,
    /// Optional error message if the turn errored.
    pub error_message: Option<String>,
}

impl ImportedMessage {
    /// Concatenate all human-readable text blocks of this message separated by newlines.
    pub fn plain_text(&self) -> String {
        let mut parts = Vec::new();
        for block in &self.blocks {
            match block {
                MessageContentBlock::Text { text } if !text.trim().is_empty() => {
                    parts.push(text.as_str());
                }
                MessageContentBlock::ToolResult { output, .. } if !output.trim().is_empty() => {
                    parts.push(output.as_str());
                }
                _ => {}
            }
        }
        parts.join("\n")
    }
}

/// Branch metadata reconstructed from a session tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedBranch {
    /// Typed branch identifier.
    pub id: ImportedBranchId,
    /// Human-readable branch label.
    pub name: String,
    /// Message from which this branch forked, if not the root branch.
    pub fork_from_message_id: Option<ImportedMessageId>,
    /// Latest message on this branch.
    pub head_message_id: Option<ImportedMessageId>,
    /// Number of messages directly assigned to this branch.
    pub message_count: usize,
}

/// Subagent execution trace attached to a session for timeline export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentTrace {
    /// Stable identifier of the subagent trace.
    pub trace_id: String,
    /// Name or role of the subagent.
    pub agent_name: String,
    /// Optional parent message that spawned this subagent.
    pub parent_message_id: Option<ImportedMessageId>,
    /// Start timestamp in Unix epoch milliseconds.
    pub started_at_ms: i64,
    /// Completion timestamp in Unix epoch milliseconds, if finished.
    pub finished_at_ms: Option<i64>,
    /// Execution outcome (`completed`, `running`, `failed`, `cancelled`).
    pub status: String,
    /// Short human-readable summary of what the subagent did.
    pub summary: Option<String>,
    /// Messages exchanged inside the subagent run.
    pub messages: Vec<ImportedMessage>,
}

/// Normalized session record from an external coding agent (`@claude`, `@codex`, `@agy`) or a
/// native OMS session (`@oms`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedSession {
    /// Typed session identifier.
    pub id: ImportedSessionId,
    /// Originating session source.
    pub source: ForeignSource,
    /// Optional user or auto-generated session title.
    pub title: Option<String>,
    /// Recorded project working directory.
    pub cwd: Option<String>,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at_ms: i64,
    /// Last modification timestamp in Unix epoch milliseconds.
    pub modified_at_ms: i64,
    /// Optional parent session identifier if forked.
    pub forked_from: Option<String>,
    /// Chronologically ordered messages across all branches.
    pub messages: Vec<ImportedMessage>,
    /// Reconstructed conversation branches.
    pub branches: Vec<ImportedBranch>,
    /// Active (default head) branch identifier.
    pub active_branch_id: ImportedBranchId,
    /// Optional subagent execution traces associated with this session.
    pub subagent_traces: Vec<SubagentTrace>,
    /// Non-fatal warnings encountered during import.
    pub warnings: Vec<String>,
}

/// Salted secret material wrapper whose `Debug` and `Display` always redact its bytes (`CS-54`).
#[derive(Clone, PartialEq, Eq)]
pub struct SecretSalt(Vec<u8>);

impl SecretSalt {
    /// Construct a [`SecretSalt`] from non-empty bytes (1..=4096 bytes).
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, SessionOpsError> {
        let raw = bytes.into();
        if raw.is_empty() {
            return Err(SessionOpsError::InvalidInput(
                "anonymizer salt must not be empty".to_owned(),
            ));
        }
        if raw.len() > 4_096 {
            return Err(SessionOpsError::LimitExceeded {
                resource: "anonymizer_salt_bytes",
                observed: u64::try_from(raw.len()).unwrap_or(u64::MAX),
                max: 4_096,
            });
        }
        Ok(Self(raw))
    }

    /// Borrow the raw salt bytes for keyed HMAC operations.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretSalt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretSalt([REDACTED])")
    }
}

impl fmt::Display for SecretSalt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}
