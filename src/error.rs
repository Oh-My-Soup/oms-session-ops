//! Error types and secret-redacting diagnostic sanitization (`CS-54`, `CS-56`, `R19`).

use thiserror::Error;

/// Maximum byte length retained in any error diagnostic message (`CS-37`).
pub const MAX_ERROR_DIAGNOSTIC_BYTES: usize = 4_096;

/// Placeholder replacing detected credentials or sensitive values in diagnostics.
pub const REDACTED_SECRET_PLACEHOLDER: &str = "[REDACTED]";

/// Unified error type for `oms-session-ops` operations.
#[derive(Debug, Error)]
pub enum SessionOpsError {
    /// A typed identifier failed validation.
    #[error("invalid identifier for `{field}`: {reason}")]
    InvalidIdentifier {
        /// Name of the identifier field.
        field: &'static str,
        /// Safe validation reason.
        reason: String,
    },

    /// Caller-supplied input or CLI invocation was invalid.
    #[error("invalid input: {}", redact_diagnostic_text(.0))]
    InvalidInput(String),

    /// An explicit RFC-0002 resource or size limit was exceeded (`CS-37`).
    #[error("limit exceeded for {resource}: observed {observed}, max {max}")]
    LimitExceeded {
        /// Resource whose bound was violated.
        resource: &'static str,
        /// Observed size or count.
        observed: u64,
        /// Configured ceiling.
        max: u64,
    },

    /// Parsing a session transcript, manifest, or frontmatter document failed.
    #[error("parse error: {}", redact_diagnostic_text(.0))]
    Parse(String),

    /// A security boundary, redirect policy, or path confinement check rejected the operation.
    #[error("security policy rejected operation: {}", redact_diagnostic_text(.0))]
    SecurityPolicy(String),

    /// Cryptographic digest or size verification failed (`CS-34`).
    #[error("integrity verification failed: {}", redact_diagnostic_text(.0))]
    IntegrityMismatch(String),

    /// Requested session, skill, or release asset was not found.
    #[error("not found: {}", redact_diagnostic_text(.0))]
    NotFound(String),

    /// Target resource already exists and overwriting was not permitted.
    #[error("already exists: {}", redact_diagnostic_text(.0))]
    AlreadyExists(String),

    /// Filesystem confinement violation from `oms-platform-fs-safe`.
    #[error("filesystem confinement error: {}", redact_diagnostic_text(.0))]
    Confinement(String),

    /// Underlying I/O error with redacted message.
    #[error("i/o error: {}", redact_diagnostic_text(.0))]
    Io(String),

    /// Underlying SQLite error with redacted message.
    #[error("sqlite error: {}", redact_diagnostic_text(.0))]
    Sqlite(String),

    /// Network transport error with redacted message.
    #[error("network error: {}", redact_diagnostic_text(.0))]
    Network(String),

    /// Checked arithmetic overflow (`CS-36`).
    #[error("arithmetic overflow while computing {0}")]
    ArithmeticOverflow(&'static str),
}

impl From<std::io::Error> for SessionOpsError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(redact_diagnostic_text(&error.to_string()))
    }
}

impl From<rusqlite::Error> for SessionOpsError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(redact_diagnostic_text(&error.to_string()))
    }
}

impl From<oms_platform_fs_safe::FsSafeError> for SessionOpsError {
    fn from(error: oms_platform_fs_safe::FsSafeError) -> Self {
        Self::Confinement(redact_diagnostic_text(&error.to_string()))
    }
}

impl From<oms_platform_fs_safe::WorkspacePathError> for SessionOpsError {
    fn from(error: oms_platform_fs_safe::WorkspacePathError) -> Self {
        Self::Confinement(redact_diagnostic_text(&error.to_string()))
    }
}

/// Known credential prefixes scrubbed from diagnostics (`CS-54`, `R19`).
const SECRET_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "sk-ant-",
    "sk-proj-",
    "sk-",
    "AIza",
    "AKIA",
    "ASIA",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "glpat-",
];

/// Header names whose values are scrubbed in diagnostic text.
const SECRET_HEADERS: &[&str] = &[
    "authorization:",
    "proxy-authorization:",
    "cookie:",
    "set-cookie:",
    "x-api-key:",
];

/// Scrub embedded credentials, authorization headers, and well-known token prefixes from error text,
/// and clamp output length to [`MAX_ERROR_DIAGNOSTIC_BYTES`].
pub fn redact_diagnostic_text(raw: &str) -> String {
    let mut output = String::with_capacity(raw.len().min(MAX_ERROR_DIAGNOSTIC_BYTES));
    for (line_idx, line) in raw.lines().enumerate() {
        if line_idx > 0 {
            output.push('\n');
        }
        let scrubbed_line = redact_line_secrets(line);
        output.push_str(&scrubbed_line);
        if output.len() >= MAX_ERROR_DIAGNOSTIC_BYTES {
            break;
        }
    }
    truncate_utf8_bytes(&output, MAX_ERROR_DIAGNOSTIC_BYTES)
}

fn redact_line_secrets(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    for header in SECRET_HEADERS {
        if let Some(pos) = lower.find(header) {
            let prefix_len = pos.saturating_add(header.len());
            if let Some((head, _)) = line.split_at_checked(prefix_len) {
                return format!("{head} {REDACTED_SECRET_PLACEHOLDER}");
            }
        }
    }

    let mut tokens = Vec::new();
    let mut iter = line.split_whitespace().peekable();
    while let Some(word) = iter.next() {
        let lower_word = word.to_ascii_lowercase();
        if lower_word == "bearer" || lower_word == "basic" {
            tokens.push(word.to_owned());
            if iter.next().is_some() {
                tokens.push(REDACTED_SECRET_PLACEHOLDER.to_owned());
            }
            continue;
        }
        tokens.push(redact_token(word));
    }
    tokens.join(" ")
}

fn redact_token(token: &str) -> String {
    if let Some(redacted_url) = redact_url_userinfo(token) {
        return redacted_url;
    }
    if SECRET_PREFIXES.iter().any(|prefix| token.contains(prefix)) {
        return REDACTED_SECRET_PLACEHOLDER.to_owned();
    }
    if let Some((key, val)) = token.split_once('=') {
        let lower_key = key.to_ascii_lowercase();
        if !val.is_empty()
            && (lower_key.contains("token")
                || lower_key.contains("secret")
                || lower_key.contains("password")
                || lower_key.contains("passwd")
                || lower_key.contains("api_key")
                || lower_key.contains("apikey"))
        {
            return format!("{key}={REDACTED_SECRET_PLACEHOLDER}");
        }
    }
    token.to_owned()
}

fn redact_url_userinfo(token: &str) -> Option<String> {
    let scheme_end = token.find("://")?;
    let after_scheme_offset = scheme_end.checked_add(3)?;
    let (scheme_prefix, rest) = token.split_at_checked(after_scheme_offset)?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, suffix) = rest.split_at_checked(authority_end)?;
    let at_pos = authority.rfind('@')?;
    let host_offset = at_pos.checked_add(1)?;
    let (_, host) = authority.split_at_checked(host_offset)?;
    Some(format!(
        "{scheme_prefix}{REDACTED_SECRET_PLACEHOLDER}@{host}{suffix}"
    ))
}

fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    match text.split_at_checked(end) {
        Some((prefix, _)) => format!("{prefix}..."),
        None => String::new(),
    }
}
