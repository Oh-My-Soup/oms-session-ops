//! Error types and secret-redacting diagnostic sanitization (`CS-54`, `CS-56`, `R19`).

use std::fmt;

use thiserror::Error;

/// Maximum byte length retained in any error diagnostic message (`CS-37`).
pub const MAX_ERROR_DIAGNOSTIC_BYTES: usize = 4_096;

/// Placeholder replacing detected credentials or sensitive values in diagnostics.
pub const REDACTED_SECRET_PLACEHOLDER: &str = "[REDACTED]";

/// Unified error type for `oms-session-ops` operations.
///
/// Both [`fmt::Display`] and [`fmt::Debug`] sanitize inner diagnostic strings through
/// [`redact_diagnostic_text`] so credentials, tokens, and signed URLs never leak via `{}` or
/// `{:?}` (`CS-54`, `CS-55`, `R19`).
#[derive(Error)]
pub enum SessionOpsError {
    /// A typed identifier failed validation.
    #[error("invalid identifier for `{field}`: {}", redact_diagnostic_text(reason))]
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

impl fmt::Debug for SessionOpsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier { field, reason } => formatter
                .debug_struct("InvalidIdentifier")
                .field("field", field)
                .field("reason", &redact_diagnostic_text(reason))
                .finish(),
            Self::InvalidInput(msg) => formatter
                .debug_tuple("InvalidInput")
                .field(&redact_diagnostic_text(msg))
                .finish(),
            Self::LimitExceeded {
                resource,
                observed,
                max,
            } => formatter
                .debug_struct("LimitExceeded")
                .field("resource", resource)
                .field("observed", observed)
                .field("max", max)
                .finish(),
            Self::Parse(msg) => formatter
                .debug_tuple("Parse")
                .field(&redact_diagnostic_text(msg))
                .finish(),
            Self::SecurityPolicy(msg) => formatter
                .debug_tuple("SecurityPolicy")
                .field(&redact_diagnostic_text(msg))
                .finish(),
            Self::IntegrityMismatch(msg) => formatter
                .debug_tuple("IntegrityMismatch")
                .field(&redact_diagnostic_text(msg))
                .finish(),
            Self::NotFound(msg) => formatter
                .debug_tuple("NotFound")
                .field(&redact_diagnostic_text(msg))
                .finish(),
            Self::AlreadyExists(msg) => formatter
                .debug_tuple("AlreadyExists")
                .field(&redact_diagnostic_text(msg))
                .finish(),
            Self::Confinement(msg) => formatter
                .debug_tuple("Confinement")
                .field(&redact_diagnostic_text(msg))
                .finish(),
            Self::Io(msg) => formatter
                .debug_tuple("Io")
                .field(&redact_diagnostic_text(msg))
                .finish(),
            Self::Sqlite(msg) => formatter
                .debug_tuple("Sqlite")
                .field(&redact_diagnostic_text(msg))
                .finish(),
            Self::Network(msg) => formatter
                .debug_tuple("Network")
                .field(&redact_diagnostic_text(msg))
                .finish(),
            Self::ArithmeticOverflow(op) => formatter
                .debug_tuple("ArithmeticOverflow")
                .field(op)
                .finish(),
        }
    }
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

/// High-confidence credential prefixes requiring only a short payload suffix.
const UNAMBIGUOUS_SECRET_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "sk-ant-",
    "sk-proj-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "glpat-",
    "npm_",
    "eyJhbGciOi",
];

/// Shorter credential prefixes requiring at least 12 total bytes to avoid benign false positives.
const GENERAL_SECRET_PREFIXES: &[&str] = &["sk-", "AIza", "AKIA", "ASIA"];

/// Header prefixes whose values are scrubbed in diagnostic text (bare or JSON-quoted).
const SECRET_HEADERS: &[&str] = &[
    "authorization:",
    "proxy-authorization:",
    "cookie:",
    "set-cookie:",
    "x-api-key:",
    "\"authorization\":",
    "'authorization':",
    "\"proxy-authorization\":",
    "'proxy-authorization':",
    "\"cookie\":",
    "'cookie':",
    "\"set-cookie\":",
    "'set-cookie':",
    "\"x-api-key\":",
    "'x-api-key':",
];

/// Scrub embedded credentials, PEM blocks, authorization headers, signed URL parameters, and
/// well-known token prefixes from error text, and clamp output length to
/// [`MAX_ERROR_DIAGNOSTIC_BYTES`].
pub fn redact_diagnostic_text(raw: &str) -> String {
    let pem_scrubbed = redact_pem_blocks(raw);
    let mut output = String::with_capacity(pem_scrubbed.len().min(MAX_ERROR_DIAGNOSTIC_BYTES));
    for (line_idx, line) in pem_scrubbed.lines().enumerate() {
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

fn redact_pem_blocks(raw: &str) -> String {
    const BEGIN_MARKER: &str = "-----BEGIN ";
    const END_MARKER: &str = "-----END ";
    if !raw.contains(BEGIN_MARKER) {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut cursor = raw;
    while let Some(begin_pos) = cursor.find(BEGIN_MARKER) {
        let Some((prefix, from_begin)) = cursor.split_at_checked(begin_pos) else {
            break;
        };
        out.push_str(prefix);
        let Some(end_pos) = from_begin.find(END_MARKER) else {
            out.push_str(REDACTED_SECRET_PLACEHOLDER);
            return out;
        };
        let Some((_, from_end)) = from_begin.split_at_checked(end_pos) else {
            break;
        };
        let tail_end = from_end
            .find('\n')
            .map_or(from_end.len(), |nl| nl.saturating_add(1));
        let block_len = end_pos.saturating_add(tail_end);
        let Some((_, remainder)) = from_begin.split_at_checked(block_len) else {
            break;
        };
        out.push_str(REDACTED_SECRET_PLACEHOLDER);
        cursor = remainder;
    }
    out.push_str(cursor);
    out
}

fn redact_line_secrets(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let mut earliest_header: Option<(usize, usize)> = None;
    for header in SECRET_HEADERS {
        if let Some(pos) = lower.find(header) {
            let prefix_len = pos.saturating_add(header.len());
            if earliest_header.is_none_or(|(best_pos, _)| pos < best_pos) {
                earliest_header = Some((pos, prefix_len));
            }
        }
    }
    if let Some((pos, prefix_len)) = earliest_header {
        if let (Some((before, _)), Some((_, from_pos))) =
            (line.split_at_checked(pos), line.split_at_checked(pos))
        {
            let header_len = prefix_len.saturating_sub(pos);
            if let Some((header_slice, _)) = from_pos.split_at_checked(header_len) {
                let scrubbed_before = redact_line_tokens(before);
                if scrubbed_before.is_empty() {
                    return format!("{header_slice} {REDACTED_SECRET_PLACEHOLDER}");
                }
                return format!("{scrubbed_before} {header_slice} {REDACTED_SECRET_PLACEHOLDER}");
            }
        }
    }
    redact_line_tokens(line)
}

const MAX_REDACT_RECURSION_DEPTH: u8 = 4;

enum DiagLineMode {
    Normal,
    ExpectSecretValue { closing_quote: Option<char> },
}

/// Split a compact JSON token into structural segments so every nested object, array element, and
/// key/value pair is classified independently for secret redaction and PII scrubbing.
pub(crate) fn split_compact_json_segments(word: &str) -> Vec<&str> {
    let has_json_structure = word.contains("\":")
        || word.contains("':")
        || word.contains("\",\"")
        || word.contains("','")
        || word.contains("},{")
        || word.contains("[{");
    if !has_json_structure {
        return vec![word];
    }
    let bytes = word.as_bytes();
    let mut segments = Vec::new();
    let mut seg_start: usize = 0;
    let mut idx: usize = 0;
    while idx < bytes.len() {
        let cur = bytes.get(idx).copied();
        let next = bytes.get(idx.saturating_add(1)).copied();
        let prev = idx.checked_sub(1).and_then(|pos| bytes.get(pos).copied());
        let break_after = (cur == Some(b',') && matches!(next, Some(b'"' | b'\'' | b'{' | b'[')))
            || (cur == Some(b':')
                && matches!(prev, Some(b'"' | b'\''))
                && matches!(next, Some(b'{' | b'[')))
            || (cur == Some(b'[') && matches!(next, Some(b'{' | b'[')))
            || (matches!(cur, Some(b'}' | b']')) && matches!(next, Some(b'{' | b'[')));
        if break_after {
            let split_at = idx.saturating_add(1);
            if let Some(chunk) = word.get(seg_start..split_at) {
                if !chunk.is_empty() {
                    segments.push(chunk);
                }
                seg_start = split_at;
            }
        }
        idx = idx.saturating_add(1);
    }
    if let Some(tail) = word.get(seg_start..) {
        if !tail.is_empty() {
            segments.push(tail);
        }
    }
    if segments.is_empty() {
        segments.push(word);
    }
    segments
}

fn redact_line_tokens(segment: &str) -> String {
    let mut out_words = Vec::new();
    let mut mode = DiagLineMode::Normal;

    for raw_word in segment.split_whitespace() {
        let mut word_out = String::with_capacity(raw_word.len());
        for piece in split_compact_json_segments(raw_word) {
            match mode {
                DiagLineMode::ExpectSecretValue { closing_quote } => {
                    let active_quote = closing_quote.or_else(|| leading_open_quote(piece));
                    if is_auth_scheme_token(piece) {
                        word_out.push_str(piece);
                        let closed =
                            active_quote.is_some_and(|quote| word_closes_quote(piece, quote));
                        mode = if closed {
                            DiagLineMode::Normal
                        } else {
                            DiagLineMode::ExpectSecretValue {
                                closing_quote: active_quote,
                            }
                        };
                        continue;
                    }
                    let (lead, core, trail) = peel_diag_punctuation(piece);
                    if core.is_empty() {
                        word_out.push_str(piece);
                    } else {
                        word_out.push_str(lead);
                        word_out.push_str(REDACTED_SECRET_PLACEHOLDER);
                        word_out.push_str(trail);
                    }
                    let closed = active_quote.is_none_or(|quote| word_closes_quote(piece, quote));
                    mode = if closed {
                        DiagLineMode::Normal
                    } else {
                        DiagLineMode::ExpectSecretValue {
                            closing_quote: active_quote,
                        }
                    };
                    continue;
                }
                DiagLineMode::Normal => {}
            }

            if is_auth_scheme_token(piece) {
                word_out.push_str(piece);
                mode = DiagLineMode::ExpectSecretValue {
                    closing_quote: leading_open_quote(piece),
                };
                continue;
            }

            if let Some((prefix, key, val_part)) = split_json_kv_segment(piece) {
                let sensitive_key = is_sensitive_param_key(key);
                if val_part.is_empty() {
                    word_out.push_str(piece);
                    if sensitive_key {
                        mode = DiagLineMode::ExpectSecretValue {
                            closing_quote: None,
                        };
                    }
                    continue;
                }
                if is_auth_scheme_token(val_part) && !value_starts_and_closes_quote(val_part) {
                    word_out.push_str(prefix);
                    word_out.push_str(val_part);
                    mode = DiagLineMode::ExpectSecretValue {
                        closing_quote: leading_open_quote(val_part),
                    };
                    continue;
                }
                if sensitive_key {
                    word_out.push_str(prefix);
                    let (lead, core, trail) = peel_diag_punctuation(val_part);
                    if core.is_empty() {
                        word_out.push_str(val_part);
                    } else {
                        word_out.push_str(lead);
                        word_out.push_str(REDACTED_SECRET_PLACEHOLDER);
                        word_out.push_str(trail);
                    }
                    if let Some(open_quote) = leading_open_quote(val_part) {
                        mode = DiagLineMode::ExpectSecretValue {
                            closing_quote: Some(open_quote),
                        };
                    }
                    continue;
                }
                word_out.push_str(prefix);
                word_out.push_str(&redact_token(val_part));
                continue;
            }

            word_out.push_str(&redact_token(piece));
        }
        out_words.push(word_out);
    }

    out_words.join(" ")
}

fn is_auth_scheme_token(word: &str) -> bool {
    let inner = word
        .trim_start_matches(['"', '\'', '`', '(', '[', '{'])
        .trim_end_matches(['"', '\'', '`', ':', ',', ';', ')', ']', '}']);
    inner.eq_ignore_ascii_case("bearer") || inner.eq_ignore_ascii_case("basic")
}

fn leading_open_quote(word: &str) -> Option<char> {
    let first = word.chars().next()?;
    if !matches!(first, '"' | '\'') {
        return None;
    }
    let after_first = word.get(first.len_utf8()..)?;
    if word_closes_quote(after_first, first) {
        None
    } else {
        Some(first)
    }
}

fn value_starts_and_closes_quote(value: &str) -> bool {
    let Some(first) = value.chars().next() else {
        return false;
    };
    if !matches!(first, '"' | '\'') {
        return false;
    }
    value
        .get(first.len_utf8()..)
        .is_some_and(|after_first| word_closes_quote(after_first, first))
}

fn word_closes_quote(word: &str, quote: char) -> bool {
    let trimmed = word.trim_end_matches([',', ';', ')', ']', '}', '.', '!', '?']);
    trimmed.ends_with(quote)
}

fn split_json_kv_segment(piece: &str) -> Option<(&str, &str, &str)> {
    let struct_bytes: usize = piece
        .chars()
        .take_while(|ch| matches!(ch, '{' | '[' | '(' | '<'))
        .map(char::len_utf8)
        .sum();
    let (_, after_struct) = piece.split_at_checked(struct_bytes)?;
    let quote_char = after_struct.chars().next()?;
    if !matches!(quote_char, '"' | '\'') {
        return None;
    }
    let quote_len = quote_char.len_utf8();
    let (_, after_open_quote) = after_struct.split_at_checked(quote_len)?;
    let close_quote_pos = after_open_quote.find(quote_char)?;
    let (key, from_close_quote) = after_open_quote.split_at_checked(close_quote_pos)?;
    if key.is_empty() || key.contains("://") {
        return None;
    }
    let (_, after_close_quote) = from_close_quote.split_at_checked(quote_len)?;
    if !after_close_quote.starts_with(':') {
        return None;
    }
    let prefix_len = struct_bytes
        .checked_add(quote_len)?
        .checked_add(close_quote_pos)?
        .checked_add(quote_len)?
        .checked_add(1)?;
    let (prefix, val_part) = piece.split_at_checked(prefix_len)?;
    Some((prefix, key, val_part))
}

fn redact_token(token: &str) -> String {
    let (lead, core, trail) = peel_diag_punctuation(token);
    if core.is_empty() {
        return token.to_owned();
    }
    let replaced = redact_core_token_depth(core, 0);
    format!("{lead}{replaced}{trail}")
}

fn redact_core_token_depth(core: &str, depth: u8) -> String {
    if depth >= MAX_REDACT_RECURSION_DEPTH {
        return core.to_owned();
    }
    if let Some(redacted_url) = redact_url_secrets(core) {
        return redacted_url;
    }
    if has_secret_token_prefix(core) {
        return REDACTED_SECRET_PLACEHOLDER.to_owned();
    }
    if let Some((prefix, key, val_part)) = split_json_kv_segment(core) {
        if !val_part.is_empty() {
            let (lead, inner, trail) = peel_diag_punctuation(val_part);
            if inner.is_empty() {
                return core.to_owned();
            }
            if is_sensitive_param_key(key) {
                return format!("{prefix}{lead}{REDACTED_SECRET_PLACEHOLDER}{trail}");
            }
            let redacted = redact_core_token_depth(inner, depth.saturating_add(1));
            return format!("{prefix}{lead}{redacted}{trail}");
        }
    }
    if let Some(query_body) = core.strip_prefix('?') {
        if query_body.contains('=') {
            return format!("?{}", redact_query_string(query_body));
        }
    }
    if let Some((key, val)) = core.split_once('=') {
        if !val.is_empty() {
            let (open_q, inner_val, close_q) = peel_value_quotes(val);
            if let Some(redacted_url) = redact_url_secrets(inner_val) {
                return if is_sensitive_param_key(key) {
                    format!("{key}={open_q}{REDACTED_SECRET_PLACEHOLDER}{close_q}")
                } else {
                    format!("{key}={open_q}{redacted_url}{close_q}")
                };
            }
        }
    }
    if core.contains('&') && core.contains('=') {
        return redact_query_string(core);
    }
    if let Some((key, val)) = core.split_once('=') {
        if !val.is_empty() {
            return redact_key_value_depth(key, val, depth);
        }
    }
    if let Some((prefix, rest)) = core.split_once(':') {
        if !prefix.is_empty() {
            let (open_q, inner_rest, close_q) = peel_value_quotes(rest);
            if let Some(redacted_url) = redact_url_secrets(inner_rest) {
                return format!("{prefix}:{open_q}{redacted_url}{close_q}");
            }
        }
    }
    core.to_owned()
}

fn redact_url_secrets(core: &str) -> Option<String> {
    let scheme_end = core.find("://")?;
    let (scheme, _) = core.split_at_checked(scheme_end)?;
    if scheme.is_empty()
        || !scheme
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
        || !scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    {
        return None;
    }

    let after_scheme_offset = scheme_end.checked_add(3)?;
    let (scheme_prefix, rest) = core.split_at_checked(after_scheme_offset)?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, after_authority) = rest.split_at_checked(authority_end)?;

    let safe_authority = if let Some(at_pos) = authority.rfind('@') {
        let host_offset = at_pos.checked_add(1)?;
        let (_, host) = authority.split_at_checked(host_offset)?;
        format!("{REDACTED_SECRET_PLACEHOLDER}@{host}")
    } else {
        authority.to_owned()
    };

    let (path_and_query, fragment) = match after_authority.split_once('#') {
        Some((before_hash, frag)) => (before_hash, Some(frag)),
        None => (after_authority, None),
    };
    let (path, query) = match path_and_query.split_once('?') {
        Some((path_part, query_part)) => (path_part, Some(query_part)),
        None => (path_and_query, None),
    };

    let mut out = format!("{scheme_prefix}{safe_authority}{path}");
    if let Some(query_str) = query {
        out.push('?');
        out.push_str(&redact_query_string(query_str));
    }
    if let Some(frag_str) = fragment {
        out.push('#');
        if frag_str.contains('=') {
            out.push_str(&redact_query_string(frag_str));
        } else if has_secret_token_prefix(frag_str) {
            out.push_str(REDACTED_SECRET_PLACEHOLDER);
        } else {
            out.push_str(frag_str);
        }
    }
    Some(out)
}

fn redact_query_string(query: &str) -> String {
    let mut parts = Vec::new();
    for segment in query.split('&') {
        if let Some((key, val)) = segment.split_once('=') {
            if !val.is_empty() {
                parts.push(redact_key_value_depth(key, val, 0));
                continue;
            }
        }
        if has_secret_token_prefix(segment) {
            parts.push(REDACTED_SECRET_PLACEHOLDER.to_owned());
        } else {
            parts.push(segment.to_owned());
        }
    }
    parts.join("&")
}

fn redact_key_value_depth(key: &str, val: &str, depth: u8) -> String {
    let (open_q, inner_val, close_q) = peel_value_quotes(val);
    if inner_val.is_empty() {
        return format!("{key}={val}");
    }
    if is_sensitive_param_key(key) {
        return format!("{key}={open_q}{REDACTED_SECRET_PLACEHOLDER}{close_q}");
    }
    if let Some(redacted_url) = redact_url_secrets(inner_val) {
        return format!("{key}={open_q}{redacted_url}{close_q}");
    }
    if has_secret_token_prefix(inner_val) {
        return format!("{key}={open_q}{REDACTED_SECRET_PLACEHOLDER}{close_q}");
    }
    if depth.saturating_add(1) < MAX_REDACT_RECURSION_DEPTH {
        let direct_redacted = redact_core_token_depth(inner_val, depth.saturating_add(1));
        if direct_redacted != inner_val {
            return format!("{key}={open_q}{direct_redacted}{close_q}");
        }
        let (lead, inner_core, trail) = peel_diag_punctuation(inner_val);
        if !inner_core.is_empty() {
            let redacted = redact_core_token_depth(inner_core, depth.saturating_add(1));
            if redacted != inner_core {
                return format!("{key}={open_q}{lead}{redacted}{trail}{close_q}");
            }
        }
    }
    format!("{key}={val}")
}

fn is_sensitive_param_key(key: &str) -> bool {
    let lower = key.trim_start_matches(['?', '-']).to_ascii_lowercase();
    if lower.ends_with("_tokens") {
        return false;
    }
    lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("passphrase")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("api-key")
        || lower.contains("credential")
        || lower.contains("signature")
        || lower.contains("x-amz-signature")
        || lower.contains("x-amz-credential")
        || lower.contains("x-amz-security-token")
        || lower.contains("private_key")
        || lower.contains("private-key")
        || lower.contains("privatekey")
        || lower.contains("access_key")
        || lower.contains("access-key")
        || lower.contains("accesskey")
        || lower.contains("signing_key")
        || lower.contains("signing-key")
        || lower.contains("encryption_key")
        || lower.contains("encryption-key")
        || lower.contains("cookie")
        || lower.contains("authorization")
        || lower.contains("bearer")
        || matches!(lower.as_str(), "auth" | "sig" | "key" | "jwt")
}

fn has_secret_token_prefix(core: &str) -> bool {
    if UNAMBIGUOUS_SECRET_PREFIXES
        .iter()
        .any(|prefix| core.starts_with(prefix) && core.len() >= prefix.len().saturating_add(3))
    {
        return true;
    }
    core.len() >= 12
        && GENERAL_SECRET_PREFIXES
            .iter()
            .any(|prefix| core.starts_with(prefix))
}

fn peel_diag_punctuation(word: &str) -> (&str, &str, &str) {
    let lead_bytes: usize = word
        .chars()
        .take_while(|ch| matches!(ch, '(' | '[' | '{' | '"' | '\'' | '`' | '<'))
        .map(char::len_utf8)
        .sum();
    let Some((lead, after_lead)) = word.split_at_checked(lead_bytes) else {
        return ("", word, "");
    };
    let trail_bytes: usize = after_lead
        .chars()
        .rev()
        .take_while(|ch| {
            matches!(
                ch,
                ')' | ']' | '}' | '"' | '\'' | '`' | '>' | ',' | ';' | '.' | '!' | ':'
            )
        })
        .map(char::len_utf8)
        .sum();
    let core_len = after_lead.len().saturating_sub(trail_bytes);
    let Some((core, trail)) = after_lead.split_at_checked(core_len) else {
        return (lead, after_lead, "");
    };
    (lead, core, trail)
}

fn peel_value_quotes(val: &str) -> (&str, &str, &str) {
    let mut open_len: usize = 0;
    while let Some(rest) = val.get(open_len..) {
        if rest.starts_with("\\\"") || rest.starts_with("\\'") {
            open_len = open_len.saturating_add(2);
        } else if let Some(ch) = rest.chars().next() {
            if matches!(ch, '"' | '\'' | '`') {
                open_len = open_len.saturating_add(ch.len_utf8());
            } else {
                break;
            }
        } else {
            break;
        }
    }
    let Some((open_q, after_open)) = val.split_at_checked(open_len) else {
        return ("", val, "");
    };
    let mut inner_len = after_open.len();
    while let Some(slice) = after_open.get(..inner_len) {
        if slice.ends_with("\\\"") || slice.ends_with("\\'") {
            inner_len = inner_len.saturating_sub(2);
        } else if let Some(ch) = slice.chars().next_back() {
            if matches!(ch, '"' | '\'' | '`') {
                inner_len = inner_len.saturating_sub(ch.len_utf8());
            } else {
                break;
            }
        } else {
            break;
        }
    }
    let Some((inner, close_q)) = after_open.split_at_checked(inner_len) else {
        return (open_q, after_open, "");
    };
    (open_q, inner, close_q)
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
