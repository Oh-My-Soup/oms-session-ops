//! Stateless PII, URL, credential, header, and safe-metadata pattern classifiers for
//! [`crate::anonymizer`].

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::{anonymizer::AnonymizerConfig, importers::parse_iso8601_utc_ms};

/// Generic path segments kept verbatim because they carry no project-identifying information.
const GENERIC_PATH_SEGMENTS: &[&str] = &[
    "src", "lib", "bin", "test", "tests", "spec", "docs", "doc", "crates", "packages", "scripts",
    "assets", "config", "include", "examples", "target", "build", "dist", "out", "tmp", "temp",
    "home", "Users", "usr", "local", "var", "etc", "opt", "AppData", "Local", "Roaming", ".git",
    ".github", ".oms", ".claude", ".codex", ".cargo", "Cargo", "README", "LICENSE", "AGENTS",
    "CLAUDE", "index", "main", "lib", "package", "tsconfig",
];

/// Known file extensions preserved on anonymized filenames.
const KNOWN_EXTENSIONS: &[&str] = &[
    "rs", "ts", "tsx", "js", "jsx", "json", "jsonl", "toml", "yaml", "yml", "md", "txt", "html",
    "css", "sh", "bash", "zsh", "py", "go", "c", "h", "cpp", "hpp", "java", "sql", "xml", "csv",
    "lock", "log", "diff", "patch", "env", "cfg", "conf", "ini", "plist", "service",
];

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
    "xoxr-",
    "xoxs-",
    "glpat-",
    "npm_",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "whsec_",
    "eyJhbGciOi",
];

/// Shorter credential prefixes requiring at least 12 total bytes to avoid benign false positives.
const GENERAL_SECRET_PREFIXES: &[&str] = &["sk-", "AIza", "AKIA", "ASIA", "xai-", "gsk_", "SG."];

/// Prefix of a Hugging Face token. The rest has only letters and digits, unlike in function names
/// as `hf_hub_download`.
const HUGGING_FACE_PREFIX: &str = "hf_";

/// Sensitive HTTP header names (lowercase without trailing `:`).
const SENSITIVE_HEADER_NAMES: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "cookie",
    "set-cookie",
];

/// Detected HTTP header / authentication scheme token while scanning a text line.
pub(crate) enum HeaderWordMatch<'a> {
    /// Header name ended with `:` and value begins on the next whitespace token.
    StandaloneHeader {
        is_cookie: bool,
        opening_quote: Option<char>,
    },
    /// Header name and inline value appeared in a single token without space after `:`.
    InlineHeader {
        prefix: &'a str,
        value: &'a str,
        is_cookie: bool,
        opening_quote: Option<char>,
        value_quote_closed: bool,
    },
    /// Standalone or leading-quoted `Bearer` / `Basic` auth scheme keyword.
    AuthScheme { opening_quote: Option<char> },
}

pub(crate) fn extract_drive_prefix(raw: &str) -> (&str, &str) {
    let bytes = raw.as_bytes();
    if bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
    {
        if let Some((prefix, rest)) = raw.split_at_checked(2) {
            return (prefix, rest);
        }
    }
    ("", raw)
}

pub(crate) fn is_generic_segment(segment: &str) -> bool {
    GENERIC_PATH_SEGMENTS.contains(&segment)
}

pub(crate) fn split_known_extension(segment: &str) -> Option<(&str, &str)> {
    let dot_pos = segment.rfind('.')?;
    if dot_pos == 0 {
        return None;
    }
    let (stem, dot_ext) = segment.split_at_checked(dot_pos)?;
    let ext = dot_ext.strip_prefix('.')?;
    let lower_ext = ext.to_ascii_lowercase();
    if KNOWN_EXTENSIONS.contains(&lower_ext.as_str()) {
        Some((stem, ext))
    } else {
        None
    }
}

pub(crate) fn peel_punctuation(word: &str) -> (&str, &str, &str) {
    let keep_bracketed_ipv6 = word.starts_with('[') && word.contains("]:");
    let lead_bytes: usize = if keep_bracketed_ipv6 {
        0
    } else {
        word.chars()
            .take_while(|ch| matches!(ch, '(' | '[' | '{' | '"' | '\'' | '`' | '<'))
            .map(char::len_utf8)
            .sum()
    };
    let Some((lead, after_lead)) = word.split_at_checked(lead_bytes) else {
        return ("", word, "");
    };

    // Strip standard trailing punctuation first; then peel trailing `:` unless preserving an
    // IPv6 address that ends in `::` (e.g. `2001:db8::`).
    let mut core_end = after_lead.len();
    while let Some((slice, _)) = after_lead.split_at_checked(core_end) {
        let Some(last_ch) = slice.chars().next_back() else {
            break;
        };
        if matches!(
            last_ch,
            ')' | ']' | '}' | '"' | '\'' | '`' | '>' | ',' | ';' | '.' | '!' | '?'
        ) {
            core_end = core_end.saturating_sub(last_ch.len_utf8());
            continue;
        }
        if last_ch == ':' && !(slice.ends_with("::") && slice.parse::<Ipv6Addr>().is_ok()) {
            core_end = core_end.saturating_sub(1);
            continue;
        }
        break;
    }

    let Some((core, trail)) = after_lead.split_at_checked(core_end) else {
        return (lead, after_lead, "");
    };
    (lead, core, trail)
}

pub(crate) fn peel_outer_quotes(val: &str) -> (&str, &str, &str) {
    for quote in ["\"", "'", "`"] {
        if let Some(after_open) = val.strip_prefix(quote) {
            if let Some(inner) = after_open.strip_suffix(quote) {
                return (quote, inner, quote);
            }
        }
    }
    ("", val, "")
}

pub(crate) fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_HEADER_NAMES.contains(&lower.as_str())
}

pub(crate) fn leading_open_quote(word: &str) -> Option<char> {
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

pub(crate) fn value_starts_and_closes_quote(value: &str) -> bool {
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

pub(crate) fn detect_header_word(word: &str) -> Option<HeaderWordMatch<'_>> {
    let lead_bytes: usize = word
        .chars()
        .take_while(|ch| matches!(ch, '"' | '\'' | '`' | '(' | '[' | '{'))
        .map(char::len_utf8)
        .sum();
    let (lead, after_lead) = word.split_at_checked(lead_bytes)?;
    let opening_quote = lead.chars().rev().find(|ch| matches!(ch, '"' | '\''));

    // Check standalone or leading-quoted `Bearer` / `Basic`.
    let trimmed_auth = after_lead.trim_end_matches(['"', '\'', '`', ':', ',', ';', ')', ']', '}']);
    if trimmed_auth.eq_ignore_ascii_case("bearer") || trimmed_auth.eq_ignore_ascii_case("basic") {
        let closed_here = opening_quote.is_some_and(|quote| after_lead.contains(quote));
        return Some(HeaderWordMatch::AuthScheme {
            opening_quote: if closed_here { None } else { opening_quote },
        });
    }

    // Check standard and JSON-quoted headers (`Authorization:`, `"Cookie:`, `X-Api-Key:secret`,
    // `"Authorization":`, `{"X-Api-Key":"rawkey999"}`, `{"Authorization":"Bearer ..."}`, etc.).
    let colon_pos = after_lead.find(':')?;
    let (raw_header_name, colon_and_rest) = after_lead.split_at_checked(colon_pos)?;
    let (header_name, key_quote_closed) = match opening_quote {
        Some(quote) if raw_header_name.ends_with(quote) => {
            (raw_header_name.strip_suffix(quote)?, true)
        }
        _ => (raw_header_name, false),
    };
    let lower_header = header_name.to_ascii_lowercase();
    let rest_after_colon = colon_and_rest.strip_prefix(':')?;
    let is_sensitive_header = SENSITIVE_HEADER_NAMES.contains(&lower_header.as_str());
    let is_json_secret_key = key_quote_closed
        && !lower_header.ends_with("_tokens")
        && is_secret_assignment_key(header_name)
        && (rest_after_colon.is_empty()
            || rest_after_colon.starts_with('"')
            || rest_after_colon.starts_with('\''));
    let is_json_inline_auth_scheme = key_quote_closed
        && is_auth_scheme_word(rest_after_colon)
        && !value_starts_and_closes_quote(rest_after_colon);
    if !is_sensitive_header && !is_json_secret_key && !is_json_inline_auth_scheme {
        return None;
    }

    let is_cookie = matches!(lower_header.as_str(), "cookie" | "set-cookie");
    if rest_after_colon.is_empty() {
        return Some(HeaderWordMatch::StandaloneHeader {
            is_cookie,
            opening_quote: if key_quote_closed {
                None
            } else {
                opening_quote
            },
        });
    }

    let prefix_len = lead_bytes.saturating_add(colon_pos).saturating_add(1);
    let (prefix, value) = word.split_at_checked(prefix_len)?;
    let (value_opening_quote, value_quote_closed) = if key_quote_closed {
        (
            leading_open_quote(value),
            value_starts_and_closes_quote(value),
        )
    } else {
        let closed = opening_quote.is_some_and(|quote| word_closes_quote(value, quote));
        (if closed { None } else { opening_quote }, closed)
    };
    Some(HeaderWordMatch::InlineHeader {
        prefix,
        value,
        is_cookie,
        opening_quote: value_opening_quote,
        value_quote_closed,
    })
}

pub(crate) fn is_auth_scheme_word(word: &str) -> bool {
    let inner = word
        .trim_start_matches(['"', '\'', '`', '(', '['])
        .trim_end_matches(['"', '\'', '`', ':', ',', ';', ')', ']']);
    inner.eq_ignore_ascii_case("bearer") || inner.eq_ignore_ascii_case("basic")
}

pub(crate) fn word_closes_quote(word: &str, quote: char) -> bool {
    let trimmed = word.trim_end_matches([',', ';', ')', ']', '}', '.', '!', '?']);
    trimmed.ends_with(quote)
}

pub(crate) fn word_ends_with_semicolon(word: &str) -> bool {
    let trimmed = word.trim_end_matches(['"', '\'', '`', ')', ']', '}']);
    trimmed.ends_with(';')
}

pub(crate) fn is_secret_token(core: &str) -> bool {
    if UNAMBIGUOUS_SECRET_PREFIXES
        .iter()
        .any(|prefix| core.starts_with(prefix) && core.len() >= prefix.len().saturating_add(3))
    {
        return true;
    }
    if is_json_web_token(core) || is_hugging_face_token(core) {
        return true;
    }
    core.len() >= 12
        && GENERAL_SECRET_PREFIXES
            .iter()
            .any(|prefix| core.starts_with(prefix))
}

/// A JSON Web Token: at least three base64url parts, the first of which encodes `{"`.
fn is_json_web_token(core: &str) -> bool {
    core.starts_with("eyJ")
        && core.len() >= 20
        && core.matches('.').count() >= 2
        && core
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn is_hugging_face_token(core: &str) -> bool {
    core.strip_prefix(HUGGING_FACE_PREFIX).is_some_and(|rest| {
        rest.len() >= 9 && rest.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}

pub(crate) fn contains_embedded_secret_prefix(text: &str) -> bool {
    UNAMBIGUOUS_SECRET_PREFIXES
        .iter()
        .chain(["AIza", "AKIA", "ASIA", "xai-", "gsk_", HUGGING_FACE_PREFIX].iter())
        .any(|prefix| {
            text.find(prefix)
                .is_some_and(|pos| text.len().saturating_sub(pos) >= prefix.len().saturating_add(3))
        })
}

pub(crate) fn is_assignment_key(key: &str) -> bool {
    if key.is_empty() || key.len() > 128 {
        return false;
    }
    let body = key
        .strip_prefix("--")
        .or_else(|| key.strip_prefix('-'))
        .unwrap_or(key);
    let Some(first) = body.as_bytes().first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || *first == b'_') {
        return false;
    }
    body.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

pub(crate) fn is_secret_assignment_key(key: &str) -> bool {
    let lower = key.trim_start_matches('-').to_ascii_lowercase();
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

/// A word that assigns a secret, as `password=x`, `password:` or `app.yml:3:password=x`.
pub(crate) struct SecretAssignment<'a> {
    /// What stands before the name. It can hold personal data.
    pub(crate) head: &'a str,
    /// The name and the separator.
    pub(crate) name: &'a str,
    /// The value, or empty if it is the next word.
    pub(crate) value: &'a str,
}

pub(crate) fn split_secret_assignment(word: &str) -> Option<SecretAssignment<'_>> {
    if word.contains("://") {
        return None;
    }
    word.match_indices([':', '='])
        .find_map(|(position, separator)| secret_assignment_at(word, position, separator))
}

fn secret_assignment_at<'a>(
    word: &'a str,
    position: usize,
    separator: &str,
) -> Option<SecretAssignment<'a>> {
    let (before, from_separator) = word.split_at_checked(position)?;
    let (head, name) = split_secret_name(before)?;
    // `secret.rs:12` is a place in a file.
    if separator == ":" && split_known_extension(name).is_some() {
        return None;
    }

    let separator_len = if from_separator.starts_with(":=") || from_separator.starts_with("=>") {
        2
    } else {
        1
    };
    let value = from_separator.get(separator_len..)?;
    // `Token::new` and `token==other` assign nothing.
    if value.starts_with([':', '=']) {
        return None;
    }
    let name = word.get(head.len()..word.len().checked_sub(value.len())?)?;
    Some(SecretAssignment { head, name, value })
}

/// Split `text` into what stands before the name of a secret and that name, with its quotes.
pub(crate) fn split_secret_name(text: &str) -> Option<(&str, &str)> {
    // A backslash is part of a quote in JSON inside a string.
    let unquoted = text.trim_end_matches(['"', '\'', '`', '\\']);
    let is_key_char = |ch: char| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.');
    let head_len = unquoted.trim_end_matches(is_key_char).len();
    let (head, name) = text.split_at_checked(head_len)?;
    let key = unquoted.get(head_len..)?;
    // Counts, as `max_tokens`, are not secret.
    if !is_assignment_key(key)
        || !is_secret_assignment_key(key)
        || key.to_ascii_lowercase().ends_with("tokens")
    {
        return None;
    }

    let place = head.trim_end_matches(['(', '[', '{', '"', '\'', '`', '\\', '+']);
    (place.is_empty() || place.ends_with(':')).then_some((head, name))
}

/// The quote that `head` opens before `name` and that `name` does not close.
pub(crate) fn quote_open_before(head: &str, name: &str) -> Option<char> {
    let quote = head
        .chars()
        .next_back()
        .filter(|ch| matches!(ch, '"' | '\''))?;
    (!name.contains(quote)).then_some(quote)
}

/// Whether the next word of `rest` is or starts with a separator, as in `password = x`.
pub(crate) fn starts_with_separator(rest: &str) -> bool {
    let Some(next) = rest.split_whitespace().next() else {
        return false;
    };
    matches!(next, ":" | ":=") || (next.starts_with('=') && !next.starts_with("=="))
}

/// Whether a value after the name of a secret is a plain YAML, TOML or JSON literal.
pub(crate) fn is_plain_literal(word: &str) -> bool {
    let value = word.trim_end_matches([',', ';', '}', ')']);
    ["true", "false", "null"]
        .iter()
        .any(|literal| value.eq_ignore_ascii_case(literal))
}

/// Characters between the names, strings and paths in a piece of code.
pub(crate) const fn is_code_delimiter(ch: char) -> bool {
    matches!(
        ch,
        '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '"' | '\'' | '`' | ',' | ';' | '|'
    )
}

pub(crate) fn looks_like_url(core: &str) -> bool {
    let Some(pos) = core.find("://") else {
        return false;
    };
    let Some((scheme, rest)) = core.split_at_checked(pos) else {
        return false;
    };
    !scheme.is_empty()
        && scheme
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
        && rest.len() > 3
}

pub(crate) fn url_authority_has_userinfo(url_str: &str) -> bool {
    let Some(pos) = url_str.find("://") else {
        return false;
    };
    let Some((_, after_scheme)) = url_str.split_at_checked(pos.saturating_add(3)) else {
        return false;
    };
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    after_scheme
        .split_at_checked(authority_end)
        .is_some_and(|(authority, _)| authority.contains('@'))
}

pub(crate) fn looks_like_email(core: &str) -> bool {
    let Some((local, domain)) = core.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') || !domain.contains('.') {
        return false;
    }
    if local.contains('/') || local.contains('\\') || domain.contains('/') || domain.contains('\\')
    {
        return false;
    }
    let valid_local = local
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+'));
    let valid_domain = domain.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    });
    valid_local && valid_domain
}

pub(crate) fn split_user_at_host(core: &str) -> Option<(&str, &str)> {
    let (user, host_with_path) = core.split_once('@')?;
    if user.is_empty()
        || !user
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return None;
    }
    let host = host_with_path.split(':').next()?;
    if host.is_empty() || host.contains('/') || host.contains('\\') {
        return None;
    }
    if host
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
    {
        Some((user, host))
    } else {
        None
    }
}

pub(crate) fn split_ip_token(core: &str) -> Option<(&str, &str, &str)> {
    // Handle bracketed IPv6 `[2001:db8::1]:8080`.
    if let Some(after_open) = core.strip_prefix('[') {
        if let Some((inner, _)) = after_open.split_once(']') {
            if inner.parse::<Ipv6Addr>().is_ok() {
                let close_offset = 1_usize.checked_add(inner.len())?;
                let (_, suffix) = core.split_at_checked(close_offset)?;
                return Some(("[", inner, suffix));
            }
        }
    }
    // Check CIDR suffix (`10.0.0.1/24` or `2001:db8::/32`).
    if let Some((addr, cidr)) = core.split_once('/') {
        if cidr.bytes().all(|byte| byte.is_ascii_digit())
            && !cidr.is_empty()
            && (addr.parse::<Ipv4Addr>().is_ok() || addr.parse::<Ipv6Addr>().is_ok())
        {
            let suffix_pos = addr.len();
            let (_, suffix) = core.split_at_checked(suffix_pos)?;
            return Some(("", addr, suffix));
        }
    }
    // Check IPv4 with optional `:port`.
    if let Some((addr, port)) = core.split_once(':') {
        if port.bytes().all(|byte| byte.is_ascii_digit())
            && !port.is_empty()
            && addr.parse::<Ipv4Addr>().is_ok()
        {
            let suffix_pos = addr.len();
            let (_, suffix) = core.split_at_checked(suffix_pos)?;
            return Some(("", addr, suffix));
        }
    }
    if core.parse::<Ipv4Addr>().is_ok() || core.parse::<Ipv6Addr>().is_ok() {
        return Some(("", core, ""));
    }
    None
}

pub(crate) fn looks_like_filesystem_path(core: &str) -> bool {
    if core.len() < 2 {
        return false;
    }
    if core.starts_with("~/") || core.starts_with("~\\") {
        return true;
    }
    if core.starts_with('/') && core.len() > 1 {
        return true;
    }
    let bytes = core.as_bytes();
    bytes.len() >= 3
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && matches!(bytes.get(2), Some(b'\\' | b'/'))
}

pub(crate) fn split_hostname_with_port(core: &str, min_labels: usize) -> Option<(&str, &str)> {
    let (host, suffix) = match core.split_once(':') {
        Some((candidate, port))
            if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            let (_, port_suffix) = core.split_at_checked(candidate.len())?;
            (candidate, port_suffix)
        }
        Some(_) => return None,
        None => (core, ""),
    };
    if is_domain_hostname(host, min_labels) {
        Some((host, suffix))
    } else {
        None
    }
}

pub(crate) fn looks_like_domain_or_host(core: &str) -> bool {
    if split_hostname_with_port(core, 2).is_some() {
        return true;
    }
    // Also catch 3+ label FQDNs with arbitrary alphabetic TLDs (e.g. `db.prod.mybank` or
    // `api.acme.co.uk`) while excluding numeric semvers (`1.2.3`) and versioned model IDs.
    let host = match core.split_once(':') {
        Some((candidate, port))
            if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            candidate
        }
        Some(_) => return false,
        None => core,
    };
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 3 {
        return false;
    }
    let Some(tld) = labels.last() else {
        return false;
    };
    let tld_ok =
        (2..=12).contains(&tld.len()) && tld.bytes().all(|byte| byte.is_ascii_alphabetic());
    let labels_ok = labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && !label.bytes().all(|byte| byte.is_ascii_digit())
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    });
    tld_ok && labels_ok
}

fn is_domain_hostname(host: &str, min_labels: usize) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < min_labels {
        return false;
    }
    let Some(tld) = labels.last() else {
        return false;
    };
    let lower_tld = tld.to_ascii_lowercase();
    let known_host_tld = matches!(
        lower_tld.as_str(),
        "internal"
            | "local"
            | "lan"
            | "corp"
            | "home"
            | "arpa"
            | "com"
            | "net"
            | "org"
            | "io"
            | "dev"
            | "cloud"
            | "ai"
            | "app"
            | "co"
            | "gov"
            | "edu"
            | "invalid"
    );
    if !known_host_tld {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

pub(crate) fn is_safe_metadata_string(key: &str, text: &str, config: &AnonymizerConfig) -> bool {
    if text.is_empty() || text.len() > 128 {
        return false;
    }
    // Numeric and boolean metadata keys must never pass arbitrary strings through verbatim.
    if matches!(
        key,
        "timestamp_ms"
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
            | "step_index"
    ) {
        return false;
    }
    if matches!(key, "timestamp" | "created_at" | "updated_at") {
        let is_numeric_ts = text.len() <= 20 && text.bytes().all(|byte| byte.is_ascii_digit());
        return is_numeric_ts || parse_iso8601_utc_ms(text).is_some();
    }

    // Refuse all PII, credentials, URLs, emails, IPs, hostnames, paths, and configured literals.
    if text.contains('@')
        || text.contains("://")
        || text.contains("..")
        || looks_like_url(text)
        || looks_like_filesystem_path(text)
        || looks_like_email(text)
        || split_user_at_host(text).is_some()
        || split_ip_token(text).is_some()
        || is_secret_token(text)
        || contains_embedded_secret_prefix(text)
        || looks_like_domain_or_host(text)
        || matches_configured_pii(text, config)
    {
        return false;
    }

    if key == "model" {
        return is_safe_model_identifier(text);
    }
    if key == "mime_type" {
        return is_safe_mime_type(text);
    }

    // Strict identifier alphabet for all other string metadata keys (no `/`, `:`, or `@`).
    text.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+'))
}

fn is_safe_mime_type(text: &str) -> bool {
    let Some((top, sub)) = text.split_once('/') else {
        return false;
    };
    if sub.is_empty() || sub.len() > 64 || sub.contains('/') {
        return false;
    }
    let valid_top = matches!(
        top.to_ascii_lowercase().as_str(),
        "text"
            | "image"
            | "audio"
            | "video"
            | "application"
            | "font"
            | "multipart"
            | "message"
            | "model"
    );
    valid_top
        && !is_secret_token(sub)
        && !looks_like_domain_or_host(sub)
        && sub
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+'))
}

fn is_safe_model_identifier(text: &str) -> bool {
    if text.starts_with('/')
        || text.ends_with('/')
        || text.starts_with(':')
        || text.ends_with(':')
        || text.matches('/').count() > 1
        || text.matches(':').count() > 1
    {
        return false;
    }
    if !text.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+' | b'/' | b':')
    }) {
        return false;
    }
    if let Some((left, right)) = text.split_once(':') {
        // Refuse `host:port` patterns where right side is pure digits and left side has a dot.
        if left.contains('.') && right.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
        if is_secret_token(left)
            || is_secret_token(right)
            || split_ip_token(left).is_some()
            || split_ip_token(right).is_some()
            || looks_like_domain_or_host(left)
        {
            return false;
        }
    }
    if let Some((provider, model)) = text.split_once('/') {
        if provider.is_empty()
            || model.is_empty()
            || is_secret_token(provider)
            || is_secret_token(model)
            || split_ip_token(provider).is_some()
            || split_ip_token(model).is_some()
            || looks_like_domain_or_host(provider)
            || looks_like_domain_or_host(model)
        {
            return false;
        }
    }
    true
}

fn matches_configured_pii(text: &str, config: &AnonymizerConfig) -> bool {
    let lower_text = text.to_ascii_lowercase();
    config
        .known_usernames
        .iter()
        .chain(config.known_hostnames.iter())
        .chain(config.known_repos.iter())
        .any(|item| {
            if item.is_empty() {
                return false;
            }
            let lower_item = item.to_ascii_lowercase();
            lower_text == lower_item || contains_bounded_identifier_match(&lower_text, &lower_item)
        })
}

fn contains_bounded_identifier_match(haystack: &str, needle: &str) -> bool {
    find_bounded_identifier(haystack, needle, 0).is_some()
}

/// Find `needle` at or after `from`, with no ASCII letter or digit directly before or after it.
pub(crate) fn find_bounded_identifier(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    let mut search_start = from;
    while let Some(slice) = haystack.get(search_start..) {
        let abs_start = search_start.saturating_add(slice.find(needle)?);
        let abs_end = abs_start.saturating_add(needle.len());
        let left_ok = abs_start == 0
            || haystack
                .as_bytes()
                .get(abs_start.saturating_sub(1))
                .is_some_and(|byte| !byte.is_ascii_alphanumeric());
        let right_ok = abs_end >= haystack.len()
            || haystack
                .as_bytes()
                .get(abs_end)
                .is_some_and(|byte| !byte.is_ascii_alphanumeric());
        if left_ok && right_ok {
            return Some(abs_start);
        }
        let next_step = haystack
            .get(abs_start..)
            .and_then(|tail| tail.chars().next())
            .map_or(1, char::len_utf8);
        search_start = abs_start.saturating_add(next_step);
    }
    None
}
