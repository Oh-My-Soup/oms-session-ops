//! Context-aware HTML, attribute, CSS token, and inline `<script>` JSON escaping
//! guaranteeing zero XSS in exported session HTML documents (`CS-34`).

use serde_json::Value;

use crate::error::SessionOpsError;

/// Maximum byte length allowed for any custom CSS token value (`CS-37`).
const MAX_CSS_TOKEN_VALUE_LEN: usize = 256;

/// Escape untrusted text for insertion inside HTML element bodies.
pub fn escape_html_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            '\0' => {}
            other => out.push(other),
        }
    }
    out
}

/// Escape untrusted text for insertion inside double-quoted HTML attributes.
pub fn escape_html_attr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            '`' => out.push_str("&#x60;"),
            '\r' => out.push_str("&#x0D;"),
            '\n' => out.push_str("&#x0A;"),
            '\0' => {}
            other => out.push(other),
        }
    }
    out
}

/// Serialize a JSON value so it can be embedded safely inside an HTML `<script>` element.
///
/// Escapes `<`, `>`, `&`, U+2028, and U+2029 using JSON Unicode escapes so untrusted payloads can
/// never terminate `</script>`, open HTML comments (`<!--`), or break JS line parsing.
pub fn escape_json_for_script_tag(value: &Value) -> Result<String, SessionOpsError> {
    let raw = serde_json::to_string(value)
        .map_err(|err| SessionOpsError::Parse(format!("failed to serialize export JSON: {err}")))?;
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
    }
    Ok(out)
}

/// Safe pure-value CSS functions permitted inside custom theme property tokens (no network,
/// image-fetching, script, or DOM-evaluating functions).
const ALLOWED_CSS_FUNCTIONS: &[&str] = &[
    "rgb",
    "rgba",
    "hsl",
    "hsla",
    "hwb",
    "lab",
    "lch",
    "oklab",
    "oklch",
    "color",
    "color-mix",
    "light-dark",
    "var",
    "calc",
    "min",
    "max",
    "clamp",
    "linear-gradient",
    "radial-gradient",
    "conic-gradient",
    "repeating-linear-gradient",
    "repeating-radial-gradient",
    "repeating-conic-gradient",
];

/// Substrings rejected unconditionally anywhere in a CSS token value (case-insensitive).
const FORBIDDEN_CSS_SUBSTRINGS: &[&str] = &[
    "://",
    "//",
    "http:",
    "https:",
    "javascript:",
    "vbscript:",
    "data:",
    "blob:",
    "file:",
    "about:",
    "ftp:",
    "ws:",
    "wss:",
    "url(",
    "src(",
    "image(",
    "image-set(",
    "-webkit-image-set(",
    "cross-fade(",
    "element(",
    "expression(",
    "@import",
    "-moz-binding",
    "behavior:",
    "/*",
    "*/",
    "<!--",
    "-->",
];

/// Validate a CSS custom-property value against CSS/HTML breakout and external-resource injection.
///
/// Fails closed on `;`, `{`, `}`, `<`, `>`, `\`, `@`, backticks, control characters, unbalanced
/// quotes or parentheses, URI schemes or protocol-relative URLs, CSS comment/HTML comment markers,
/// and any CSS function outside a strict pure color/math/gradient allowlist (`CS-34`).
pub fn validate_css_token_value(token_name: &str, value: &str) -> Result<(), SessionOpsError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CSS_TOKEN_VALUE_LEN {
        return Err(SessionOpsError::InvalidInput(format!(
            "CSS token `{token_name}` must be 1..={MAX_CSS_TOKEN_VALUE_LEN} bytes"
        )));
    }
    if trimmed.chars().any(|ch| {
        ch.is_control()
            || matches!(
                ch,
                ';' | '{' | '}' | '<' | '>' | '\\' | '@' | '`' | '\u{2028}' | '\u{2029}'
            )
    }) {
        return Err(SessionOpsError::SecurityPolicy(format!(
            "CSS token `{token_name}` contains forbidden syntax characters"
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    for forbidden in FORBIDDEN_CSS_SUBSTRINGS {
        if lower.contains(forbidden) {
            return Err(SessionOpsError::SecurityPolicy(format!(
                "CSS token `{token_name}` contains forbidden CSS construct `{forbidden}`"
            )));
        }
    }

    validate_css_delimiters_and_functions(token_name, trimmed)?;
    Ok(())
}

fn validate_css_delimiters_and_functions(
    token_name: &str,
    trimmed: &str,
) -> Result<(), SessionOpsError> {
    let mut active_quote: Option<char> = None;
    let mut paren_depth: usize = 0;

    for (idx, ch) in trimmed.char_indices() {
        if let Some(quote) = active_quote {
            if ch == quote {
                active_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => active_quote = Some(ch),
            '(' => {
                if let Some(ident) = preceding_css_identifier(trimmed, idx) {
                    let lower_ident = ident.to_ascii_lowercase();
                    if !ALLOWED_CSS_FUNCTIONS.contains(&lower_ident.as_str()) {
                        return Err(SessionOpsError::SecurityPolicy(format!(
                            "CSS token `{token_name}` uses disallowed CSS function `{ident}`"
                        )));
                    }
                }
                paren_depth = paren_depth
                    .checked_add(1)
                    .ok_or(SessionOpsError::ArithmeticOverflow("css_paren_depth"))?;
            }
            ')' => {
                if paren_depth == 0 {
                    return Err(SessionOpsError::SecurityPolicy(format!(
                        "CSS token `{token_name}` has unbalanced parentheses"
                    )));
                }
                paren_depth = paren_depth.saturating_sub(1);
            }
            _ => {}
        }
    }

    if active_quote.is_some() {
        return Err(SessionOpsError::SecurityPolicy(format!(
            "CSS token `{token_name}` has unbalanced quotes"
        )));
    }
    if paren_depth != 0 {
        return Err(SessionOpsError::SecurityPolicy(format!(
            "CSS token `{token_name}` has unbalanced parentheses"
        )));
    }
    Ok(())
}

fn preceding_css_identifier(input: &str, open_paren_idx: usize) -> Option<&str> {
    let before = input.get(..open_paren_idx)?.trim_end();
    let ident_len: usize = before
        .chars()
        .rev()
        .take_while(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
        .map(char::len_utf8)
        .sum();
    if ident_len == 0 {
        return None;
    }
    let start = before.len().checked_sub(ident_len)?;
    before.get(start..)
}
