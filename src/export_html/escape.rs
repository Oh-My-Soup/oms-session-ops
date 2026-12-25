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

/// Validate a CSS custom-property value against CSS/HTML breakout and external-resource injection.
///
/// Fails closed on `;`, `{`, `}`, `<`, `>`, `\`, `url(`, `expression(`, `@import`, `javascript:`,
/// comment delimiters, control bytes, or oversized strings.
pub fn validate_css_token_value(token_name: &str, value: &str) -> Result<(), SessionOpsError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CSS_TOKEN_VALUE_LEN {
        return Err(SessionOpsError::InvalidInput(format!(
            "CSS token `{token_name}` must be 1..={MAX_CSS_TOKEN_VALUE_LEN} bytes"
        )));
    }
    if trimmed.bytes().any(|byte| {
        byte < 0x20 || byte == 0x7F || matches!(byte, b';' | b'{' | b'}' | b'<' | b'>' | b'\\')
    }) {
        return Err(SessionOpsError::SecurityPolicy(format!(
            "CSS token `{token_name}` contains forbidden syntax characters"
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    for forbidden in ["url(", "expression(", "@import", "javascript:", "/*", "*/"] {
        if lower.contains(forbidden) {
            return Err(SessionOpsError::SecurityPolicy(format!(
                "CSS token `{token_name}` contains forbidden CSS construct `{forbidden}`"
            )));
        }
    }
    Ok(())
}
