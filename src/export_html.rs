//! Self-contained offline themed HTML session viewer exporter.
//!
//! Renders an [`ImportedSession`] into a single standalone HTML file with dark/light/auto CSS
//! tokens, collapsible tool views, an interactive branch tree switcher, a subagent trace timeline,
//! strict HTML/attribute/CSS/script-JSON escaping, and zero external CDN dependencies.

mod escape;
mod viewer;

use std::{
    borrow::Cow,
    fmt::{Arguments, Write as _},
    fs,
    io::ErrorKind,
    path::Path,
};

use oms_platform_user::private;

pub use crate::export_html::{
    escape::{
        escape_html_attr, escape_html_text, escape_json_for_script_tag, validate_css_token_value,
    },
    viewer::ThemeTokens,
};
use crate::{
    error::SessionOpsError,
    export_html::viewer::{VIEWER_INLINE_JS, render_inline_stylesheet},
    importers::reject_symlink_ancestors,
    types::{ImportedMessage, ImportedSession, MessageContentBlock, SubagentTrace},
};

/// Default maximum rendered HTML document byte size (32 MiB, `CS-37`).
pub const DEFAULT_MAX_HTML_EXPORT_BYTES: usize = 32 * 1024 * 1024;

/// Initial color scheme behavior of an exported HTML document.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ExportThemeMode {
    /// Follow the user's `prefers-color-scheme` preference with an interactive toggle.
    #[default]
    Auto,
    /// Open directly in dark mode.
    Dark,
    /// Open directly in light mode.
    Light,
}

/// Configuration controlling offline HTML session export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlExportOptions {
    /// Initial color scheme (`Auto`, `Dark`, or `Light`).
    pub theme_mode: ExportThemeMode,
    /// Dark color palette tokens.
    pub dark_tokens: ThemeTokens,
    /// Light color palette tokens.
    pub light_tokens: ThemeTokens,
    /// Whether to include subagent trace timeline cards.
    pub include_subagent_traces: bool,
    /// Whether to include collapsible thinking/reasoning blocks.
    pub include_thinking: bool,
    /// Explicit maximum output byte ceiling (`CS-37`).
    pub max_output_bytes: usize,
    /// Optional explicit `<title>` / heading override.
    pub title_override: Option<String>,
}

impl Default for HtmlExportOptions {
    fn default() -> Self {
        Self {
            theme_mode: ExportThemeMode::Auto,
            dark_tokens: ThemeTokens::oms_dark(),
            light_tokens: ThemeTokens::oms_light(),
            include_subagent_traces: true,
            include_thinking: true,
            max_output_bytes: DEFAULT_MAX_HTML_EXPORT_BYTES,
            title_override: None,
        }
    }
}

/// Render an [`ImportedSession`] into a self-contained offline HTML viewer document.
pub fn export_session_to_html(
    session: &ImportedSession,
    options: &HtmlExportOptions,
) -> Result<String, SessionOpsError> {
    let stylesheet = render_inline_stylesheet(&options.dark_tokens, &options.light_tokens)?;
    let title_raw = options
        .title_override
        .as_deref()
        .or(session.title.as_deref())
        .unwrap_or(session.id.as_str());
    let title_html = escape_html_text(title_raw);

    let data_theme_attr = match options.theme_mode {
        ExportThemeMode::Auto => "",
        ExportThemeMode::Dark => " data-theme=\"dark\"",
        ExportThemeMode::Light => " data-theme=\"light\"",
    };

    let export_session = filter_session_for_export(session, options);
    let payload_value = serde_json::to_value(export_session.as_ref()).map_err(|err| {
        SessionOpsError::Parse(format!("failed to build HTML export JSON payload: {err}"))
    })?;
    let safe_json = escape_json_for_script_tag(&payload_value)?;

    let mut html = String::with_capacity(8_192);
    push_line(&mut html, format_args!("<!DOCTYPE html>"));
    push_line(
        &mut html,
        format_args!("<html lang=\"en\"{data_theme_attr}>"),
    );
    push_line(&mut html, format_args!("<head>"));
    push_line(&mut html, format_args!("  <meta charset=\"UTF-8\">"));
    push_line(
        &mut html,
        format_args!(
            "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">"
        ),
    );
    push_line(
        &mut html,
        format_args!("  <meta name=\"color-scheme\" content=\"dark light\">"),
    );
    push_line(
        &mut html,
        format_args!("  <meta name=\"referrer\" content=\"no-referrer\">"),
    );
    push_line(
        &mut html,
        format_args!(
            "  <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;\">"
        ),
    );
    push_line(
        &mut html,
        format_args!("  <title>{title_html} — OMS Session Export</title>"),
    );
    push_line(&mut html, format_args!("  <style>{stylesheet}</style>"));
    push_line(&mut html, format_args!("</head>"));
    push_line(&mut html, format_args!("<body>"));
    push_line(&mut html, format_args!("  <main class=\"viewer-shell\">"));

    render_header(&mut html, export_session.as_ref(), &title_html);
    render_branch_switcher(&mut html, export_session.as_ref());

    push_line(
        &mut html,
        format_args!("    <section class=\"message-list\" aria-label=\"Session Transcript\">"),
    );
    for message in &export_session.messages {
        render_message_card(&mut html, message, options.include_thinking);
        check_html_size_bound(html.len(), options.max_output_bytes)?;
    }
    push_line(&mut html, format_args!("    </section>"));

    if options.include_subagent_traces && !export_session.subagent_traces.is_empty() {
        render_subagent_timeline(
            &mut html,
            &export_session.subagent_traces,
            options.include_thinking,
        );
    }

    push_line(&mut html, format_args!("  </main>"));
    push_line(
        &mut html,
        format_args!(
            "  <script id=\"oms-session-data\" type=\"application/json\">{safe_json}</script>"
        ),
    );
    push_line(
        &mut html,
        format_args!("  <script>{VIEWER_INLINE_JS}</script>"),
    );
    push_line(&mut html, format_args!("</body>"));
    push_line(&mut html, format_args!("</html>"));

    check_html_size_bound(html.len(), options.max_output_bytes)?;
    Ok(html)
}

/// Export an [`ImportedSession`] and atomically write the resulting HTML file to `output_path`.
///
/// The file is readable by its owner only, because it holds the whole transcript with reasoning
/// and tool output. Pass a session from [`crate::SessionAnonymizer::anonymize_session`] for a
/// file that is meant for others.
///
/// Refuses symlinks at `output_path` or any ancestor directory via ancestor symlink validation and
/// `oms-platform-user`.
pub fn write_session_html_file(
    session: &ImportedSession,
    output_path: &Path,
    options: &HtmlExportOptions,
) -> Result<usize, SessionOpsError> {
    if output_path.as_os_str().is_empty() || output_path.file_name().is_none() {
        return Err(SessionOpsError::InvalidInput(
            "HTML export output path must include a file name".to_owned(),
        ));
    }
    let parent = output_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    reject_symlink_ancestors(parent, false, "write HTML session export")?;
    reject_unsafe_export_target(output_path)?;

    let html = export_session_to_html(session, options)?;
    reject_symlink_ancestors(parent, false, "write HTML session export")?;
    reject_unsafe_export_target(output_path)?;
    private::replace_file(output_path, html.as_bytes()).map_err(|err| {
        if fs::symlink_metadata(output_path).is_ok_and(|meta| meta.file_type().is_symlink())
            || err.to_string().contains("is a symlink")
        {
            SessionOpsError::SecurityPolicy(
                "refusing to write HTML session export through a symbolic link".to_owned(),
            )
        } else {
            SessionOpsError::from(err)
        }
    })?;
    Ok(html.len())
}

fn reject_unsafe_export_target(output_path: &Path) -> Result<(), SessionOpsError> {
    match fs::symlink_metadata(output_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SessionOpsError::SecurityPolicy(
                    "refusing to write HTML session export to a symbolic link".to_owned(),
                ));
            }
            if !meta.file_type().is_file() {
                return Err(SessionOpsError::SecurityPolicy(
                    "refusing to write HTML session export to a non-regular file".to_owned(),
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(SessionOpsError::from(err)),
    }
}

fn filter_session_for_export<'a>(
    session: &'a ImportedSession,
    options: &HtmlExportOptions,
) -> Cow<'a, ImportedSession> {
    if options.include_thinking && options.include_subagent_traces {
        return Cow::Borrowed(session);
    }
    let mut filtered = session.clone();
    if !options.include_thinking {
        for message in &mut filtered.messages {
            message
                .blocks
                .retain(|block| !matches!(block, MessageContentBlock::Thinking { .. }));
        }
    }
    if !options.include_subagent_traces {
        filtered.subagent_traces.clear();
    } else if !options.include_thinking {
        for trace in &mut filtered.subagent_traces {
            for message in &mut trace.messages {
                message
                    .blocks
                    .retain(|block| !matches!(block, MessageContentBlock::Thinking { .. }));
            }
        }
    }
    Cow::Owned(filtered)
}

fn push_line(buf: &mut String, args: Arguments<'_>) {
    if buf.write_fmt(args).is_ok() {
        buf.push('\n');
    }
}

fn check_html_size_bound(current_bytes: usize, max_bytes: usize) -> Result<(), SessionOpsError> {
    if current_bytes > max_bytes {
        return Err(SessionOpsError::LimitExceeded {
            resource: "html_export_bytes",
            observed: u64::try_from(current_bytes).unwrap_or(u64::MAX),
            max: u64::try_from(max_bytes).unwrap_or(u64::MAX),
        });
    }
    Ok(())
}

fn render_header(html: &mut String, session: &ImportedSession, title_html: &str) {
    let source_html = escape_html_text(session.source.display_name());
    let id_html = escape_html_text(session.id.as_str());
    push_line(html, format_args!("    <header class=\"viewer-header\">"));
    push_line(html, format_args!("      <h1>{title_html}</h1>"));
    push_line(html, format_args!("      <div class=\"viewer-meta\">"));
    push_line(
        html,
        format_args!("        <span>Source: {source_html}</span>"),
    );
    push_line(
        html,
        format_args!("        <span>Session: {id_html}</span>"),
    );
    if let Some(ref cwd) = session.cwd {
        let cwd_html = escape_html_text(cwd);
        push_line(
            html,
            format_args!("        <span>Project: {cwd_html}</span>"),
        );
    }
    push_line(
        html,
        format_args!("        <span>Messages: {}</span>", session.messages.len()),
    );
    push_line(
        html,
        format_args!("        <span>Branches: {}</span>", session.branches.len()),
    );
    push_line(html, format_args!("      </div>"));
    push_line(html, format_args!("      <div class=\"viewer-toolbar\">"));
    push_line(
        html,
        format_args!(
            "        <button type=\"button\" class=\"btn\" id=\"oms-theme-toggle\">Toggle Theme</button>"
        ),
    );
    push_line(
        html,
        format_args!(
            "        <button type=\"button\" class=\"btn\" id=\"oms-expand-tools\">Expand All Tools</button>"
        ),
    );
    push_line(
        html,
        format_args!(
            "        <button type=\"button\" class=\"btn\" id=\"oms-collapse-tools\">Collapse All Tools</button>"
        ),
    );
    push_line(html, format_args!("      </div>"));
    push_line(html, format_args!("    </header>"));
}

fn render_branch_switcher(html: &mut String, session: &ImportedSession) {
    push_line(
        html,
        format_args!("    <nav class=\"branch-switcher\" aria-label=\"Branch Tree Switcher\">"),
    );
    push_line(
        html,
        format_args!("      <span class=\"branch-label\">Branches:</span>"),
    );
    push_line(
        html,
        format_args!(
            "      <button type=\"button\" class=\"btn\" data-branch-select=\"__all__\" aria-pressed=\"true\">All ({})</button>",
            session.messages.len()
        ),
    );
    for branch in &session.branches {
        let branch_attr = escape_html_attr(branch.id.as_str());
        let branch_label = escape_html_text(&branch.name);
        let fork_note = match branch.fork_from_message_id {
            Some(ref fork_id) => format!(" [fork: {}]", escape_html_text(fork_id.as_str())),
            None => String::new(),
        };
        push_line(
            html,
            format_args!(
                "      <button type=\"button\" class=\"btn\" data-branch-select=\"{branch_attr}\" aria-pressed=\"false\">{branch_label} ({}){fork_note}</button>",
                branch.message_count
            ),
        );
    }
    push_line(html, format_args!("    </nav>"));
}

fn render_message_card(html: &mut String, message: &ImportedMessage, include_thinking: bool) {
    let id_attr = escape_html_attr(message.id.as_str());
    let branch_attr = escape_html_attr(message.branch_id.as_str());
    let role_attr = escape_html_attr(message.role.as_str());
    let role_text = escape_html_text(message.role.as_str());
    push_line(
        html,
        format_args!(
            "      <article class=\"message-card\" id=\"msg-{id_attr}\" data-role=\"{role_attr}\" data-branch-id=\"{branch_attr}\" data-hidden=\"false\">"
        ),
    );
    push_line(html, format_args!("        <div class=\"message-head\">"));
    push_line(
        html,
        format_args!("          <span class=\"role-badge\">{role_text}</span>"),
    );
    let mut meta_parts = Vec::new();
    if let Some(ref model) = message.model {
        meta_parts.push(escape_html_text(model));
    }
    meta_parts.push(format!(
        "branch: {}",
        escape_html_text(message.branch_id.as_str())
    ));
    meta_parts.push(format!("ts: {}", message.timestamp_ms));
    push_line(
        html,
        format_args!("          <span>{}</span>", meta_parts.join(" &middot; ")),
    );
    push_line(html, format_args!("        </div>"));

    for block in &message.blocks {
        render_content_block(html, block, include_thinking);
    }
    if let Some(ref err_text) = message.error_message {
        let escaped_err = escape_html_text(err_text);
        push_line(
            html,
            format_args!("        <div class=\"text-block status-err\">Error: {escaped_err}</div>"),
        );
    }
    push_line(html, format_args!("      </article>"));
}

fn render_content_block(html: &mut String, block: &MessageContentBlock, include_thinking: bool) {
    match block {
        MessageContentBlock::Text { text } => {
            let escaped = escape_html_text(text);
            push_line(
                html,
                format_args!("        <div class=\"text-block\">{escaped}</div>"),
            );
        }
        MessageContentBlock::Thinking { thinking } => {
            if include_thinking {
                let escaped = escape_html_text(thinking);
                push_line(
                    html,
                    format_args!("        <details class=\"thinking-card\">"),
                );
                push_line(html, format_args!("          <summary>Thinking</summary>"));
                push_line(
                    html,
                    format_args!("          <pre class=\"code-body\">{escaped}</pre>"),
                );
                push_line(html, format_args!("        </details>"));
            }
        }
        MessageContentBlock::ToolUse {
            call_id,
            name,
            arguments,
        } => {
            let name_html = escape_html_text(name);
            let call_html = escape_html_text(call_id);
            let pretty_args =
                serde_json::to_string_pretty(arguments).unwrap_or_else(|_| "{}".to_owned());
            let args_html = escape_html_text(&pretty_args);
            push_line(
                html,
                format_args!("        <details class=\"tool-card\" data-error=\"false\">"),
            );
            push_line(
                html,
                format_args!("          <summary>Tool Call: {name_html} ({call_html})</summary>"),
            );
            push_line(
                html,
                format_args!("          <pre class=\"code-body\">{args_html}</pre>"),
            );
            push_line(html, format_args!("        </details>"));
        }
        MessageContentBlock::ToolResult {
            call_id,
            tool_name,
            output,
            is_error,
        } => {
            let name_html = escape_html_text(tool_name);
            let call_html = escape_html_text(call_id);
            let out_html = escape_html_text(output);
            let err_attr = if *is_error { "true" } else { "false" };
            let status_class = if *is_error { "status-err" } else { "status-ok" };
            let status_label = if *is_error { "ERROR" } else { "OK" };
            push_line(
                html,
                format_args!("        <details class=\"tool-card\" data-error=\"{err_attr}\">"),
            );
            push_line(
                html,
                format_args!(
                    "          <summary>Tool Result: {name_html} ({call_html}) <span class=\"{status_class}\">{status_label}</span></summary>"
                ),
            );
            push_line(
                html,
                format_args!("          <pre class=\"code-body\">{out_html}</pre>"),
            );
            push_line(html, format_args!("        </details>"));
        }
        MessageContentBlock::Attachment {
            mime_type,
            description,
            byte_len,
        } => {
            let mime_html = escape_html_text(mime_type);
            let desc_html = description
                .as_deref()
                .map_or_default(|desc| format!(" — {}", escape_html_text(desc)));
            push_line(
                html,
                format_args!(
                    "        <div class=\"text-block\">[Attachment: {mime_html}, {byte_len} bytes{desc_html}]</div>"
                ),
            );
        }
    }
}

fn render_subagent_timeline(html: &mut String, traces: &[SubagentTrace], include_thinking: bool) {
    let min_start = traces
        .iter()
        .map(|trace| trace.started_at_ms)
        .min()
        .unwrap_or(0);
    let max_end = traces
        .iter()
        .map(|trace| trace.finished_at_ms.unwrap_or(trace.started_at_ms))
        .max()
        .unwrap_or(min_start);
    let span_ms = max_end.saturating_sub(min_start).max(1);

    push_line(
        html,
        format_args!(
            "    <section class=\"subagent-timeline\" aria-label=\"Subagent Trace Timeline\">"
        ),
    );
    push_line(
        html,
        format_args!("      <h2>Subagent Trace Timeline ({})</h2>", traces.len()),
    );
    for trace in traces {
        let name_html = escape_html_text(&trace.agent_name);
        let id_html = escape_html_text(&trace.trace_id);
        let status_html = escape_html_text(&trace.status);
        let end_ms = trace.finished_at_ms.unwrap_or(trace.started_at_ms);
        let duration_ms = end_ms.saturating_sub(trace.started_at_ms);
        let offset_pct = trace
            .started_at_ms
            .saturating_sub(min_start)
            .saturating_mul(100)
            .checked_div(span_ms)
            .unwrap_or(0)
            .clamp(0, 95);
        let width_pct = duration_ms
            .saturating_mul(100)
            .checked_div(span_ms)
            .unwrap_or(5)
            .clamp(5, 100_i64.saturating_sub(offset_pct));

        push_line(html, format_args!("      <details class=\"trace-card\">"));
        push_line(
            html,
            format_args!(
                "        <summary>{name_html} ({id_html}) &middot; {status_html} &middot; {duration_ms}ms</summary>"
            ),
        );
        push_line(html, format_args!("        <div class=\"trace-track\">"));
        push_line(
            html,
            format_args!(
                "          <div class=\"trace-bar\" style=\"margin-left: {offset_pct}%; width: {width_pct}%;\"></div>"
            ),
        );
        push_line(html, format_args!("        </div>"));
        if let Some(ref summary) = trace.summary {
            let summary_html = escape_html_text(summary);
            push_line(
                html,
                format_args!("        <div class=\"text-block\">{summary_html}</div>"),
            );
        }
        for message in &trace.messages {
            render_message_card(html, message, include_thinking);
        }
        push_line(html, format_args!("      </details>"));
    }
    push_line(html, format_args!("    </section>"));
}
