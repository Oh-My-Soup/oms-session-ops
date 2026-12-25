//! Built-in offline dark/light palette tokens, stylesheet, and interactive viewer script.
//!
//! Zero external CDNs, zero remote URLs, and strictly DOM-safe client logic (never calling
//! `innerHTML` on session data).

use crate::{error::SessionOpsError, export_html::escape::validate_css_token_value};

/// Customizable theme token palette for offline HTML exports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemeTokens {
    /// Page background color.
    pub bg: String,
    /// Raised card background color.
    pub bg_raised: String,
    /// Inset surface (tool/code) background color.
    pub bg_inset: String,
    /// Primary foreground text color.
    pub fg: String,
    /// Secondary muted text color.
    pub fg_muted: String,
    /// Primary accent color.
    pub accent: String,
    /// Accent soft highlight surface.
    pub accent_muted: String,
    /// Success status color.
    pub ok: String,
    /// Error status color.
    pub err: String,
    /// Warning status color.
    pub warn: String,
    /// Subtle hairline border color.
    pub border: String,
    /// Link / interactive focus ring color.
    pub link: String,
    /// Monospace font family stack.
    pub font_mono: String,
}

impl ThemeTokens {
    /// Default OMS dark palette matching the standalone export theme.
    pub fn oms_dark() -> Self {
        Self {
            bg: "#000000".to_owned(),
            bg_raised: "#09090a".to_owned(),
            bg_inset: "#0e0e10".to_owned(),
            fg: "#ededef".to_owned(),
            fg_muted: "#a0a0a8".to_owned(),
            accent: "#f068c8".to_owned(),
            accent_muted: "rgba(237, 74, 191, 0.14)".to_owned(),
            ok: "#3ecf8e".to_owned(),
            err: "#ff6166".to_owned(),
            warn: "#f5a524".to_owned(),
            border: "rgba(255, 255, 255, 0.12)".to_owned(),
            link: "#5ad8e6".to_owned(),
            font_mono: "ui-monospace, \"SF Mono\", Menlo, Consolas, monospace".to_owned(),
        }
    }

    /// Default OMS light palette matching the standalone export theme.
    pub fn oms_light() -> Self {
        Self {
            bg: "#e6e7ea".to_owned(),
            bg_raised: "#f1f2f4".to_owned(),
            bg_inset: "#e5e7eb".to_owned(),
            fg: "#202126".to_owned(),
            fg_muted: "#41444e".to_owned(),
            accent: "#a81d7e".to_owned(),
            accent_muted: "rgba(168, 29, 126, 0.10)".to_owned(),
            ok: "#08764d".to_owned(),
            err: "#bc2633".to_owned(),
            warn: "#8a5700".to_owned(),
            border: "rgba(32, 33, 38, 0.18)".to_owned(),
            link: "#087080".to_owned(),
            font_mono: "ui-monospace, \"SF Mono\", Menlo, Consolas, monospace".to_owned(),
        }
    }

    /// Validate all token values and serialize them as CSS custom property declarations.
    pub(crate) fn render_css_declarations(&self) -> Result<String, SessionOpsError> {
        let pairs: [(&str, &str); 13] = [
            ("--bg", &self.bg),
            ("--bg-raised", &self.bg_raised),
            ("--bg-inset", &self.bg_inset),
            ("--fg", &self.fg),
            ("--fg-muted", &self.fg_muted),
            ("--accent", &self.accent),
            ("--accent-muted", &self.accent_muted),
            ("--ok", &self.ok),
            ("--err", &self.err),
            ("--warn", &self.warn),
            ("--border", &self.border),
            ("--link", &self.link),
            ("--font-mono", &self.font_mono),
        ];
        let mut decls = String::new();
        for (name, value) in pairs {
            validate_css_token_value(name, value)?;
            decls.push_str(name);
            decls.push_str(": ");
            decls.push_str(value.trim());
            decls.push_str("; ");
        }
        Ok(decls)
    }
}

/// Generate the complete self-contained inline stylesheet including dark/light/auto theme selectors.
pub(crate) fn render_inline_stylesheet(
    dark: &ThemeTokens,
    light: &ThemeTokens,
) -> Result<String, SessionOpsError> {
    let dark_vars = dark.render_css_declarations()?;
    let light_vars = light.render_css_declarations()?;
    Ok(format!(
        ":root, :root[data-theme=\"dark\"] {{ color-scheme: dark; {dark_vars} }}\n\
         :root[data-theme=\"light\"] {{ color-scheme: light; {light_vars} }}\n\
         @media (prefers-color-scheme: light) {{ :root:not([data-theme]) {{ color-scheme: light; {light_vars} }} }}\n\
         {BASE_VIEWER_CSS}"
    ))
}

const BASE_VIEWER_CSS: &str = r"
* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--fg); line-height: 1.55; }
.viewer-shell { max-width: 980px; margin: 0 auto; padding: 24px 18px 64px; }
.viewer-header { background: var(--bg-raised); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; margin-bottom: 18px; }
.viewer-header h1 { margin: 0 0 8px; font-size: 1.35rem; color: var(--fg); }
.viewer-meta { display: flex; flex-wrap: wrap; gap: 10px 16px; font-size: 0.85rem; color: var(--fg-muted); }
.viewer-toolbar { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; align-items: center; }
.btn { background: var(--bg-inset); color: var(--fg); border: 1px solid var(--border); border-radius: 6px; padding: 5px 11px; font-size: 0.82rem; cursor: pointer; }
.btn:hover { border-color: var(--accent); }
.btn[aria-pressed='true'] { background: var(--accent-muted); border-color: var(--accent); }
.branch-switcher { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 16px; padding: 10px 12px; background: var(--bg-raised); border: 1px solid var(--border); border-radius: 8px; align-items: center; }
.branch-label { font-size: 0.8rem; color: var(--fg-muted); margin-right: 4px; }
.message-list { display: flex; flex-direction: column; gap: 12px; }
.message-card { background: var(--bg-raised); border: 1px solid var(--border); border-radius: 9px; padding: 14px 16px; }
.message-card[data-role='user'] { background: var(--accent-muted); border-color: var(--accent); }
.message-card[data-hidden='true'] { display: none; }
.message-head { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; font-size: 0.78rem; color: var(--fg-muted); margin-bottom: 8px; }
.role-badge { font-weight: 600; color: var(--accent); text-transform: uppercase; letter-spacing: 0.04em; }
.text-block { white-space: pre-wrap; word-break: break-word; margin: 6px 0; font-size: 0.94rem; }
details.thinking-card, details.tool-card, details.trace-card { margin: 8px 0; background: var(--bg-inset); border: 1px solid var(--border); border-radius: 7px; padding: 8px 10px; }
details.tool-card[data-error='true'] { border-color: var(--err); }
details > summary { cursor: pointer; font-size: 0.84rem; font-weight: 600; color: var(--fg); list-style: disclosure-closed; }
details[open] > summary { list-style: disclosure-open; margin-bottom: 8px; }
pre.code-body { margin: 6px 0 0; padding: 8px 10px; background: var(--bg); border: 1px solid var(--border); border-radius: 5px; overflow-x: auto; font-family: var(--font-mono); font-size: 0.82rem; white-space: pre-wrap; word-break: break-word; color: var(--fg-muted); }
.subagent-timeline { margin-top: 24px; background: var(--bg-raised); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
.subagent-timeline h2 { margin: 0 0 12px; font-size: 1.05rem; }
.trace-track { height: 8px; background: var(--bg-inset); border-radius: 4px; overflow: hidden; margin: 6px 0 8px; }
.trace-bar { height: 100%; background: var(--link); border-radius: 4px; }
.status-ok { color: var(--ok); }
.status-err { color: var(--err); }
.status-warn { color: var(--warn); }
";

/// Self-contained inline vanilla JS powering theme switching, branch filtering, and collapsible
/// tool views without ever injecting untrusted HTML.
pub(crate) const VIEWER_INLINE_JS: &str = r#"(function(){
  var root = document.documentElement;
  var themeBtn = document.getElementById("oms-theme-toggle");
  function currentTheme() {
    if (root.dataset.theme === "light" || root.dataset.theme === "dark") return root.dataset.theme;
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  }
  function applyTheme(next) {
    root.dataset.theme = next;
    if (themeBtn) themeBtn.textContent = next === "dark" ? "Switch to Light Theme" : "Switch to Dark Theme";
    try { localStorage.setItem("oms-export-theme", next); } catch (_) {}
  }
  if (themeBtn) {
    applyTheme(currentTheme());
    themeBtn.addEventListener("click", function(){
      applyTheme(currentTheme() === "dark" ? "light" : "dark");
    });
  }
  var expandBtn = document.getElementById("oms-expand-tools");
  var collapseBtn = document.getElementById("oms-collapse-tools");
  function setAllTools(openState) {
    var nodes = document.querySelectorAll("details.tool-card, details.thinking-card");
    for (var idx = 0; idx < nodes.length; idx += 1) { nodes[idx].open = openState; }
  }
  if (expandBtn) expandBtn.addEventListener("click", function(){ setAllTools(true); });
  if (collapseBtn) collapseBtn.addEventListener("click", function(){ setAllTools(false); });

  var branchButtons = document.querySelectorAll("[data-branch-select]");
  var messageCards = document.querySelectorAll(".message-card[data-branch-id]");
  function selectBranch(branchId) {
    for (var bIdx = 0; bIdx < branchButtons.length; bIdx += 1) {
      var btn = branchButtons[bIdx];
      btn.setAttribute("aria-pressed", btn.getAttribute("data-branch-select") === branchId ? "true" : "false");
    }
    for (var mIdx = 0; mIdx < messageCards.length; mIdx += 1) {
      var card = messageCards[mIdx];
      var show = branchId === "__all__" || card.getAttribute("data-branch-id") === branchId;
      card.setAttribute("data-hidden", show ? "false" : "true");
    }
  }
  for (var idx = 0; idx < branchButtons.length; idx += 1) {
    branchButtons[idx].addEventListener("click", function(ev){
      var target = ev.currentTarget.getAttribute("data-branch-select");
      if (target) selectBranch(target);
    });
  }
})();"#;
