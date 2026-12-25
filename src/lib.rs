//! `oms-session-ops` — Standalone opt-in session operations and host-management crate (`[P1-28]`)
//! for OMS.
//!
//! Organized into seven cohesive, zero-`unsafe` subsystems:
//! 1. [`importers`]: Bounded JSONL/JSON session importers for Claude Code (`@claude`), `OpenAI`
//!    Codex (`@codex`), and Antigravity (`@agy`).
//! 2. [`export_html`]: Self-contained offline themed HTML session viewer with dark/light/auto
//!    tokens, collapsible tool cards, branch tree switcher, subagent trace timeline, strict
//!    HTML/attribute/CSS/script-JSON escaping, and zero external CDNs.
//! 3. [`anonymizer`]: Deterministic allowlist-based session anonymizer (`/dump [all|anon]`,
//!    `oms anonymize`) scrubbing paths, usernames, hostnames, emails, IPs, URLs, and credentials
//!    with stable salted pseudonyms.
//! 4. [`archive`]: Incremental SQLite FTS5 `transcripts.db` indexer and cross-project search
//!    engine with snippet highlighting, project/date filters, and private `0600` DB creation.
//! 5. [`service_host`]: Persistent PTY terminal service manifest and unit generator for Linux
//!    `systemd --user`, macOS `launchd` plists, and Windows `WinSW` XML (`oms service`,
//!    `--standalone`) with strict platform escaping.
//! 6. [`updater`]: SHA-256 verified GitHub Releases self-updater (`oms update`) with package-manager
//!    ownership detection (`brew`/`mise`/`nix`/`bun`/`npm`), per-hop
//!    [`oms_contracts::RedirectPolicy`] enforcement, and atomic binary replacement.
//! 7. [`skills`]: Confined [`skills::SkillRegistryManager`] (`oms skill`) managing local and
//!    verified skill bundles under `~/.oms/skills/` with frontmatter validation and SHA-256
//!    integrity verification.

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

pub mod anonymizer;
pub mod archive;
pub mod error;
pub mod export_html;
pub mod importers;
pub mod service_host;
pub mod skills;
pub mod types;
pub mod updater;

pub use anonymizer::{
    ANONYMIZED_REVIEW_NOTE, AnonymizeStats, AnonymizerConfig, DEFAULT_MAX_ANONYMIZE_BYTES,
    DumpCommand, DumpMode, PseudonymCategory, PseudonymStyle, SessionAnonymizer,
    TextAnonymizePolicy, parse_dump_command,
};
pub use archive::{
    ArchiveProjectSummary, ArchiveSearchHit, ArchiveSearchQuery, ArchiveStats,
    DEFAULT_SEARCH_LIMIT, IndexFileReport, IndexSessionReport, MAX_HIGHLIGHT_MARKER_BYTES,
    MAX_SEARCH_LIMIT, MAX_SEARCH_QUERY_BYTES, MAX_SEARCH_TERMS, TranscriptArchive,
};
pub use error::{
    MAX_ERROR_DIAGNOSTIC_BYTES, REDACTED_SECRET_PLACEHOLDER, SessionOpsError,
    redact_diagnostic_text,
};
pub use export_html::{
    DEFAULT_MAX_HTML_EXPORT_BYTES, ExportThemeMode, HtmlExportOptions, ThemeTokens,
    escape_html_attr, escape_html_text, escape_json_for_script_tag, export_session_to_html,
    validate_css_token_value, write_session_html_file,
};
pub use importers::{
    DEFAULT_MAX_IMPORT_BRANCHES, DEFAULT_MAX_IMPORT_BYTES, DEFAULT_MAX_IMPORT_LINE_BYTES,
    DEFAULT_MAX_IMPORT_LINES, DEFAULT_MAX_IMPORT_MESSAGES, DEFAULT_MAX_MESSAGE_CONTENT_BYTES,
    ImportLimits, ImportMetadataHint, detect_foreign_source, import_session_from_bytes,
    import_session_from_confined_root, import_session_from_path, import_session_from_str,
};
pub use service_host::{
    DEFAULT_RESTART_DELAY_SECONDS, DEFAULT_STOP_GRACE_SECONDS, GeneratedServiceUnit,
    MAX_SERVICE_ARGUMENTS, MAX_SERVICE_ENV_VARS, MAX_STOP_GRACE_SECONDS, ServiceAction,
    ServiceCliOptions, ServiceHostStatus, ServiceLifecycleCommands, ServiceManifest,
    ServiceRuntimeState, TargetServicePlatform, WINSW_PINNED_SHA256, WINSW_PINNED_VERSION,
    WindowsServiceAccount, generate_service_unit, launchd_lifecycle_commands,
    parse_service_cli_args, parse_systemd_exec_start, quote_systemd_word,
    quote_windows_command_arg, render_launchd_plist, render_systemd_unit, render_winsw_xml,
    verify_winsw_binary_sha256,
};
pub use skills::{
    InstallSkillOptions, InstalledSkillRecord, InstalledSkillSummary, MAX_FRONTMATTER_BYTES,
    MAX_FRONTMATTER_LIST_ITEMS, MAX_INSTALLED_SKILLS, MAX_SKILL_BUNDLE_DEPTH,
    MAX_SKILL_BUNDLE_FILES, MAX_SKILL_BUNDLE_TOTAL_BYTES, MAX_SKILL_DESCRIPTION_BYTES,
    MAX_SKILL_FILE_BYTES, ParsedSkillDocument, SKILL_ENTRYPOINT_FILENAME, SKILL_REGISTRY_FILENAME,
    SkillBundle, SkillCliAction, SkillFrontmatter, SkillInspection, SkillIntegrityStatus,
    SkillRegistryManager, SkillSource, compute_skill_bundle_digest, parse_skill_cli_args,
    parse_skill_markdown,
};
pub use types::{
    ForeignSource, ImportedBranch, ImportedBranchId, ImportedMessage, ImportedMessageId,
    ImportedSession, ImportedSessionId, MAX_IDENTIFIER_LEN, MAX_SERVICE_ID_LEN, MAX_SKILL_NAME_LEN,
    MessageContentBlock, MessageRole, SecretSalt, ServiceId, SkillName, SubagentTrace, TokenUsage,
};
pub use updater::{
    DEFAULT_GITHUB_REPO, DEFAULT_HOMEBREW_FORMULA, DEFAULT_MAX_BINARY_BYTES,
    DEFAULT_MAX_MANIFEST_BYTES, DEFAULT_MISE_TOOL, DEFAULT_NIX_STORE_DIR, DelegatedUpdateCommand,
    GITHUB_ASSET_ALLOWED_ORIGINS, InstallOwnership, MAX_REDIRECT_HOPS, OwnershipProbeContext,
    ReleaseCheckConfig, ReleaseEvaluation, ReleaseTransport, ReqwestReleaseTransport, SelfUpdater,
    TransportResponse, UpdateApplyReport, UpdateChannel, UpdateExecutionOutcome,
    VerifiedReleaseAsset, apply_verified_binary_update, canonical_https_origin, delegation_plan,
    detect_install_ownership, fetch_with_redirect_policy, github_asset_redirect_policy,
    parse_and_select_release_asset, validate_redirect_hop, verify_downloaded_binary,
};
