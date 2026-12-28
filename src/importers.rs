//! External coding-agent session importers (`@claude`, `@codex`, `@agy`).
//!
//! Parses bounded JSONL and JSON transcripts from Claude Code, `OpenAI` Codex, and Antigravity
//! into normalized [`ImportedSession`] records while preserving user, assistant, thinking, and
//! tool-call/result messages, timestamps, and conversation branch trees (`CS-37`).

mod antigravity;
mod claude;
mod codex;

use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File},
    io::Read,
    path::{Component, Path, PathBuf},
};

use oms_platform_fs_safe::{ConfinedRoot, FsSafeError};
use serde_json::Value;

use crate::{
    error::SessionOpsError,
    types::{
        ForeignSource, ImportedBranch, ImportedBranchId, ImportedMessage, ImportedMessageId,
        ImportedSession, ImportedSessionId,
    },
};

/// Default maximum input payload size accepted by an importer (32 MiB, `CS-37`).
pub const DEFAULT_MAX_IMPORT_BYTES: usize = 32 * 1024 * 1024;
/// Default maximum JSONL line count accepted by an importer (`CS-37`).
pub const DEFAULT_MAX_IMPORT_LINES: usize = 100_000;
/// Default maximum single JSONL line byte length (4 MiB, `CS-37`).
pub const DEFAULT_MAX_IMPORT_LINE_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum normalized message count per imported session (`CS-37`).
pub const DEFAULT_MAX_IMPORT_MESSAGES: usize = 50_000;
/// Default maximum reconstructed branch count per imported session (`CS-37`).
pub const DEFAULT_MAX_IMPORT_BRANCHES: usize = 1_024;
/// Default maximum text byte length retained in any single message block (1 MiB, `CS-37`).
pub const DEFAULT_MAX_MESSAGE_CONTENT_BYTES: usize = 1_024 * 1_024;

/// Explicit resource bounds enforced across all session importers (`CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportLimits {
    /// Maximum total input bytes read from memory or disk.
    pub max_input_bytes: usize,
    /// Maximum number of JSONL lines / JSON array items processed.
    pub max_lines: usize,
    /// Maximum byte length of any single JSONL line.
    pub max_line_bytes: usize,
    /// Maximum number of normalized messages emitted.
    pub max_messages: usize,
    /// Maximum number of distinct branches reconstructed.
    pub max_branches: usize,
    /// Maximum byte length of text inside any individual content block.
    pub max_content_bytes_per_message: usize,
}

impl Default for ImportLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_IMPORT_BYTES,
            max_lines: DEFAULT_MAX_IMPORT_LINES,
            max_line_bytes: DEFAULT_MAX_IMPORT_LINE_BYTES,
            max_messages: DEFAULT_MAX_IMPORT_MESSAGES,
            max_branches: DEFAULT_MAX_IMPORT_BRANCHES,
            max_content_bytes_per_message: DEFAULT_MAX_MESSAGE_CONTENT_BYTES,
        }
    }
}

/// Optional provenance metadata supplied when importing a transcript.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportMetadataHint {
    /// Fallback session identifier if the transcript contains none.
    pub fallback_session_id: Option<String>,
    /// Fallback working directory if the transcript contains none.
    pub fallback_cwd: Option<String>,
    /// Optional external title (for example from a sidecar file).
    pub sidecar_title: Option<String>,
    /// Fallback timestamp in epoch milliseconds when records omit timestamps.
    pub fallback_timestamp_ms: i64,
}

fn reject_oms_foreign_import() -> SessionOpsError {
    SessionOpsError::InvalidInput(
        "native OMS sessions cannot be imported via foreign transcript importers (expected @claude, @codex, or @agy)"
            .to_owned(),
    )
}

/// Reject native [`ForeignSource::Oms`] inputs on foreign-transcript importer entrypoints.
pub(crate) fn ensure_foreign_import_source(source: ForeignSource) -> Result<(), SessionOpsError> {
    if matches!(source, ForeignSource::Oms) {
        return Err(reject_oms_foreign_import());
    }
    Ok(())
}

/// Import an external session transcript from UTF-8 text (JSONL or JSON).
///
/// Rejects [`ForeignSource::Oms`] fail-closed because native OMS sessions are already stored in
/// OMS format rather than imported from a foreign transcript schema.
pub fn import_session_from_str(
    source: ForeignSource,
    input: &str,
    limits: &ImportLimits,
    hint: &ImportMetadataHint,
) -> Result<ImportedSession, SessionOpsError> {
    ensure_foreign_import_source(source)?;
    if input.len() > limits.max_input_bytes {
        return Err(SessionOpsError::LimitExceeded {
            resource: "import_input_bytes",
            observed: u64::try_from(input.len()).unwrap_or(u64::MAX),
            max: u64::try_from(limits.max_input_bytes).unwrap_or(u64::MAX),
        });
    }
    let records = parse_bounded_json_records(input, limits)?;
    if records.is_empty() {
        return Err(SessionOpsError::Parse(format!(
            "{} transcript contains no readable JSON records",
            source.display_name()
        )));
    }
    match source {
        ForeignSource::Claude => claude::parse_claude_records(&records, limits, hint),
        ForeignSource::Codex => codex::parse_codex_records(&records, limits, hint),
        ForeignSource::Antigravity => {
            antigravity::parse_antigravity_records(&records, limits, hint)
        }
        ForeignSource::Oms => Err(reject_oms_foreign_import()),
    }
}

/// Import an external session transcript from raw UTF-8 bytes.
pub fn import_session_from_bytes(
    source: ForeignSource,
    bytes: &[u8],
    limits: &ImportLimits,
    hint: &ImportMetadataHint,
) -> Result<ImportedSession, SessionOpsError> {
    ensure_foreign_import_source(source)?;
    if bytes.len() > limits.max_input_bytes {
        return Err(SessionOpsError::LimitExceeded {
            resource: "import_input_bytes",
            observed: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            max: u64::try_from(limits.max_input_bytes).unwrap_or(u64::MAX),
        });
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|err| SessionOpsError::Parse(format!("transcript is not valid UTF-8: {err}")))?;
    import_session_from_str(source, text, limits, hint)
}

/// Import a session transcript from a regular file on disk without following symlinks (`CS-34`).
pub fn import_session_from_path(
    source: ForeignSource,
    file_path: &Path,
    limits: &ImportLimits,
) -> Result<ImportedSession, SessionOpsError> {
    ensure_foreign_import_source(source)?;
    let (mut file, file_size) = open_regular_file_no_symlinks(file_path)?;
    let max_u64 = u64::try_from(limits.max_input_bytes).unwrap_or(u64::MAX);
    if file_size > max_u64 {
        return Err(SessionOpsError::LimitExceeded {
            resource: "import_input_bytes",
            observed: file_size,
            max: max_u64,
        });
    }

    let read_cap = max_u64.saturating_add(1);
    let mut buf = Vec::new();
    file.by_ref().take(read_cap).read_to_end(&mut buf)?;
    if buf.len() > limits.max_input_bytes {
        return Err(SessionOpsError::LimitExceeded {
            resource: "import_input_bytes",
            observed: u64::try_from(buf.len()).unwrap_or(u64::MAX),
            max: max_u64,
        });
    }

    let stem = file_path
        .file_stem()
        .and_then(|value| value.to_str())
        .map(str::to_owned);
    let hint = ImportMetadataHint {
        fallback_session_id: stem,
        fallback_cwd: None,
        sidecar_title: None,
        fallback_timestamp_ms: 0,
    };
    import_session_from_bytes(source, &buf, limits, &hint)
}

/// Open a regular file for reading without following symlinks at the target or its parent
/// directories, returning the open handle and its size via `fstat` (`CS-34`).
pub(crate) fn open_regular_file_no_symlinks(
    file_path: &Path,
) -> Result<(File, u64), SessionOpsError> {
    let file_name = file_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            SessionOpsError::InvalidInput(
                "transcript path must end with a valid UTF-8 file name".to_owned(),
            )
        })?;

    if file_path.is_relative() {
        if let Some(rel_slash) = clean_relative_slash_path(file_path) {
            let root = ConfinedRoot::open(Path::new(".")).map_err(map_confined_open_error)?;
            let file = root
                .open_file_readonly(&rel_slash)
                .map_err(map_confined_open_error)?;
            let size = file.metadata()?.len();
            return Ok((file, size));
        }
    }

    let parent = file_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    reject_symlink_ancestors(parent, false, "access transcript")?;

    let root = ConfinedRoot::open(parent).map_err(map_confined_open_error)?;
    let file = root
        .open_file_readonly(file_name)
        .map_err(map_confined_open_error)?;
    let size = file.metadata()?.len();
    Ok((file, size))
}

fn clean_relative_slash_path(path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let text = seg.to_str()?;
                if text.is_empty() {
                    return None;
                }
                parts.push(text);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Verify that `dir` and every ancestor directory above it are real directories and not symbolic
/// links (`CS-34`). When `allow_missing_tail` is `true`, stops once a not-yet-created suffix
/// component is encountered so callers can safely create missing subdirectories afterward.
pub(crate) fn reject_symlink_ancestors(
    dir: &Path,
    allow_missing_tail: bool,
    operation: &str,
) -> Result<(), SessionOpsError> {
    let mut acc = PathBuf::new();
    let mut depth_after_root: usize = 0;
    for component in dir.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                acc.push(component.as_os_str());
            }
            Component::CurDir => {
                if acc.as_os_str().is_empty() {
                    acc.push(".");
                }
            }
            Component::ParentDir => {
                acc.push("..");
                depth_after_root = depth_after_root.saturating_add(1);
                if !check_not_symlink_dir(&acc, depth_after_root, allow_missing_tail, operation)? {
                    return Ok(());
                }
            }
            Component::Normal(seg) => {
                acc.push(seg);
                depth_after_root = depth_after_root.saturating_add(1);
                if !check_not_symlink_dir(&acc, depth_after_root, allow_missing_tail, operation)? {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

fn check_not_symlink_dir(
    path: &Path,
    depth_after_root: usize,
    allow_missing_tail: bool,
    operation: &str,
) -> Result<bool, SessionOpsError> {
    // On macOS, `/var`, `/tmp`, and `/etc` are immutable OS symlinks to `/private/*`.
    #[cfg(target_os = "macos")]
    if depth_after_root == 1
        && (path == Path::new("/var") || path == Path::new("/tmp") || path == Path::new("/etc"))
    {
        return Ok(true);
    }
    let _ = depth_after_root;
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if allow_missing_tail && err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(false);
        }
        Err(err) => return Err(SessionOpsError::from(err)),
    };
    if meta.file_type().is_symlink() {
        return Err(SessionOpsError::SecurityPolicy(format!(
            "refusing to {operation} through a symbolic link ancestor directory"
        )));
    }
    if !meta.file_type().is_dir() {
        return Err(SessionOpsError::SecurityPolicy(format!(
            "refusing to {operation} through a non-directory ancestor path"
        )));
    }
    Ok(true)
}

fn map_confined_open_error(error: FsSafeError) -> SessionOpsError {
    match error {
        FsSafeError::SymlinkBlocked { .. } => SessionOpsError::SecurityPolicy(
            "refusing to access transcript through a symbolic link".to_owned(),
        ),
        FsSafeError::NotARegularFile { .. } | FsSafeError::NotADirectory { .. } => {
            SessionOpsError::InvalidInput(
                "transcript path must refer to a regular file inside a real directory".to_owned(),
            )
        }
        FsSafeError::Io { source, .. } => SessionOpsError::from(source),
        other => SessionOpsError::from(other),
    }
}

/// Import a session transcript strictly confined under `root` via [`ConfinedRoot`].
pub fn import_session_from_confined_root(
    source: ForeignSource,
    root: &ConfinedRoot,
    relative_path: &str,
    limits: &ImportLimits,
) -> Result<ImportedSession, SessionOpsError> {
    ensure_foreign_import_source(source)?;
    let read_result = root.read_file_bounded(relative_path, limits.max_input_bytes)?;
    if read_result.truncated {
        return Err(SessionOpsError::LimitExceeded {
            resource: "import_input_bytes",
            observed: u64::try_from(limits.max_input_bytes)
                .unwrap_or(u64::MAX)
                .saturating_add(1),
            max: u64::try_from(limits.max_input_bytes).unwrap_or(u64::MAX),
        });
    }
    let stem = Path::new(relative_path)
        .file_stem()
        .and_then(|value| value.to_str())
        .map(str::to_owned);
    let hint = ImportMetadataHint {
        fallback_session_id: stem,
        fallback_cwd: None,
        sidecar_title: None,
        fallback_timestamp_ms: 0,
    };
    import_session_from_bytes(source, &read_result.bytes, limits, &hint)
}

/// Best-effort detection of which external source produced a JSONL or JSON transcript snippet.
///
/// Looks at the first 64 records of the first 256 KiB.
pub fn detect_foreign_source(input: &str) -> Option<ForeignSource> {
    const PREVIEW_BYTES: usize = 256 * 1024;
    const PREVIEW_RECORDS: usize = 64;

    let slice = truncate_str_prefix(input, PREVIEW_BYTES);
    let records = parse_bounded_json_records(slice, &ImportLimits::default()).ok()?;
    for record in records.iter().take(PREVIEW_RECORDS) {
        let Some(obj) = record.value.as_object() else {
            continue;
        };
        let record_type = obj.get("type").and_then(Value::as_str).unwrap_or_default();
        if matches!(
            record_type,
            "session_meta" | "response_item" | "event_msg" | "turn_context" | "compacted"
        ) {
            return Some(ForeignSource::Codex);
        }
        if matches!(
            record_type,
            "USER_INPUT" | "PLANNER_RESPONSE" | "CHECKPOINT" | "ERROR_MESSAGE"
        ) || obj.contains_key("step_index")
        {
            return Some(ForeignSource::Antigravity);
        }
        if matches!(
            record_type,
            "user" | "assistant" | "custom-title" | "ai-title"
        ) && (obj.contains_key("uuid")
            || obj.contains_key("parentUuid")
            || obj.contains_key("message"))
        {
            return Some(ForeignSource::Claude);
        }
    }
    None
}

/// One parsed JSON object record alongside its 1-based source line or item ordinal.
pub(crate) struct IndexedRecord {
    pub(crate) line_number: usize,
    pub(crate) value: Value,
}

fn parse_bounded_json_records(
    input: &str,
    limits: &ImportLimits,
) -> Result<Vec<IndexedRecord>, SessionOpsError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    // 1. JSON array transcript document (single-line or pretty-printed).
    if trimmed.starts_with('[') {
        let parsed: Value = serde_json::from_str(trimmed).map_err(|err| {
            SessionOpsError::Parse(format!("invalid JSON array transcript: {err}"))
        })?;
        let Some(items) = parsed.as_array() else {
            return Err(SessionOpsError::Parse(
                "expected JSON array transcript".to_owned(),
            ));
        };
        if items.len() > limits.max_lines {
            return Err(SessionOpsError::LimitExceeded {
                resource: "import_records",
                observed: u64::try_from(items.len()).unwrap_or(u64::MAX),
                max: u64::try_from(limits.max_lines).unwrap_or(u64::MAX),
            });
        }
        let mut records = Vec::with_capacity(items.len());
        for (idx, item) in items.iter().enumerate() {
            let line_number = idx.saturating_add(1);
            if item.is_object() {
                records.push(IndexedRecord {
                    line_number,
                    value: item.clone(),
                });
            }
        }
        return Ok(records);
    }

    // 2. Single multi-line pretty-printed JSON object (including `{"entries": [...]}` wrapper).
    if trimmed.contains('\n') && trimmed.starts_with('{') {
        if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
            let mut records = Vec::new();
            push_parsed_json_object(parsed, 1, true, limits, &mut records)?;
            return Ok(records);
        }
    }

    // 3. Standard line-delimited JSONL stream.
    let mut records = Vec::new();
    let mut non_empty_lines: usize = 0;
    for (idx, raw_line) in input.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        non_empty_lines = non_empty_lines
            .checked_add(1)
            .ok_or(SessionOpsError::ArithmeticOverflow("import_line_count"))?;
        if non_empty_lines > limits.max_lines {
            return Err(SessionOpsError::LimitExceeded {
                resource: "import_lines",
                observed: u64::try_from(non_empty_lines).unwrap_or(u64::MAX),
                max: u64::try_from(limits.max_lines).unwrap_or(u64::MAX),
            });
        }
        if line.len() > limits.max_line_bytes {
            return Err(SessionOpsError::LimitExceeded {
                resource: "import_line_bytes",
                observed: u64::try_from(line.len()).unwrap_or(u64::MAX),
                max: u64::try_from(limits.max_line_bytes).unwrap_or(u64::MAX),
            });
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(line) {
            push_parsed_json_object(
                parsed,
                idx.saturating_add(1),
                non_empty_lines == 1,
                limits,
                &mut records,
            )?;
        }
    }

    // 4. Stream of multiple concatenated multi-line pretty-printed JSON objects.
    if records.is_empty() && trimmed.starts_with('{') {
        let mut object_ordinal: usize = 0;
        for parsed_result in serde_json::Deserializer::from_str(trimmed).into_iter::<Value>() {
            let Ok(parsed) = parsed_result else {
                break;
            };
            object_ordinal = object_ordinal
                .checked_add(1)
                .ok_or(SessionOpsError::ArithmeticOverflow("import_record_count"))?;
            if object_ordinal > limits.max_lines {
                return Err(SessionOpsError::LimitExceeded {
                    resource: "import_records",
                    observed: u64::try_from(object_ordinal).unwrap_or(u64::MAX),
                    max: u64::try_from(limits.max_lines).unwrap_or(u64::MAX),
                });
            }
            push_parsed_json_object(
                parsed,
                object_ordinal,
                object_ordinal == 1,
                limits,
                &mut records,
            )?;
        }
    }

    Ok(records)
}

fn push_parsed_json_object(
    parsed: Value,
    line_number: usize,
    allow_entries_wrapper: bool,
    limits: &ImportLimits,
    records: &mut Vec<IndexedRecord>,
) -> Result<(), SessionOpsError> {
    if allow_entries_wrapper && parsed.get("type").is_none() {
        if let Some(entries) = parsed.get("entries").and_then(Value::as_array) {
            for (sub_idx, item) in entries.iter().enumerate() {
                if sub_idx >= limits.max_lines {
                    return Err(SessionOpsError::LimitExceeded {
                        resource: "import_records",
                        observed: u64::try_from(sub_idx.saturating_add(1)).unwrap_or(u64::MAX),
                        max: u64::try_from(limits.max_lines).unwrap_or(u64::MAX),
                    });
                }
                if item.is_object() {
                    records.push(IndexedRecord {
                        line_number: sub_idx.saturating_add(1),
                        value: item.clone(),
                    });
                }
            }
            return Ok(());
        }
    }
    if parsed.is_object() {
        records.push(IndexedRecord {
            line_number,
            value: parsed,
        });
    }
    Ok(())
}

/// Enforce the per-message content byte limit (`CS-37`).
pub(crate) fn enforce_content_bound(
    text: &str,
    limits: &ImportLimits,
) -> Result<String, SessionOpsError> {
    if text.len() > limits.max_content_bytes_per_message {
        return Err(SessionOpsError::LimitExceeded {
            resource: "import_message_content_bytes",
            observed: u64::try_from(text.len()).unwrap_or(u64::MAX),
            max: u64::try_from(limits.max_content_bytes_per_message).unwrap_or(u64::MAX),
        });
    }
    Ok(text.to_owned())
}

/// Sanitize an arbitrary external ID string into a valid [`ImportedSessionId`].
pub(crate) fn sanitize_session_id(
    raw: Option<&str>,
    fallback_prefix: &str,
) -> Result<ImportedSessionId, SessionOpsError> {
    if let Some(candidate) = raw {
        let mut cleaned = String::new();
        for ch in candidate.trim().chars() {
            if ch.is_control() || matches!(ch, '/' | '\\') {
                continue;
            }
            if cleaned.len().saturating_add(ch.len_utf8()) > 128 {
                break;
            }
            cleaned.push(ch);
        }
        let cleaned = cleaned.replace("..", "_").trim().to_owned();
        if let Ok(valid) = ImportedSessionId::new(cleaned) {
            return Ok(valid);
        }
    }
    ImportedSessionId::new(format!("{fallback_prefix}-session"))
}

/// Construct a valid [`ImportedBranchId`] from a sanitized branch label.
pub(crate) fn make_branch_id(label: &str) -> Result<ImportedBranchId, SessionOpsError> {
    let mut cleaned = String::new();
    for ch in label.trim().chars() {
        if ch.is_control() || matches!(ch, '/' | '\\') {
            continue;
        }
        if cleaned.len().saturating_add(ch.len_utf8()) > 96 {
            break;
        }
        cleaned.push(ch);
    }
    let cleaned = cleaned.replace("..", "_").trim().to_owned();
    let normalized = if cleaned.is_empty() || cleaned == "." {
        "main".to_owned()
    } else {
        cleaned
    };
    ImportedBranchId::new(normalized)
}

/// Reconstruct branch summaries from messages carrying `parent_id` links and initial branch labels.
pub(crate) fn assign_and_summarize_branches(
    messages: &mut [ImportedMessage],
    limits: &ImportLimits,
) -> Result<(Vec<ImportedBranch>, ImportedBranchId), SessionOpsError> {
    let main_branch = ImportedBranchId::new("main")?;
    if messages.is_empty() {
        let summary = ImportedBranch {
            id: main_branch.clone(),
            name: "main".to_owned(),
            fork_from_message_id: None,
            head_message_id: None,
            message_count: 0,
        };
        return Ok((vec![summary], main_branch));
    }

    let mut children_per_parent: HashMap<Option<ImportedMessageId>, usize> = HashMap::new();
    let mut branch_by_msg: HashMap<ImportedMessageId, ImportedBranchId> = HashMap::new();
    let mut fork_origin: BTreeMap<ImportedBranchId, Option<ImportedMessageId>> = BTreeMap::new();
    let mut branch_order: Vec<ImportedBranchId> = Vec::new();
    let mut next_fork_ordinal: usize = 1;

    fork_origin.insert(main_branch.clone(), None);
    branch_order.push(main_branch.clone());

    for message in messages.iter_mut() {
        let preset_is_custom = message.branch_id.as_str() != "main";
        let resolved_branch = if preset_is_custom {
            let custom_id = message.branch_id.clone();
            if !fork_origin.contains_key(&custom_id) {
                if fork_origin.len() >= limits.max_branches {
                    return Err(SessionOpsError::LimitExceeded {
                        resource: "import_branches",
                        observed: u64::try_from(fork_origin.len().saturating_add(1))
                            .unwrap_or(u64::MAX),
                        max: u64::try_from(limits.max_branches).unwrap_or(u64::MAX),
                    });
                }
                fork_origin.insert(custom_id.clone(), message.parent_id.clone());
                branch_order.push(custom_id.clone());
            }
            custom_id
        } else {
            let parent_key = message.parent_id.clone();
            let sibling_count = children_per_parent.entry(parent_key.clone()).or_insert(0);
            *sibling_count = sibling_count.saturating_add(1);
            if *sibling_count == 1 {
                parent_key
                    .as_ref()
                    .and_then(|parent| branch_by_msg.get(parent).cloned())
                    .unwrap_or_else(|| main_branch.clone())
            } else {
                let branch_id = ImportedBranchId::new(format!("branch-{next_fork_ordinal}"))?;
                next_fork_ordinal = next_fork_ordinal
                    .checked_add(1)
                    .ok_or(SessionOpsError::ArithmeticOverflow("branch_ordinal"))?;
                if fork_origin.len() >= limits.max_branches {
                    return Err(SessionOpsError::LimitExceeded {
                        resource: "import_branches",
                        observed: u64::try_from(fork_origin.len().saturating_add(1))
                            .unwrap_or(u64::MAX),
                        max: u64::try_from(limits.max_branches).unwrap_or(u64::MAX),
                    });
                }
                fork_origin.insert(branch_id.clone(), parent_key);
                branch_order.push(branch_id.clone());
                branch_id
            }
        };

        message.branch_id = resolved_branch.clone();
        branch_by_msg.insert(message.id.clone(), resolved_branch);
    }

    let mut counts: HashMap<ImportedBranchId, usize> = HashMap::new();
    let mut heads: HashMap<ImportedBranchId, ImportedMessageId> = HashMap::new();
    for message in messages.iter() {
        let entry = counts.entry(message.branch_id.clone()).or_insert(0);
        *entry = entry.saturating_add(1);
        heads.insert(message.branch_id.clone(), message.id.clone());
    }

    let active_branch = messages
        .last()
        .map_or(main_branch, |last| last.branch_id.clone());

    let mut branches = Vec::with_capacity(branch_order.len());
    for branch_id in branch_order {
        let count = counts.get(&branch_id).copied().unwrap_or(0);
        if count == 0 && branch_id.as_str() != "main" {
            continue;
        }
        let fork_from = fork_origin.get(&branch_id).cloned().flatten();
        let head = heads.get(&branch_id).cloned();
        let name = branch_id.as_str().to_owned();
        branches.push(ImportedBranch {
            id: branch_id,
            name,
            fork_from_message_id: fork_from,
            head_message_id: head,
            message_count: count,
        });
    }

    Ok((branches, active_branch))
}

/// Extract a string field from a JSON object.
pub(crate) fn json_str<'a>(obj: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|val| !val.is_empty())
}

/// Extract a non-negative `u64` field from a JSON object (defaulting to `0`).
pub(crate) fn json_u64(obj: &serde_json::Map<String, Value>, key: &str) -> u64 {
    obj.get(key)
        .and_then(|value| {
            value
                .as_u64()
                .or_else(|| value.as_i64().and_then(|num| u64::try_from(num).ok()))
        })
        .unwrap_or(0)
}

/// Parse an ISO-8601 timestamp string or epoch seconds/milliseconds JSON value into Unix epoch ms.
pub(crate) fn parse_timestamp_ms(value: Option<&Value>, fallback_ms: i64) -> i64 {
    let Some(raw) = value else {
        return fallback_ms;
    };
    if let Some(num) = raw.as_i64() {
        return normalize_epoch_ms(num);
    }
    if let Some(num) = raw.as_f64() {
        if num.is_finite() && (0.0..=9_007_199_254_740_991.0).contains(&num) {
            if let Ok(whole) = format!("{:.0}", num.trunc()).parse::<i64>() {
                return normalize_epoch_ms(whole);
            }
        }
    }
    if let Some(text) = raw.as_str() {
        if let Ok(num) = text.trim().parse::<i64>() {
            return normalize_epoch_ms(num);
        }
        if let Some(parsed) = parse_iso8601_utc_ms(text.trim()) {
            return parsed;
        }
    }
    fallback_ms
}

fn normalize_epoch_ms(raw: i64) -> i64 {
    if raw > 0 && raw < 10_000_000_000 {
        raw.saturating_mul(1_000)
    } else {
        raw
    }
}

/// Parse an RFC-3339 / ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SS[.fff][Z|±HH:MM]`) into Unix ms.
pub(crate) fn parse_iso8601_utc_ms(input: &str) -> Option<i64> {
    let bytes = input.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    let year: i64 = parse_ascii_digits(input.get(0..4)?)?;
    if bytes.get(4) != Some(&b'-') {
        return None;
    }
    let month: i64 = parse_ascii_digits(input.get(5..7)?)?;
    if bytes.get(7) != Some(&b'-') {
        return None;
    }
    let day: i64 = parse_ascii_digits(input.get(8..10)?)?;
    let sep = *bytes.get(10)?;
    if !matches!(sep, b'T' | b't' | b' ') {
        return None;
    }
    let hour: i64 = parse_ascii_digits(input.get(11..13)?)?;
    if bytes.get(13) != Some(&b':') {
        return None;
    }
    let minute: i64 = parse_ascii_digits(input.get(14..16)?)?;
    if bytes.get(16) != Some(&b':') {
        return None;
    }
    let second: i64 = parse_ascii_digits(input.get(17..19)?)?;

    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let clamped_sec = second.min(59);

    let mut rest = input.get(19..)?;
    let mut millis: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if frac_len == 0 {
            return None;
        }
        let (frac_str, tail) = after_dot.split_at_checked(frac_len)?;
        let mut scaled: i64 = 0;
        for (pos, digit) in frac_str.bytes().take(3).enumerate() {
            let weight: i64 = match pos {
                0 => 100,
                1 => 10,
                _ => 1,
            };
            scaled =
                scaled.checked_add(i64::from(digit.saturating_sub(b'0')).checked_mul(weight)?)?;
        }
        millis = scaled;
        rest = tail;
    }

    let offset_seconds: i64 = if rest.is_empty() || rest == "Z" || rest == "z" {
        0
    } else {
        let sign: i64 = if let Some(after_sign) = rest.strip_prefix('+') {
            rest = after_sign;
            1
        } else {
            let after_sign = rest.strip_prefix('-')?;
            rest = after_sign;
            -1
        };
        let (tz_hour_str, tz_min_str) = if rest.len() == 5 && rest.as_bytes().get(2) == Some(&b':')
        {
            (rest.get(0..2)?, rest.get(3..5)?)
        } else if rest.len() == 4 {
            (rest.get(0..2)?, rest.get(2..4)?)
        } else {
            return None;
        };
        let tz_hour: i64 = parse_ascii_digits(tz_hour_str)?;
        let tz_min: i64 = parse_ascii_digits(tz_min_str)?;
        if !(0..=23).contains(&tz_hour) || !(0..=59).contains(&tz_min) {
            return None;
        }
        let mag = tz_hour
            .checked_mul(3_600)?
            .checked_add(tz_min.checked_mul(60)?)?;
        sign.checked_mul(mag)?
    };

    let days = days_from_civil(year, month, day)?;
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(clamped_sec)?
        .checked_sub(offset_seconds)?;
    total_secs.checked_mul(1_000)?.checked_add(millis)
}

fn parse_ascii_digits(slice: &str) -> Option<i64> {
    if slice.is_empty() || !slice.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    slice.parse::<i64>().ok()
}

fn is_leap_year(year: i64) -> bool {
    (year.rem_euclid(4) == 0 && year.rem_euclid(100) != 0) || year.rem_euclid(400) == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    let adj_year = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = adj_year.div_euclid(400);
    let yoe = adj_year.rem_euclid(400);
    let month_adj = if month > 2 {
        month.checked_sub(3)?
    } else {
        month.checked_add(9)?
    };
    let doy = month_adj
        .checked_mul(153)?
        .checked_add(2)?
        .div_euclid(5)
        .checked_add(day)?
        .checked_sub(1)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe.div_euclid(4))?
        .checked_sub(yoe.div_euclid(100))?
        .checked_add(doy)?;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

fn truncate_str_prefix(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.split_at_checked(end).map_or("", |(head, _)| head)
}
