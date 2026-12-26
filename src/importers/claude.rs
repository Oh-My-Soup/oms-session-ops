//! Claude Code (`@claude`) JSONL / JSON session parser.

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};

use crate::{
    error::SessionOpsError,
    importers::{
        ImportLimits, ImportMetadataHint, IndexedRecord, assign_and_summarize_branches,
        enforce_content_bound, json_str, json_u64, parse_timestamp_ms, sanitize_session_id,
    },
    types::{
        ForeignSource, ImportedBranchId, ImportedMessage, ImportedMessageId, ImportedSession,
        MessageContentBlock, MessageRole, TokenUsage,
    },
};

/// Harness XML-like wrapper tags Claude Code injects into user turns.
const CLAUDE_HARNESS_TAGS: &[&str] = &[
    "system-reminder",
    "command-name",
    "command-message",
    "command-args",
    "local-command-stdout",
    "local-command-stderr",
    "local-command-caveat",
    "task-notification",
    "user-prompt-submit-hook",
    "ide_opened_file",
    "ide_selection",
];

pub(crate) fn parse_claude_records(
    records: &[IndexedRecord],
    limits: &ImportLimits,
    hint: &ImportMetadataHint,
) -> Result<ImportedSession, SessionOpsError> {
    let mut source_parents: HashMap<String, Option<String>> = HashMap::new();
    let mut source_cwd: Option<String> = None;
    let mut session_id_raw: Option<String> = None;
    let mut custom_title: Option<String> = None;
    let mut ai_title: Option<String> = None;
    let mut forked_from: Option<String> = None;

    for record in records {
        let Some(obj) = record.value.as_object() else {
            continue;
        };
        if let Some(uuid) = json_str(obj, "uuid") {
            let parent = json_str(obj, "parentUuid").map(str::to_owned);
            source_parents.insert(uuid.to_owned(), parent);
        }
        if source_cwd.is_none() {
            source_cwd = json_str(obj, "cwd").map(str::to_owned);
        }
        if session_id_raw.is_none() {
            session_id_raw = json_str(obj, "sessionId")
                .or_else(|| json_str(obj, "session_id"))
                .map(str::to_owned);
        }
        if forked_from.is_none() {
            forked_from = json_str(obj, "forkedFrom").map(str::to_owned);
        }
        match json_str(obj, "type") {
            Some("custom-title") => {
                if let Some(title) = json_str(obj, "customTitle") {
                    custom_title = Some(clean_single_line(title));
                }
            }
            Some("ai-title") => {
                if let Some(title) = json_str(obj, "aiTitle") {
                    ai_title = Some(clean_single_line(title));
                }
            }
            _ => {}
        }
    }

    let main_branch = ImportedBranchId::new("main")?;
    let mut source_tails: HashMap<String, ImportedMessageId> = HashMap::new();
    let mut tool_names: HashMap<String, String> = HashMap::new();
    let mut used_ids: HashSet<String> = HashSet::new();
    let mut messages: Vec<ImportedMessage> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut active_model: Option<String> = None;
    let mut synthetic_counter: usize = 0;

    for record in records {
        let Some(obj) = record.value.as_object() else {
            continue;
        };
        let record_type = json_str(obj, "type").unwrap_or_default();
        if (record_type != "user" && record_type != "assistant")
            || obj.get("isSidechain").and_then(Value::as_bool) == Some(true)
        {
            continue;
        }
        let is_meta = obj.get("isMeta").and_then(Value::as_bool) == Some(true);
        if is_meta && record_type != "user" {
            continue;
        }
        let Some(message_obj) = obj.get("message").and_then(Value::as_object) else {
            continue;
        };

        let timestamp_ms = parse_timestamp_ms(obj.get("timestamp"), hint.fallback_timestamp_ms);
        let source_uuid = json_str(obj, "uuid")
            .map_or_else(|| format!("line-{}", record.line_number), str::to_owned);
        let mut parent_id =
            resolve_claude_parent(json_str(obj, "parentUuid"), &source_tails, &source_parents);

        if record_type == "assistant" {
            let model_name = json_str(message_obj, "model").map(str::to_owned);
            if let Some(ref model_val) = model_name {
                if model_val != "<synthetic>" {
                    active_model = Some(model_val.clone());
                }
            }
            let blocks =
                extract_assistant_blocks(message_obj.get("content"), &mut tool_names, limits)?;
            let error_message = json_str(obj, "error").map(str::to_owned);
            if blocks.is_empty() && error_message.is_none() {
                continue;
            }
            let stop_reason = if obj.get("isApiErrorMessage").and_then(Value::as_bool) == Some(true)
            {
                "error".to_owned()
            } else {
                normalize_claude_stop_reason(message_obj.get("stop_reason").and_then(Value::as_str))
            };
            let usage = parse_claude_usage(message_obj.get("usage"))?;
            synthetic_counter =
                synthetic_counter
                    .checked_add(1)
                    .ok_or(SessionOpsError::ArithmeticOverflow(
                        "claude_message_ordinal",
                    ))?;
            let msg_id = unique_message_id(
                &format!("claude-{source_uuid}-msg-{synthetic_counter}"),
                &mut used_ids,
            )?;

            push_bounded_message(
                &mut messages,
                ImportedMessage {
                    id: msg_id.clone(),
                    parent_id: parent_id.clone(),
                    branch_id: main_branch.clone(),
                    role: MessageRole::Assistant,
                    timestamp_ms,
                    model: model_name.or_else(|| active_model.clone()),
                    stop_reason: Some(stop_reason),
                    blocks,
                    usage,
                    is_meta: false,
                    error_message,
                },
                limits,
            )?;
            parent_id = Some(msg_id);
        } else {
            let emitted = extract_claude_user_messages(
                message_obj.get("content"),
                is_meta,
                timestamp_ms,
                &tool_names,
                limits,
                &mut warnings,
            )?;
            for item in emitted {
                // Fold bash stdout/stderr directly into the preceding bash input message when paired.
                if item.role == MessageRole::BashExecution && item.is_bash_output {
                    if let Some(prev) = messages.last_mut() {
                        if prev.role == MessageRole::BashExecution
                            && parent_id.as_ref() == Some(&prev.id)
                        {
                            prev.blocks.extend(item.blocks);
                            continue;
                        }
                    }
                }
                synthetic_counter =
                    synthetic_counter
                        .checked_add(1)
                        .ok_or(SessionOpsError::ArithmeticOverflow(
                            "claude_message_ordinal",
                        ))?;
                let msg_id = unique_message_id(
                    &format!("claude-{source_uuid}-{}-{synthetic_counter}", item.suffix),
                    &mut used_ids,
                )?;
                push_bounded_message(
                    &mut messages,
                    ImportedMessage {
                        id: msg_id.clone(),
                        parent_id: parent_id.clone(),
                        branch_id: main_branch.clone(),
                        role: item.role,
                        timestamp_ms,
                        model: None,
                        stop_reason: None,
                        blocks: item.blocks,
                        usage: None,
                        is_meta: item.is_meta,
                        error_message: None,
                    },
                    limits,
                )?;
                parent_id = Some(msg_id);
            }
        }

        if let Some(tail) = parent_id {
            source_tails.insert(source_uuid, tail);
        }
    }

    let (branches, active_branch_id) = assign_and_summarize_branches(&mut messages, limits)?;
    let (created_at_ms, modified_at_ms) =
        compute_time_bounds(&messages, hint.fallback_timestamp_ms);
    let session_id = sanitize_session_id(
        session_id_raw
            .as_deref()
            .or(hint.fallback_session_id.as_deref()),
        "claude",
    )?;
    let title = hint.sidecar_title.clone().or(custom_title).or(ai_title);

    Ok(ImportedSession {
        id: session_id,
        source: ForeignSource::Claude,
        title,
        cwd: source_cwd.or_else(|| hint.fallback_cwd.clone()),
        created_at_ms,
        modified_at_ms,
        forked_from,
        messages,
        branches,
        active_branch_id,
        subagent_traces: Vec::new(),
        warnings,
    })
}

struct EmittedUserTurn {
    role: MessageRole,
    blocks: Vec<MessageContentBlock>,
    is_meta: bool,
    is_bash_output: bool,
    suffix: &'static str,
}

fn extract_claude_user_messages(
    raw_content: Option<&Value>,
    is_meta: bool,
    _timestamp_ms: i64,
    tool_names: &HashMap<String, String>,
    limits: &ImportLimits,
    warnings: &mut Vec<String>,
) -> Result<Vec<EmittedUserTurn>, SessionOpsError> {
    let Some(content) = raw_content else {
        return Ok(Vec::new());
    };

    if let Some(text) = content.as_str() {
        if text.is_empty() {
            return Ok(Vec::new());
        }
        let bounded = enforce_content_bound(text, limits)?;
        if is_meta {
            return Ok(vec![EmittedUserTurn {
                role: MessageRole::System,
                blocks: vec![MessageContentBlock::Text { text: bounded }],
                is_meta: true,
                is_bash_output: false,
                suffix: "meta",
            }]);
        }
        if let Some(bash_turn) = parse_claude_bash_turn(&bounded) {
            return Ok(vec![bash_turn]);
        }
        if let Some(shown) = filter_claude_user_text(&bounded) {
            return Ok(vec![EmittedUserTurn {
                role: MessageRole::User,
                blocks: vec![MessageContentBlock::Text { text: shown }],
                is_meta: false,
                is_bash_output: false,
                suffix: "user",
            }]);
        }
        return Ok(vec![EmittedUserTurn {
            role: MessageRole::System,
            blocks: vec![MessageContentBlock::Text { text: bounded }],
            is_meta: true,
            is_bash_output: false,
            suffix: "context",
        }]);
    }

    let Some(array) = content.as_array() else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    let mut pending_blocks = Vec::new();
    let mut pending_meta = is_meta;

    for block in array {
        let Some(block_obj) = block.as_object() else {
            continue;
        };
        let block_type = json_str(block_obj, "type").unwrap_or_default();
        match block_type {
            "text" => {
                if let Some(text) = block_obj.get("text").and_then(Value::as_str) {
                    let bounded = enforce_content_bound(text, limits)?;
                    if !is_meta {
                        if let Some(bash_turn) = parse_claude_bash_turn(&bounded) {
                            flush_pending_user_blocks(&mut pending_blocks, pending_meta, &mut out);
                            out.push(bash_turn);
                            continue;
                        }
                    }
                    let (block_meta, final_text) = if is_meta {
                        (true, bounded)
                    } else if let Some(shown) = filter_claude_user_text(&bounded) {
                        (false, shown)
                    } else {
                        (true, bounded)
                    };
                    if !pending_blocks.is_empty() && pending_meta != block_meta {
                        flush_pending_user_blocks(&mut pending_blocks, pending_meta, &mut out);
                    }
                    pending_meta = block_meta;
                    pending_blocks.push(MessageContentBlock::Text { text: final_text });
                }
            }
            "image" => {
                if let Some(attachment) = parse_claude_image(block_obj) {
                    pending_blocks.push(attachment);
                }
            }
            "tool_result" => {
                flush_pending_user_blocks(&mut pending_blocks, pending_meta, &mut out);
                let Some(call_id) = json_str(block_obj, "tool_use_id") else {
                    warnings.push("skipped Claude tool_result without tool_use_id".to_owned());
                    continue;
                };
                let tool_name = tool_names
                    .get(call_id)
                    .cloned()
                    .unwrap_or_else(|| "unknown".to_owned());
                let output = extract_tool_result_text(block_obj.get("content"), limits)?;
                let is_error = block_obj.get("is_error").and_then(Value::as_bool) == Some(true);
                out.push(EmittedUserTurn {
                    role: MessageRole::ToolResult,
                    blocks: vec![MessageContentBlock::ToolResult {
                        call_id: call_id.to_owned(),
                        tool_name,
                        output,
                        is_error,
                    }],
                    is_meta: false,
                    is_bash_output: false,
                    suffix: "tool",
                });
            }
            _ => {}
        }
    }

    flush_pending_user_blocks(&mut pending_blocks, pending_meta, &mut out);
    Ok(out)
}

fn flush_pending_user_blocks(
    pending_blocks: &mut Vec<MessageContentBlock>,
    is_meta: bool,
    out: &mut Vec<EmittedUserTurn>,
) {
    if pending_blocks.is_empty() {
        return;
    }
    let blocks = std::mem::take(pending_blocks);
    out.push(EmittedUserTurn {
        role: if is_meta {
            MessageRole::System
        } else {
            MessageRole::User
        },
        blocks,
        is_meta,
        is_bash_output: false,
        suffix: if is_meta { "context" } else { "user" },
    });
}

fn extract_assistant_blocks(
    raw_content: Option<&Value>,
    tool_names: &mut HashMap<String, String>,
    limits: &ImportLimits,
) -> Result<Vec<MessageContentBlock>, SessionOpsError> {
    let Some(array) = raw_content.and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut blocks = Vec::new();
    for item in array {
        let Some(obj) = item.as_object() else {
            continue;
        };
        match json_str(obj, "type").unwrap_or_default() {
            "text" => {
                if let Some(text) = obj.get("text").and_then(Value::as_str) {
                    let bounded = enforce_content_bound(text, limits)?;
                    blocks.push(MessageContentBlock::Text { text: bounded });
                }
            }
            "thinking" => {
                if let Some(thinking) = obj.get("thinking").and_then(Value::as_str) {
                    let bounded = enforce_content_bound(thinking, limits)?;
                    blocks.push(MessageContentBlock::Thinking { thinking: bounded });
                }
            }
            "tool_use" => {
                let (Some(call_id), Some(name)) = (json_str(obj, "id"), json_str(obj, "name"))
                else {
                    continue;
                };
                tool_names.insert(call_id.to_owned(), name.to_owned());
                let arguments = obj
                    .get("input")
                    .cloned()
                    .unwrap_or_else(|| Value::Object(Map::new()));
                blocks.push(MessageContentBlock::ToolUse {
                    call_id: call_id.to_owned(),
                    name: name.to_owned(),
                    arguments,
                });
            }
            _ => {}
        }
    }
    Ok(blocks)
}

fn extract_tool_result_text(
    value: Option<&Value>,
    limits: &ImportLimits,
) -> Result<String, SessionOpsError> {
    let Some(content) = value else {
        return Ok(String::new());
    };
    if let Some(text) = content.as_str() {
        return enforce_content_bound(text, limits);
    }
    if let Some(array) = content.as_array() {
        let mut parts = Vec::new();
        let mut total_bytes: usize = 0;
        for item in array {
            if let Some(text) = item
                .as_object()
                .and_then(|obj| obj.get("text"))
                .and_then(Value::as_str)
            {
                total_bytes = total_bytes.saturating_add(text.len());
                if total_bytes > limits.max_content_bytes_per_message {
                    return Err(SessionOpsError::LimitExceeded {
                        resource: "import_message_content_bytes",
                        observed: u64::try_from(total_bytes).unwrap_or(u64::MAX),
                        max: u64::try_from(limits.max_content_bytes_per_message)
                            .unwrap_or(u64::MAX),
                    });
                }
                parts.push(text);
            }
        }
        return Ok(parts.join("\n"));
    }
    Ok(String::new())
}

fn parse_claude_image(obj: &Map<String, Value>) -> Option<MessageContentBlock> {
    let source = obj.get("source")?.as_object()?;
    let mime_type = json_str(source, "media_type")?;
    let data = json_str(source, "data")?;
    Some(MessageContentBlock::Attachment {
        mime_type: mime_type.to_owned(),
        description: None,
        byte_len: data.len(),
    })
}

fn parse_claude_bash_turn(text: &str) -> Option<EmittedUserTurn> {
    let trimmed = text.trim();
    if let Some(inner) = strip_xml_tag(trimmed, "bash-input") {
        return Some(EmittedUserTurn {
            role: MessageRole::BashExecution,
            blocks: vec![MessageContentBlock::Text {
                text: format!("$ {inner}"),
            }],
            is_meta: false,
            is_bash_output: false,
            suffix: "bash",
        });
    }
    if let Some(stdout) = extract_xml_tag_body(trimmed, "bash-stdout") {
        let stderr = extract_xml_tag_body(trimmed, "bash-stderr").unwrap_or_default();
        let combined = if !stdout.is_empty() && !stderr.is_empty() {
            format!("{stdout}\n{stderr}")
        } else if !stdout.is_empty() {
            stdout.to_owned()
        } else {
            stderr.to_owned()
        };
        return Some(EmittedUserTurn {
            role: MessageRole::BashExecution,
            blocks: vec![MessageContentBlock::Text { text: combined }],
            is_meta: false,
            is_bash_output: true,
            suffix: "bash-out",
        });
    }
    if let Some(stderr) = strip_xml_tag(trimmed, "bash-stderr") {
        return Some(EmittedUserTurn {
            role: MessageRole::BashExecution,
            blocks: vec![MessageContentBlock::Text {
                text: stderr.to_owned(),
            }],
            is_meta: false,
            is_bash_output: true,
            suffix: "bash-err",
        });
    }
    None
}

fn filter_claude_user_text(text: &str) -> Option<String> {
    if !is_pure_harness_text(text) {
        return Some(text.to_owned());
    }
    let command_name = extract_xml_tag_body(text, "command-name")?.trim();
    let command_args = extract_xml_tag_body(text, "command-args")?.trim();
    if command_name.is_empty() || command_args.is_empty() {
        return None;
    }
    if command_name.starts_with('/') {
        Some(format!("{command_name} {command_args}"))
    } else {
        Some(format!("/{command_name} {command_args}"))
    }
}

fn is_pure_harness_text(text: &str) -> bool {
    let mut rest = text.trim();
    if rest.is_empty() {
        return false;
    }
    while !rest.is_empty() {
        let Some(after_open) = rest.strip_prefix('<') else {
            return false;
        };
        let Some(close_bracket) = after_open.find('>') else {
            return false;
        };
        let Some((tag, after_tag)) = after_open.split_at_checked(close_bracket) else {
            return false;
        };
        if !CLAUDE_HARNESS_TAGS.contains(&tag) {
            return false;
        }
        let close_tag = format!("</{tag}>");
        let Some(after_open_gt) = after_tag.strip_prefix('>') else {
            return false;
        };
        let Some(end_pos) = after_open_gt.find(&close_tag) else {
            return false;
        };
        let after_end = end_pos.saturating_add(close_tag.len());
        let Some((_, tail)) = after_open_gt.split_at_checked(after_end) else {
            return false;
        };
        rest = tail.trim_start();
    }
    true
}

fn strip_xml_tag<'a>(trimmed: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    trimmed.strip_prefix(&open)?.strip_suffix(&close)
}

fn extract_xml_tag_body<'a>(text: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)?;
    let body_offset = start.checked_add(open.len())?;
    let (_, after_open) = text.split_at_checked(body_offset)?;
    let end = after_open.find(&close)?;
    let (body, _) = after_open.split_at_checked(end)?;
    Some(body)
}

fn parse_claude_usage(value: Option<&Value>) -> Result<Option<TokenUsage>, SessionOpsError> {
    let Some(obj) = value.and_then(Value::as_object) else {
        return Ok(None);
    };
    let input = json_u64(obj, "input_tokens");
    let output = json_u64(obj, "output_tokens");
    let cache_read = json_u64(obj, "cache_read_input_tokens");
    let cache_write = json_u64(obj, "cache_creation_input_tokens");
    if input == 0 && output == 0 && cache_read == 0 && cache_write == 0 {
        return Ok(None);
    }
    Ok(Some(TokenUsage::checked_new(
        input,
        output,
        cache_read,
        cache_write,
    )?))
}

fn normalize_claude_stop_reason(raw: Option<&str>) -> String {
    match raw {
        Some("tool_use") => "tool_use".to_owned(),
        Some("max_tokens") => "length".to_owned(),
        Some("end_turn" | "stop_sequence" | "pause_turn") | None => "stop".to_owned(),
        Some(_) => "error".to_owned(),
    }
}

fn resolve_claude_parent(
    parent_uuid: Option<&str>,
    source_tails: &HashMap<String, ImportedMessageId>,
    source_parents: &HashMap<String, Option<String>>,
) -> Option<ImportedMessageId> {
    let mut visited = HashSet::new();
    let mut cursor = parent_uuid.map(str::to_owned);
    while let Some(current) = cursor {
        if !visited.insert(current.clone()) {
            break;
        }
        if let Some(retained) = source_tails.get(&current) {
            return Some(retained.clone());
        }
        cursor = source_parents.get(&current).cloned().flatten();
    }
    None
}

fn unique_message_id(
    base: &str,
    used: &mut HashSet<String>,
) -> Result<ImportedMessageId, SessionOpsError> {
    let mut cleaned = String::new();
    for ch in base.trim().chars() {
        if ch.is_control() {
            continue;
        }
        if cleaned.len().saturating_add(ch.len_utf8()) > 200 {
            break;
        }
        cleaned.push(ch);
    }
    let stem = cleaned.trim();
    let stem = if stem.is_empty() { "claude-msg" } else { stem };
    let mut candidate = stem.to_owned();
    let mut suffix: usize = 2;
    while !used.insert(candidate.clone()) {
        candidate = format!("{stem}-{suffix}");
        suffix = suffix
            .checked_add(1)
            .ok_or(SessionOpsError::ArithmeticOverflow("unique_message_id"))?;
    }
    ImportedMessageId::new(candidate)
}

fn push_bounded_message(
    messages: &mut Vec<ImportedMessage>,
    message: ImportedMessage,
    limits: &ImportLimits,
) -> Result<(), SessionOpsError> {
    if messages.len() >= limits.max_messages {
        return Err(SessionOpsError::LimitExceeded {
            resource: "import_messages",
            observed: u64::try_from(messages.len().saturating_add(1)).unwrap_or(u64::MAX),
            max: u64::try_from(limits.max_messages).unwrap_or(u64::MAX),
        });
    }
    messages.push(message);
    Ok(())
}

fn compute_time_bounds(messages: &[ImportedMessage], fallback: i64) -> (i64, i64) {
    let mut min_ts = i64::MAX;
    let mut max_ts = i64::MIN;
    for message in messages {
        if message.timestamp_ms < min_ts {
            min_ts = message.timestamp_ms;
        }
        if message.timestamp_ms > max_ts {
            max_ts = message.timestamp_ms;
        }
    }
    if messages.is_empty() {
        (fallback, fallback)
    } else {
        (min_ts, max_ts)
    }
}

fn clean_single_line(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}
