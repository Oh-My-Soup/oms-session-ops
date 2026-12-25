//! Antigravity CLI (`@agy`) `transcript_full.jsonl` / `transcript.jsonl` session parser.

use serde_json::{Map, Value};

use crate::{
    error::SessionOpsError,
    importers::{
        ImportLimits, ImportMetadataHint, IndexedRecord, assign_and_summarize_branches,
        enforce_content_bound, json_str, json_u64, make_branch_id, parse_timestamp_ms,
        sanitize_session_id,
    },
    types::{
        ForeignSource, ImportedBranchId, ImportedMessage, ImportedMessageId, ImportedSession,
        MessageContentBlock, MessageRole, TokenUsage,
    },
};

struct PendingToolCall {
    call_id: String,
    tool_name: String,
}

pub(crate) fn parse_antigravity_records(
    records: &[IndexedRecord],
    limits: &ImportLimits,
    hint: &ImportMetadataHint,
) -> Result<ImportedSession, SessionOpsError> {
    let ordered = order_agy_steps(records);
    let compact_args = ordered.iter().any(|rec| {
        rec.value
            .get("truncated_fields")
            .and_then(Value::as_array)
            .is_some()
    });

    let mut session_id_raw: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut title = hint.sidecar_title.clone();
    let mut forked_from: Option<String> = None;
    let mut current_model = "antigravity".to_owned();
    let mut fallback_ts = hint.fallback_timestamp_ms;

    let mut messages: Vec<ImportedMessage> = Vec::new();
    let mut deferred_context: Vec<ImportedMessage> = Vec::new();
    let mut pending_calls: Vec<Option<PendingToolCall>> = Vec::new();
    let mut pending_count: usize = 0;
    let mut planner_step_index: Option<i64> = None;
    let mut result_ordinal: usize = 0;
    let mut planner_ordinal: usize = 0;
    let mut msg_ordinal: usize = 0;
    let mut last_msg_id: Option<ImportedMessageId> = None;
    let main_branch = ImportedBranchId::new("main")?;

    for record in ordered {
        let Some(step) = record.value.as_object() else {
            continue;
        };
        if session_id_raw.is_none() {
            session_id_raw = json_str(step, "conversation_id")
                .or_else(|| json_str(step, "session_id"))
                .map(str::to_owned);
        }
        if cwd.is_none() {
            cwd = json_str(step, "workspace")
                .or_else(|| json_str(step, "cwd"))
                .map(str::to_owned);
        }
        if title.is_none() {
            title = json_str(step, "title").map(str::to_owned);
        }
        if forked_from.is_none() {
            forked_from = json_str(step, "fork_parent_conversation_id").map(str::to_owned);
        }

        let step_type = json_str(step, "type").unwrap_or("UNSPECIFIED");
        let source = json_str(step, "source");
        let status = json_str(step, "status");
        let step_index = step.get("step_index").and_then(Value::as_i64);
        let timestamp_ms = parse_timestamp_ms(step.get("created_at"), fallback_ts);
        fallback_ts = fallback_ts.max(timestamp_ms);
        let content = step
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let error = json_str(step, "error");
        let failed = matches!(
            status,
            Some("ERROR" | "INVALID" | "CANCELED" | "INTERRUPTED")
        );
        let branch_id = match json_str(step, "branch_id") {
            Some(branch_label) => make_branch_id(branch_label)?,
            None => main_branch.clone(),
        };

        if step_type == "USER_INPUT" {
            flush_batch(
                &mut pending_calls,
                &mut pending_count,
                &mut deferred_context,
                &mut messages,
                &mut last_msg_id,
                limits,
            )?;
            let extracted = extract_user_request_text(content);
            if extracted.is_empty() {
                continue;
            }
            let bounded = enforce_content_bound(&extracted, limits)?;
            msg_ordinal = msg_ordinal
                .checked_add(1)
                .ok_or(SessionOpsError::ArithmeticOverflow("agy_message_ordinal"))?;
            let msg_id = ImportedMessageId::new(format!("agy-{msg_ordinal}"))?;
            push_agy_message(
                &mut messages,
                ImportedMessage {
                    id: msg_id.clone(),
                    parent_id: last_msg_id.clone(),
                    branch_id,
                    role: MessageRole::User,
                    timestamp_ms,
                    model: None,
                    stop_reason: None,
                    blocks: vec![MessageContentBlock::Text { text: bounded }],
                    usage: None,
                    is_meta: source == Some("USER_IMPLICIT"),
                    error_message: None,
                },
                limits,
            )?;
            last_msg_id = Some(msg_id);
            continue;
        }

        if step_type == "PLANNER_RESPONSE" {
            flush_batch(
                &mut pending_calls,
                &mut pending_count,
                &mut deferred_context,
                &mut messages,
                &mut last_msg_id,
                limits,
            )?;
            planner_ordinal = planner_ordinal
                .checked_add(1)
                .ok_or(SessionOpsError::ArithmeticOverflow("agy_planner_ordinal"))?;
            if let Some(model_label) = json_str(step, "model") {
                model_label.clone_into(&mut current_model);
            }

            let key =
                step_index.map_or_else(|| format!("p{planner_ordinal}"), |idx| idx.to_string());
            let mut blocks = Vec::new();
            if let Some(thinking) = json_str(step, "thinking") {
                let bounded = enforce_content_bound(thinking, limits)?;
                blocks.push(MessageContentBlock::Thinking { thinking: bounded });
            }
            if !content.is_empty() {
                let bounded = enforce_content_bound(content, limits)?;
                blocks.push(MessageContentBlock::Text { text: bounded });
            }

            if let Some(raw_calls) = step.get("tool_calls").and_then(Value::as_array) {
                for (call_idx, raw_call) in raw_calls.iter().enumerate() {
                    let Some(call_obj) = raw_call.as_object() else {
                        continue;
                    };
                    let Some(name) = json_str(call_obj, "name") else {
                        continue;
                    };
                    let call_id = format!("agy-{key}-{call_idx}");
                    let args = decode_agy_tool_args(call_obj.get("args"), compact_args);
                    blocks.push(MessageContentBlock::ToolUse {
                        call_id: call_id.clone(),
                        name: name.to_owned(),
                        arguments: args,
                    });
                    pending_calls.push(Some(PendingToolCall {
                        call_id,
                        tool_name: name.to_owned(),
                    }));
                    pending_count = pending_count.saturating_add(1);
                }
            }
            planner_step_index = step_index;
            result_ordinal = 0;

            let stop_reason = match status {
                Some("ERROR" | "INVALID") => "error",
                Some("CANCELED" | "INTERRUPTED") => "aborted",
                _ if pending_count > 0 => "tool_use",
                _ => "stop",
            };
            if blocks.is_empty() && !matches!(stop_reason, "error" | "aborted") {
                continue;
            }
            let usage = parse_agy_usage(step)?;
            let error_message = if stop_reason == "error" {
                Some(
                    error
                        .unwrap_or("Antigravity planner step failed")
                        .to_owned(),
                )
            } else {
                None
            };
            msg_ordinal = msg_ordinal
                .checked_add(1)
                .ok_or(SessionOpsError::ArithmeticOverflow("agy_message_ordinal"))?;
            let msg_id = ImportedMessageId::new(format!("agy-{msg_ordinal}"))?;
            push_agy_message(
                &mut messages,
                ImportedMessage {
                    id: msg_id.clone(),
                    parent_id: last_msg_id.clone(),
                    branch_id,
                    role: MessageRole::Assistant,
                    timestamp_ms,
                    model: Some(current_model.clone()),
                    stop_reason: Some(stop_reason.to_owned()),
                    blocks,
                    usage,
                    is_meta: false,
                    error_message,
                },
                limits,
            )?;
            last_msg_id = Some(msg_id);
            continue;
        }

        if step_type == "CHECKPOINT" {
            flush_batch(
                &mut pending_calls,
                &mut pending_count,
                &mut deferred_context,
                &mut messages,
                &mut last_msg_id,
                limits,
            )?;
            let summary = if content.is_empty() {
                "Antigravity checkpoint.".to_owned()
            } else {
                enforce_content_bound(content, limits)?
            };
            msg_ordinal = msg_ordinal
                .checked_add(1)
                .ok_or(SessionOpsError::ArithmeticOverflow("agy_message_ordinal"))?;
            let msg_id = ImportedMessageId::new(format!("agy-{msg_ordinal}"))?;
            push_agy_message(
                &mut messages,
                ImportedMessage {
                    id: msg_id.clone(),
                    parent_id: last_msg_id.clone(),
                    branch_id,
                    role: MessageRole::Compaction,
                    timestamp_ms,
                    model: None,
                    stop_reason: None,
                    blocks: vec![MessageContentBlock::Text { text: summary }],
                    usage: None,
                    is_meta: false,
                    error_message: None,
                },
                limits,
            )?;
            last_msg_id = Some(msg_id);
            continue;
        }

        if step_type == "ERROR_MESSAGE" {
            let err_msg = error
                .or(if content.is_empty() {
                    None
                } else {
                    Some(content)
                })
                .unwrap_or("Antigravity reported an error");
            let bounded = enforce_content_bound(err_msg, limits)?;
            msg_ordinal = msg_ordinal
                .checked_add(1)
                .ok_or(SessionOpsError::ArithmeticOverflow("agy_message_ordinal"))?;
            let msg_id = ImportedMessageId::new(format!("agy-{msg_ordinal}"))?;
            let err_entry = ImportedMessage {
                id: msg_id.clone(),
                parent_id: None,
                branch_id,
                role: MessageRole::Assistant,
                timestamp_ms,
                model: Some(current_model.clone()),
                stop_reason: Some("error".to_owned()),
                blocks: Vec::new(),
                usage: None,
                is_meta: false,
                error_message: Some(bounded),
            };
            if pending_count > 0 {
                deferred_context.push(err_entry);
            } else {
                let mut attached = err_entry;
                attached.parent_id.clone_from(&last_msg_id);
                last_msg_id = Some(attached.id.clone());
                push_agy_message(&mut messages, attached, limits)?;
            }
            continue;
        }

        if source == Some("MODEL") {
            let slot_index = match (step_index, planner_step_index) {
                (Some(cur), Some(plan)) => cur
                    .checked_sub(plan)
                    .and_then(|diff| diff.checked_sub(1))
                    .and_then(|val| usize::try_from(val).ok())
                    .unwrap_or(result_ordinal),
                _ => result_ordinal,
            };
            result_ordinal = result_ordinal.saturating_add(1);
            if let Some(slot) = pending_calls.get_mut(slot_index) {
                if let Some(call) = slot.take() {
                    pending_count = pending_count.saturating_sub(1);
                    let cleaned_output = strip_agy_tool_output_header(content);
                    let resolved = if !cleaned_output.is_empty() {
                        cleaned_output
                    } else if let Some(err) = error {
                        err
                    } else if status == Some("CLEARED") {
                        "(output cleared by Antigravity)"
                    } else {
                        ""
                    };
                    let bounded = enforce_content_bound(resolved, limits)?;
                    msg_ordinal = msg_ordinal
                        .checked_add(1)
                        .ok_or(SessionOpsError::ArithmeticOverflow("agy_message_ordinal"))?;
                    let msg_id = ImportedMessageId::new(format!("agy-{msg_ordinal}"))?;
                    push_agy_message(
                        &mut messages,
                        ImportedMessage {
                            id: msg_id.clone(),
                            parent_id: last_msg_id.clone(),
                            branch_id,
                            role: MessageRole::ToolResult,
                            timestamp_ms,
                            model: None,
                            stop_reason: None,
                            blocks: vec![MessageContentBlock::ToolResult {
                                call_id: call.call_id,
                                tool_name: call.tool_name,
                                output: bounded,
                                is_error: failed,
                            }],
                            usage: None,
                            is_meta: false,
                            error_message: None,
                        },
                        limits,
                    )?;
                    last_msg_id = Some(msg_id);
                    if pending_count == 0 {
                        flush_batch(
                            &mut pending_calls,
                            &mut pending_count,
                            &mut deferred_context,
                            &mut messages,
                            &mut last_msg_id,
                            limits,
                        )?;
                    }
                    continue;
                }
            }
        }

        let fallback_text = if content.is_empty() {
            error.unwrap_or_default()
        } else {
            content
        };
        if !fallback_text.is_empty() {
            let bounded = enforce_content_bound(fallback_text, limits)?;
            msg_ordinal = msg_ordinal
                .checked_add(1)
                .ok_or(SessionOpsError::ArithmeticOverflow("agy_message_ordinal"))?;
            let msg_id = ImportedMessageId::new(format!("agy-{msg_ordinal}"))?;
            let ctx = ImportedMessage {
                id: msg_id,
                parent_id: None,
                branch_id,
                role: MessageRole::System,
                timestamp_ms,
                model: None,
                stop_reason: None,
                blocks: vec![MessageContentBlock::Text { text: bounded }],
                usage: None,
                is_meta: true,
                error_message: None,
            };
            if pending_count > 0 {
                deferred_context.push(ctx);
            } else {
                let mut attached = ctx;
                attached.parent_id.clone_from(&last_msg_id);
                last_msg_id = Some(attached.id.clone());
                push_agy_message(&mut messages, attached, limits)?;
            }
        }
    }

    flush_batch(
        &mut pending_calls,
        &mut pending_count,
        &mut deferred_context,
        &mut messages,
        &mut last_msg_id,
        limits,
    )?;

    let (branches, active_branch_id) = assign_and_summarize_branches(&mut messages, limits)?;
    let (created_at_ms, modified_at_ms) = compute_bounds(&messages, hint.fallback_timestamp_ms);
    let session_id = sanitize_session_id(
        session_id_raw
            .as_deref()
            .or(hint.fallback_session_id.as_deref()),
        "agy",
    )?;

    Ok(ImportedSession {
        id: session_id,
        source: ForeignSource::Antigravity,
        title,
        cwd: cwd.or_else(|| hint.fallback_cwd.clone()),
        created_at_ms,
        modified_at_ms,
        forked_from,
        messages,
        branches,
        active_branch_id,
        subagent_traces: Vec::new(),
        warnings: Vec::new(),
    })
}

fn order_agy_steps(records: &[IndexedRecord]) -> Vec<&IndexedRecord> {
    let all_indexed = records.iter().all(|record| {
        record
            .value
            .get("step_index")
            .and_then(Value::as_i64)
            .is_some()
    });
    let mut ordered: Vec<&IndexedRecord> = records.iter().collect();
    if all_indexed {
        // Stable sort preserves all records with duplicate `step_index` in original input order.
        ordered.sort_by_key(|record| {
            record
                .value
                .get("step_index")
                .and_then(Value::as_i64)
                .unwrap_or(i64::MAX)
        });
    }
    ordered
}

fn extract_user_request_text(content: &str) -> String {
    const OPEN: &str = "<USER_REQUEST>";
    const CLOSE: &str = "</USER_REQUEST>";
    let mut found = Vec::new();
    let mut cursor = content;
    while let Some(open_pos) = cursor.find(OPEN) {
        let after_open_offset = open_pos.saturating_add(OPEN.len());
        let Some((_, after_open)) = cursor.split_at_checked(after_open_offset) else {
            break;
        };
        let Some(close_pos) = after_open.find(CLOSE) else {
            break;
        };
        let Some((body, after_body)) = after_open.split_at_checked(close_pos) else {
            break;
        };
        let without_prefix = body
            .strip_prefix("\r\n")
            .or_else(|| body.strip_prefix('\n'))
            .unwrap_or(body);
        let trimmed = without_prefix
            .strip_suffix("\r\n")
            .or_else(|| without_prefix.strip_suffix('\n'))
            .unwrap_or(without_prefix);
        found.push(trimmed);
        let next_offset = CLOSE.len();
        cursor = after_body
            .split_at_checked(next_offset)
            .map_or("", |(_, rest)| rest);
    }
    if found.is_empty() {
        content.to_owned()
    } else {
        found.join("\n\n")
    }
}

fn strip_agy_tool_output_header(content: &str) -> &str {
    let mut rest = content;
    if let Some(after_step) = rest.strip_prefix("Step Id: ") {
        if let Some(newline) = after_step.find('\n') {
            if let Some((_, tail)) = after_step.split_at_checked(newline.saturating_add(1)) {
                rest = tail;
            }
        }
    }
    if let Some(after_created) = rest.strip_prefix("Created At: ") {
        if let Some(newline) = after_created.find('\n') {
            if let Some((_, tail)) = after_created.split_at_checked(newline.saturating_add(1)) {
                rest = tail;
                if let Some(after_completed) = rest.strip_prefix("Completed At: ") {
                    if let Some(comp_nl) = after_completed.find('\n') {
                        if let Some((_, comp_tail)) =
                            after_completed.split_at_checked(comp_nl.saturating_add(1))
                        {
                            rest = comp_tail;
                        }
                    }
                }
            }
        }
    }
    rest
}

fn decode_agy_tool_args(value: Option<&Value>, compact: bool) -> Value {
    let Some(obj) = value.and_then(Value::as_object) else {
        return Value::Object(Map::new());
    };
    if !compact {
        return Value::Object(obj.clone());
    }
    let mut decoded = Map::new();
    for (key, raw) in obj {
        if let Some(text) = raw.as_str() {
            if let Ok(parsed) = serde_json::from_str::<Value>(text) {
                decoded.insert(key.clone(), parsed);
                continue;
            }
        }
        decoded.insert(key.clone(), raw.clone());
    }
    Value::Object(decoded)
}

fn parse_agy_usage(step: &Map<String, Value>) -> Result<Option<TokenUsage>, SessionOpsError> {
    let input = json_u64(step, "input_tokens");
    let output = json_u64(step, "output_tokens");
    let cache_read = json_u64(step, "cache_read_tokens");
    if input == 0 && output == 0 && cache_read == 0 {
        return Ok(None);
    }
    Ok(Some(TokenUsage::checked_new(input, output, cache_read, 0)?))
}

fn flush_batch(
    pending_calls: &mut Vec<Option<PendingToolCall>>,
    pending_count: &mut usize,
    deferred_context: &mut Vec<ImportedMessage>,
    messages: &mut Vec<ImportedMessage>,
    last_msg_id: &mut Option<ImportedMessageId>,
    limits: &ImportLimits,
) -> Result<(), SessionOpsError> {
    pending_calls.clear();
    *pending_count = 0;
    for mut entry in deferred_context.drain(..) {
        entry.parent_id.clone_from(last_msg_id);
        *last_msg_id = Some(entry.id.clone());
        push_agy_message(messages, entry, limits)?;
    }
    Ok(())
}

fn push_agy_message(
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

fn compute_bounds(messages: &[ImportedMessage], fallback: i64) -> (i64, i64) {
    let mut min_ts = i64::MAX;
    let mut max_ts = i64::MIN;
    for message in messages {
        min_ts = min_ts.min(message.timestamp_ms);
        max_ts = max_ts.max(message.timestamp_ms);
    }
    if messages.is_empty() {
        (fallback, fallback)
    } else {
        (min_ts, max_ts)
    }
}
