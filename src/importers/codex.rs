//! `OpenAI` Codex (`@codex`) rollout JSONL / JSON session parser.

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};

use crate::{
    error::SessionOpsError,
    importers::{
        ImportLimits, ImportMetadataHint, IndexedRecord, assign_and_summarize_branches,
        enforce_content_bound, json_str, make_branch_id, parse_timestamp_ms, sanitize_session_id,
    },
    types::{
        ForeignSource, ImportedBranchId, ImportedMessage, ImportedMessageId, ImportedSession,
        MessageContentBlock, MessageRole,
    },
};

pub(crate) fn parse_codex_records(
    records: &[IndexedRecord],
    limits: &ImportLimits,
    hint: &ImportMetadataHint,
) -> Result<ImportedSession, SessionOpsError> {
    let canonical = collect_canonical_history(records);
    let recorded_prompts = collect_recorded_prompts(records);

    let mut session_id_raw: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut title = hint.sidecar_title.clone();
    let mut current_model = "codex".to_owned();
    let mut fallback_ts = hint.fallback_timestamp_ms;
    let mut tool_names: HashMap<String, String> = HashMap::new();
    let mut messages: Vec<ImportedMessage> = Vec::new();
    let mut active_lineage: Vec<ImportedMessageId> = Vec::new();
    let mut current_branch = ImportedBranchId::new("main")?;
    let mut rollback_counter: usize = 0;
    let mut ordinal: usize = 0;

    for record in records {
        let Some(obj) = record.value.as_object() else {
            continue;
        };
        let record_type = json_str(obj, "type").unwrap_or_default();
        let timestamp_ms = parse_timestamp_ms(obj.get("timestamp"), fallback_ts);
        fallback_ts = fallback_ts.max(timestamp_ms);

        let Some(payload) = obj.get("payload").and_then(Value::as_object) else {
            continue;
        };

        match record_type {
            "session_meta" => {
                if session_id_raw.is_none() {
                    session_id_raw = json_str(payload, "id").map(str::to_owned);
                }
                if cwd.is_none() {
                    cwd = json_str(payload, "cwd").map(str::to_owned);
                }
                if let Some(meta_ts) = payload.get("timestamp") {
                    let parsed = parse_timestamp_ms(Some(meta_ts), fallback_ts);
                    if fallback_ts == 0 {
                        fallback_ts = parsed;
                    }
                }
            }
            "turn_context" => {
                if let Some(next_model) = json_str(payload, "model") {
                    next_model.clone_into(&mut current_model);
                }
            }
            "response_item" => {
                if let Some(emitted) = convert_codex_response_item(
                    payload,
                    timestamp_ms,
                    &current_model,
                    &recorded_prompts,
                    &mut tool_names,
                    limits,
                )? {
                    append_codex_draft(
                        emitted,
                        &current_branch,
                        &mut active_lineage,
                        &mut messages,
                        &mut ordinal,
                        limits,
                    )?;
                }
            }
            "event_msg" => {
                let event_type = json_str(payload, "type").unwrap_or_default();
                if event_type == "thread_name_updated" {
                    if let Some(next_title) = json_str(payload, "thread_name") {
                        title = Some(next_title.trim().to_owned());
                    }
                    continue;
                }
                if event_type == "thread_rolled_back" {
                    let turns = payload
                        .get("num_turns")
                        .and_then(Value::as_u64)
                        .and_then(|val| usize::try_from(val).ok())
                        .unwrap_or(0);
                    if turns > 0 {
                        rollback_lineage(&mut active_lineage, &messages, turns);
                        rollback_counter = rollback_counter
                            .checked_add(1)
                            .ok_or(SessionOpsError::ArithmeticOverflow("codex_rollback_branch"))?;
                        current_branch = make_branch_id(&format!("rollback-{rollback_counter}"))?;
                    }
                    continue;
                }
                let drafts = convert_codex_event(
                    payload,
                    timestamp_ms,
                    &current_model,
                    &canonical,
                    &mut tool_names,
                    limits,
                )?;
                for draft in drafts {
                    append_codex_draft(
                        draft,
                        &current_branch,
                        &mut active_lineage,
                        &mut messages,
                        &mut ordinal,
                        limits,
                    )?;
                }
            }
            "compacted" => {
                let summary = json_str(payload, "message")
                    .map(|val| enforce_content_bound(val.trim(), limits))
                    .transpose()?
                    .filter(|val| !val.is_empty())
                    .unwrap_or_else(|| "Context compacted by Codex.".to_owned());
                append_codex_draft(
                    CodexMessageDraft {
                        role: MessageRole::Compaction,
                        timestamp_ms,
                        model: None,
                        stop_reason: None,
                        blocks: vec![MessageContentBlock::Text { text: summary }],
                        is_meta: false,
                        error_message: None,
                    },
                    &current_branch,
                    &mut active_lineage,
                    &mut messages,
                    &mut ordinal,
                    limits,
                )?;
            }
            _ => {}
        }
    }

    let (branches, active_branch_id) = assign_and_summarize_branches(&mut messages, limits)?;
    let (created_at_ms, modified_at_ms) = compute_bounds(&messages, hint.fallback_timestamp_ms);
    let session_id = sanitize_session_id(
        session_id_raw
            .as_deref()
            .or(hint.fallback_session_id.as_deref()),
        "codex",
    )?;

    Ok(ImportedSession {
        id: session_id,
        source: ForeignSource::Codex,
        title,
        cwd: cwd.or_else(|| hint.fallback_cwd.clone()),
        created_at_ms,
        modified_at_ms,
        forked_from: None,
        messages,
        branches,
        active_branch_id,
        subagent_traces: Vec::new(),
        warnings: Vec::new(),
    })
}

struct CodexMessageDraft {
    role: MessageRole,
    timestamp_ms: i64,
    model: Option<String>,
    stop_reason: Option<String>,
    blocks: Vec<MessageContentBlock>,
    is_meta: bool,
    error_message: Option<String>,
}

struct CanonicalCodexHistory {
    users: HashSet<String>,
    assistants: HashSet<String>,
    tool_calls: HashSet<String>,
    item_ids: HashSet<String>,
}

fn append_codex_draft(
    draft: CodexMessageDraft,
    branch_id: &ImportedBranchId,
    active_lineage: &mut Vec<ImportedMessageId>,
    messages: &mut Vec<ImportedMessage>,
    ordinal: &mut usize,
    limits: &ImportLimits,
) -> Result<(), SessionOpsError> {
    if messages.len() >= limits.max_messages {
        return Err(SessionOpsError::LimitExceeded {
            resource: "import_messages",
            observed: u64::try_from(messages.len().saturating_add(1)).unwrap_or(u64::MAX),
            max: u64::try_from(limits.max_messages).unwrap_or(u64::MAX),
        });
    }
    *ordinal = ordinal
        .checked_add(1)
        .ok_or(SessionOpsError::ArithmeticOverflow("codex_message_ordinal"))?;
    let id = ImportedMessageId::new(format!("codex-{ordinal}"))?;
    let parent_id = active_lineage.last().cloned();
    messages.push(ImportedMessage {
        id: id.clone(),
        parent_id,
        branch_id: branch_id.clone(),
        role: draft.role,
        timestamp_ms: draft.timestamp_ms,
        model: draft.model,
        stop_reason: draft.stop_reason,
        blocks: draft.blocks,
        usage: None,
        is_meta: draft.is_meta,
        error_message: draft.error_message,
    });
    active_lineage.push(id);
    Ok(())
}

fn rollback_lineage(
    active_lineage: &mut Vec<ImportedMessageId>,
    messages: &[ImportedMessage],
    turns: usize,
) {
    let roles_by_id: HashMap<&ImportedMessageId, MessageRole> = messages
        .iter()
        .map(|message| (&message.id, message.role))
        .collect();
    for _ in 0..turns {
        let mut user_pos: Option<usize> = None;
        for (idx, msg_id) in active_lineage.iter().enumerate().rev() {
            if roles_by_id.get(msg_id) == Some(&MessageRole::User) {
                user_pos = Some(idx);
                break;
            }
        }
        let Some(pos) = user_pos else {
            return;
        };
        active_lineage.truncate(pos);
    }
}

fn convert_codex_response_item(
    payload: &Map<String, Value>,
    timestamp_ms: i64,
    model: &str,
    recorded_prompts: &HashSet<String>,
    tool_names: &mut HashMap<String, String>,
    limits: &ImportLimits,
) -> Result<Option<CodexMessageDraft>, SessionOpsError> {
    let item_type = json_str(payload, "type").unwrap_or_default();
    match item_type {
        "message" => {
            let role = json_str(payload, "role").unwrap_or_default();
            let blocks = extract_response_content(payload.get("content"), limits)?;
            if blocks.is_empty() {
                return Ok(None);
            }
            if role == "user" {
                let text = join_text_blocks(&blocks);
                let is_injected_context = !recorded_prompts.is_empty()
                    && !text.is_empty()
                    && !recorded_prompts.contains(&text);
                return Ok(Some(CodexMessageDraft {
                    role: if is_injected_context {
                        MessageRole::System
                    } else {
                        MessageRole::User
                    },
                    timestamp_ms,
                    model: None,
                    stop_reason: None,
                    blocks,
                    is_meta: is_injected_context,
                    error_message: None,
                }));
            }
            if role == "assistant" {
                return Ok(Some(CodexMessageDraft {
                    role: MessageRole::Assistant,
                    timestamp_ms,
                    model: Some(model.to_owned()),
                    stop_reason: Some("stop".to_owned()),
                    blocks,
                    is_meta: false,
                    error_message: None,
                }));
            }
            Ok(None)
        }
        "reasoning" => {
            let blocks = extract_reasoning_blocks(payload, limits)?;
            if blocks.is_empty() {
                return Ok(None);
            }
            Ok(Some(CodexMessageDraft {
                role: MessageRole::Assistant,
                timestamp_ms,
                model: Some(model.to_owned()),
                stop_reason: Some("stop".to_owned()),
                blocks,
                is_meta: false,
                error_message: None,
            }))
        }
        "function_call" | "custom_tool_call" => {
            let Some(call_id) = json_str(payload, "call_id").or_else(|| json_str(payload, "id"))
            else {
                return Ok(None);
            };
            let Some(name) = json_str(payload, "name") else {
                return Ok(None);
            };
            tool_names.insert(call_id.to_owned(), name.to_owned());
            let raw_args = if item_type == "custom_tool_call" {
                payload.get("input")
            } else {
                payload.get("arguments")
            };
            let arguments = parse_tool_arguments(raw_args);
            Ok(Some(CodexMessageDraft {
                role: MessageRole::Assistant,
                timestamp_ms,
                model: Some(model.to_owned()),
                stop_reason: Some("tool_use".to_owned()),
                blocks: vec![MessageContentBlock::ToolUse {
                    call_id: call_id.to_owned(),
                    name: name.to_owned(),
                    arguments,
                }],
                is_meta: false,
                error_message: None,
            }))
        }
        "function_call_output" | "custom_tool_call_output" => {
            let Some(call_id) = json_str(payload, "call_id") else {
                return Ok(None);
            };
            let tool_name = tool_names
                .get(call_id)
                .cloned()
                .unwrap_or_else(|| "unknown".to_owned());
            let output = extract_tool_output_text(payload.get("output"), limits)?;
            Ok(Some(CodexMessageDraft {
                role: MessageRole::ToolResult,
                timestamp_ms,
                model: None,
                stop_reason: None,
                blocks: vec![MessageContentBlock::ToolResult {
                    call_id: call_id.to_owned(),
                    tool_name,
                    output,
                    is_error: false,
                }],
                is_meta: false,
                error_message: None,
            }))
        }
        "local_shell_call" => {
            let Some(call_id) = json_str(payload, "call_id").or_else(|| json_str(payload, "id"))
            else {
                return Ok(None);
            };
            let arguments = payload
                .get("action")
                .cloned()
                .unwrap_or_else(|| Value::Object(Map::new()));
            tool_names.insert(call_id.to_owned(), "local_shell".to_owned());
            Ok(Some(CodexMessageDraft {
                role: MessageRole::Assistant,
                timestamp_ms,
                model: Some(model.to_owned()),
                stop_reason: Some("tool_use".to_owned()),
                blocks: vec![MessageContentBlock::ToolUse {
                    call_id: call_id.to_owned(),
                    name: "local_shell".to_owned(),
                    arguments,
                }],
                is_meta: false,
                error_message: None,
            }))
        }
        "web_search_call" | "tool_search_call" => {
            let Some(call_id) = json_str(payload, "call_id").or_else(|| json_str(payload, "id"))
            else {
                return Ok(None);
            };
            let name = if item_type == "web_search_call" {
                "web_search"
            } else {
                "tool_search"
            };
            tool_names.insert(call_id.to_owned(), name.to_owned());
            let input = if item_type == "web_search_call" {
                payload.get("action")
            } else {
                payload.get("arguments")
            };
            Ok(Some(CodexMessageDraft {
                role: MessageRole::Assistant,
                timestamp_ms,
                model: Some(model.to_owned()),
                stop_reason: Some("tool_use".to_owned()),
                blocks: vec![MessageContentBlock::ToolUse {
                    call_id: call_id.to_owned(),
                    name: name.to_owned(),
                    arguments: parse_tool_arguments(input),
                }],
                is_meta: false,
                error_message: None,
            }))
        }
        "tool_search_output" => {
            let Some(call_id) = json_str(payload, "call_id") else {
                return Ok(None);
            };
            let tool_name = tool_names
                .get(call_id)
                .cloned()
                .unwrap_or_else(|| "tool_search".to_owned());
            let output = extract_tool_output_text(payload.get("tools"), limits)?;
            let is_error = json_str(payload, "status") == Some("failed");
            Ok(Some(CodexMessageDraft {
                role: MessageRole::ToolResult,
                timestamp_ms,
                model: None,
                stop_reason: None,
                blocks: vec![MessageContentBlock::ToolResult {
                    call_id: call_id.to_owned(),
                    tool_name,
                    output,
                    is_error,
                }],
                is_meta: false,
                error_message: None,
            }))
        }
        _ => Ok(None),
    }
}

fn convert_codex_event(
    payload: &Map<String, Value>,
    timestamp_ms: i64,
    model: &str,
    canonical: &CanonicalCodexHistory,
    tool_names: &mut HashMap<String, String>,
    limits: &ImportLimits,
) -> Result<Vec<CodexMessageDraft>, SessionOpsError> {
    let event_type = json_str(payload, "type").unwrap_or_default();
    match event_type {
        "user_message" => {
            let Some(text) = json_str(payload, "message") else {
                return Ok(Vec::new());
            };
            if canonical.users.contains(text) {
                return Ok(Vec::new());
            }
            let bounded = enforce_content_bound(text, limits)?;
            Ok(vec![CodexMessageDraft {
                role: MessageRole::User,
                timestamp_ms,
                model: None,
                stop_reason: None,
                blocks: vec![MessageContentBlock::Text { text: bounded }],
                is_meta: false,
                error_message: None,
            }])
        }
        "agent_message" => {
            let Some(text) = json_str(payload, "message") else {
                return Ok(Vec::new());
            };
            if canonical.assistants.contains(text) {
                return Ok(Vec::new());
            }
            let bounded = enforce_content_bound(text, limits)?;
            Ok(vec![CodexMessageDraft {
                role: MessageRole::Assistant,
                timestamp_ms,
                model: Some(model.to_owned()),
                stop_reason: Some("stop".to_owned()),
                blocks: vec![MessageContentBlock::Text { text: bounded }],
                is_meta: false,
                error_message: None,
            }])
        }
        "agent_reasoning" => {
            let Some(text) = json_str(payload, "text") else {
                return Ok(Vec::new());
            };
            if canonical.assistants.contains(text) {
                return Ok(Vec::new());
            }
            let bounded = enforce_content_bound(text, limits)?;
            Ok(vec![CodexMessageDraft {
                role: MessageRole::Assistant,
                timestamp_ms,
                model: Some(model.to_owned()),
                stop_reason: Some("stop".to_owned()),
                blocks: vec![MessageContentBlock::Thinking { thinking: bounded }],
                is_meta: false,
                error_message: None,
            }])
        }
        "item_completed" => {
            let Some(item) = payload.get("item").and_then(Value::as_object) else {
                return Ok(Vec::new());
            };
            if let Some(item_id) = json_str(item, "id") {
                if canonical.item_ids.contains(item_id) {
                    return Ok(Vec::new());
                }
            }
            match json_str(item, "type").unwrap_or_default() {
                "UserMessage" => {
                    let Some(text) = extract_item_text(item.get("content")) else {
                        return Ok(Vec::new());
                    };
                    if canonical.users.contains(&text) {
                        return Ok(Vec::new());
                    }
                    let bounded = enforce_content_bound(&text, limits)?;
                    Ok(vec![CodexMessageDraft {
                        role: MessageRole::User,
                        timestamp_ms,
                        model: None,
                        stop_reason: None,
                        blocks: vec![MessageContentBlock::Text { text: bounded }],
                        is_meta: false,
                        error_message: None,
                    }])
                }
                "AgentMessage" => {
                    let Some(text) = extract_item_text(item.get("content")) else {
                        return Ok(Vec::new());
                    };
                    if canonical.assistants.contains(&text) {
                        return Ok(Vec::new());
                    }
                    let bounded = enforce_content_bound(&text, limits)?;
                    Ok(vec![CodexMessageDraft {
                        role: MessageRole::Assistant,
                        timestamp_ms,
                        model: Some(model.to_owned()),
                        stop_reason: Some("stop".to_owned()),
                        blocks: vec![MessageContentBlock::Text { text: bounded }],
                        is_meta: false,
                        error_message: None,
                    }])
                }
                _ => Ok(Vec::new()),
            }
        }
        "dynamic_tool_call_request" => {
            let Some(call_id) =
                json_str(payload, "callId").or_else(|| json_str(payload, "call_id"))
            else {
                return Ok(Vec::new());
            };
            let Some(name) = json_str(payload, "tool") else {
                return Ok(Vec::new());
            };
            if canonical.tool_calls.contains(call_id) {
                return Ok(Vec::new());
            }
            tool_names.insert(call_id.to_owned(), name.to_owned());
            Ok(vec![CodexMessageDraft {
                role: MessageRole::Assistant,
                timestamp_ms,
                model: Some(model.to_owned()),
                stop_reason: Some("tool_use".to_owned()),
                blocks: vec![MessageContentBlock::ToolUse {
                    call_id: call_id.to_owned(),
                    name: name.to_owned(),
                    arguments: parse_tool_arguments(payload.get("arguments")),
                }],
                is_meta: false,
                error_message: None,
            }])
        }
        "dynamic_tool_call_response" => {
            let Some(call_id) =
                json_str(payload, "call_id").or_else(|| json_str(payload, "callId"))
            else {
                return Ok(Vec::new());
            };
            if canonical.tool_calls.contains(call_id) {
                return Ok(Vec::new());
            }
            let tool_name = tool_names
                .get(call_id)
                .cloned()
                .or_else(|| json_str(payload, "tool").map(str::to_owned))
                .unwrap_or_else(|| "unknown".to_owned());
            let err_text = json_str(payload, "error");
            let output = if let Some(err) = err_text {
                enforce_content_bound(err, limits)?
            } else {
                extract_tool_output_text(payload.get("content_items"), limits)?
            };
            let is_error = err_text.is_some()
                || payload.get("success").and_then(Value::as_bool) == Some(false);
            Ok(vec![CodexMessageDraft {
                role: MessageRole::ToolResult,
                timestamp_ms,
                model: None,
                stop_reason: None,
                blocks: vec![MessageContentBlock::ToolResult {
                    call_id: call_id.to_owned(),
                    tool_name,
                    output,
                    is_error,
                }],
                is_meta: false,
                error_message: None,
            }])
        }
        "mcp_tool_call_end" => {
            let Some(call_id) = json_str(payload, "call_id") else {
                return Ok(Vec::new());
            };
            if canonical.tool_calls.contains(call_id) {
                return Ok(Vec::new());
            }
            let Some(invocation) = payload.get("invocation").and_then(Value::as_object) else {
                return Ok(Vec::new());
            };
            let (Some(server), Some(tool)) =
                (json_str(invocation, "server"), json_str(invocation, "tool"))
            else {
                return Ok(Vec::new());
            };
            let full_name = format!("{server}/{tool}");
            tool_names.insert(call_id.to_owned(), full_name.clone());
            let call_draft = CodexMessageDraft {
                role: MessageRole::Assistant,
                timestamp_ms,
                model: Some(model.to_owned()),
                stop_reason: Some("tool_use".to_owned()),
                blocks: vec![MessageContentBlock::ToolUse {
                    call_id: call_id.to_owned(),
                    name: full_name.clone(),
                    arguments: parse_tool_arguments(invocation.get("arguments")),
                }],
                is_meta: false,
                error_message: None,
            };
            let err_str = payload
                .get("result")
                .and_then(Value::as_object)
                .and_then(|res| json_str(res, "Err"));
            let output = if let Some(err) = err_str {
                enforce_content_bound(err, limits)?
            } else {
                let ok_val = payload
                    .get("result")
                    .and_then(Value::as_object)
                    .and_then(|res| res.get("Ok"))
                    .or_else(|| payload.get("result"));
                extract_tool_output_text(ok_val, limits)?
            };
            let result_draft = CodexMessageDraft {
                role: MessageRole::ToolResult,
                timestamp_ms,
                model: None,
                stop_reason: None,
                blocks: vec![MessageContentBlock::ToolResult {
                    call_id: call_id.to_owned(),
                    tool_name: full_name,
                    output,
                    is_error: err_str.is_some(),
                }],
                is_meta: false,
                error_message: None,
            };
            Ok(vec![call_draft, result_draft])
        }
        _ => Ok(Vec::new()),
    }
}

fn collect_canonical_history(records: &[IndexedRecord]) -> CanonicalCodexHistory {
    let mut history = CanonicalCodexHistory {
        users: HashSet::new(),
        assistants: HashSet::new(),
        tool_calls: HashSet::new(),
        item_ids: HashSet::new(),
    };
    for record in records {
        let Some(obj) = record.value.as_object() else {
            continue;
        };
        if json_str(obj, "type") != Some("response_item") {
            continue;
        }
        let Some(payload) = obj.get("payload").and_then(Value::as_object) else {
            continue;
        };
        if let Some(id) = json_str(payload, "id") {
            history.item_ids.insert(id.to_owned());
        }
        let item_type = json_str(payload, "type").unwrap_or_default();
        if item_type.contains("call") {
            if let Some(call_id) = json_str(payload, "call_id").or_else(|| json_str(payload, "id"))
            {
                history.tool_calls.insert(call_id.to_owned());
            }
        }
        if item_type == "message" {
            let text = collect_response_text(payload.get("content"));
            if !text.is_empty() {
                match json_str(payload, "role") {
                    Some("user") => {
                        history.users.insert(text);
                    }
                    Some("assistant") => {
                        history.assistants.insert(text);
                    }
                    _ => {}
                }
            }
        } else if item_type == "reasoning" {
            for key in ["summary", "content"] {
                if let Some(arr) = payload.get(key).and_then(Value::as_array) {
                    for part in arr {
                        if let Some(text) = part.as_object().and_then(|val| json_str(val, "text")) {
                            history.assistants.insert(text.to_owned());
                        }
                    }
                }
            }
        }
    }
    history
}

fn collect_recorded_prompts(records: &[IndexedRecord]) -> HashSet<String> {
    let mut prompts = HashSet::new();
    for record in records {
        let Some(obj) = record.value.as_object() else {
            continue;
        };
        if json_str(obj, "type") != Some("event_msg") {
            continue;
        }
        let Some(payload) = obj.get("payload").and_then(Value::as_object) else {
            continue;
        };
        if json_str(payload, "type") == Some("user_message") {
            if let Some(text) = json_str(payload, "message") {
                prompts.insert(text.to_owned());
            }
        } else if json_str(payload, "type") == Some("item_completed") {
            if let Some(item) = payload.get("item").and_then(Value::as_object) {
                if json_str(item, "type") == Some("UserMessage") {
                    if let Some(text) = extract_item_text(item.get("content")) {
                        prompts.insert(text);
                    }
                }
            }
        }
    }
    prompts
}

fn extract_response_content(
    value: Option<&Value>,
    limits: &ImportLimits,
) -> Result<Vec<MessageContentBlock>, SessionOpsError> {
    let Some(array) = value.and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut blocks = Vec::new();
    for item in array {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let block_type = json_str(obj, "type").unwrap_or_default();
        if matches!(block_type, "input_text" | "output_text" | "text") {
            if let Some(text) = obj.get("text").and_then(Value::as_str) {
                let bounded = enforce_content_bound(text, limits)?;
                blocks.push(MessageContentBlock::Text { text: bounded });
            }
        } else if block_type == "input_image" {
            if let Some(url) = json_str(obj, "image_url") {
                let mime = url
                    .strip_prefix("data:")
                    .and_then(|rest| rest.split([';', ',']).next())
                    .unwrap_or("image/unknown");
                blocks.push(MessageContentBlock::Attachment {
                    mime_type: mime.to_owned(),
                    description: None,
                    byte_len: url.len(),
                });
            }
        }
    }
    Ok(blocks)
}

fn collect_response_text(value: Option<&Value>) -> String {
    let Some(array) = value.and_then(Value::as_array) else {
        return String::new();
    };
    let mut out = String::new();
    for item in array {
        if let Some(obj) = item.as_object() {
            let kind = json_str(obj, "type").unwrap_or_default();
            if matches!(kind, "input_text" | "output_text" | "text") {
                if let Some(text) = obj.get("text").and_then(Value::as_str) {
                    out.push_str(text);
                }
            }
        }
    }
    out
}

fn extract_reasoning_blocks(
    payload: &Map<String, Value>,
    limits: &ImportLimits,
) -> Result<Vec<MessageContentBlock>, SessionOpsError> {
    let mut blocks = Vec::new();
    for key in ["summary", "content"] {
        if let Some(arr) = payload.get(key).and_then(Value::as_array) {
            for item in arr {
                if let Some(text) = item.as_object().and_then(|obj| json_str(obj, "text")) {
                    let bounded = enforce_content_bound(text, limits)?;
                    blocks.push(MessageContentBlock::Thinking { thinking: bounded });
                }
            }
        }
    }
    Ok(blocks)
}

fn extract_item_text(value: Option<&Value>) -> Option<String> {
    let array = value?.as_array()?;
    let mut out = String::new();
    for part in array {
        if let Some(obj) = part.as_object() {
            let kind = json_str(obj, "type").unwrap_or_default();
            if matches!(kind, "text" | "Text") {
                if let Some(text) = obj.get("text").and_then(Value::as_str) {
                    out.push_str(text);
                }
            }
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

fn parse_tool_arguments(value: Option<&Value>) -> Value {
    let Some(raw) = value else {
        return Value::Object(Map::new());
    };
    if raw.is_object() {
        return raw.clone();
    }
    if let Some(text) = raw.as_str() {
        if let Ok(parsed) = serde_json::from_str::<Value>(text) {
            if parsed.is_object() {
                return parsed;
            }
        }
        let mut map = Map::new();
        map.insert("input".to_owned(), Value::String(text.to_owned()));
        return Value::Object(map);
    }
    Value::Object(Map::new())
}

fn extract_tool_output_text(
    value: Option<&Value>,
    limits: &ImportLimits,
) -> Result<String, SessionOpsError> {
    let Some(raw) = value else {
        return Ok(String::new());
    };
    if let Some(text) = raw.as_str() {
        return enforce_content_bound(text, limits);
    }
    let structured = collect_response_text(Some(raw));
    if !structured.is_empty() {
        return enforce_content_bound(&structured, limits);
    }
    let serialized = serde_json::to_string(raw).unwrap_or_default();
    enforce_content_bound(&serialized, limits)
}

fn join_text_blocks(blocks: &[MessageContentBlock]) -> String {
    let mut out = String::new();
    for block in blocks {
        if let MessageContentBlock::Text { text } = block {
            out.push_str(text);
        }
    }
    out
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
