//! Behavior tests for external session importers (`@claude`, `@codex`, `@agy`) and offline
//! zero-XSS HTML export.

use std::fs;

use oms_platform_fs_safe::ConfinedRoot;
use oms_session_ops::{
    ExportThemeMode, ForeignSource, HtmlExportOptions, ImportLimits, ImportMetadataHint,
    ImportedBranch, ImportedBranchId, ImportedMessage, ImportedMessageId, ImportedSession,
    ImportedSessionId, MessageContentBlock, MessageRole, SessionOpsError, SubagentTrace,
    ThemeTokens, detect_foreign_source, escape_html_attr, escape_html_text,
    escape_json_for_script_tag, export_session_to_html, import_session_from_bytes,
    import_session_from_confined_root, import_session_from_path, import_session_from_str,
    validate_css_token_value, write_session_html_file,
};
use serde_json::json;
use tempfile::TempDir;

const CLAUDE_SAMPLE_JSONL: &str = r#"{"type":"user","uuid":"u-root","parentUuid":null,"sessionId":"claude-sess-alpha","cwd":"/home/alice/project","timestamp":"2026-12-20T10:00:00Z","message":{"role":"user","content":"Inspect src/main.rs for bugs"}}
{"type":"user","uuid":"u-meta","parentUuid":"u-root","timestamp":"2026-12-20T10:00:01Z","message":{"role":"user","content":"<system-reminder>Internal context note</system-reminder>"}}
{"type":"assistant","uuid":"a-tool","parentUuid":"u-meta","timestamp":"2026-12-20T10:00:02Z","message":{"role":"assistant","model":"claude-sonnet-4-5","stop_reason":"tool_use","usage":{"input_tokens":120,"output_tokens":45,"cache_read_input_tokens":30,"cache_creation_input_tokens":5},"content":[{"type":"thinking","thinking":"I should read src/main.rs first."},{"type":"text","text":"Reading the file now."},{"type":"tool_use","id":"toolu_read_alpha","name":"read","input":{"path":"src/main.rs"}}]}}
{"type":"user","uuid":"u-tool-res","parentUuid":"a-tool","timestamp":"2026-12-20T10:00:03Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_read_alpha","content":"fn main() {}","is_error":false}]}}
{"type":"user","uuid":"u-bash-in","parentUuid":"u-tool-res","timestamp":"2026-12-20T10:00:04Z","message":{"role":"user","content":"<bash-input>cargo test</bash-input>"}}
{"type":"user","uuid":"u-bash-out","parentUuid":"u-bash-in","timestamp":"2026-12-20T10:00:05Z","message":{"role":"user","content":"<bash-stdout>ok 12 passed</bash-stdout>"}}
{"type":"assistant","uuid":"a-branch-alt","parentUuid":"u-tool-res","timestamp":"2026-12-20T10:00:06Z","message":{"role":"assistant","model":"claude-sonnet-4-5","stop_reason":"end_turn","content":[{"type":"text","text":"Alternative branch reply."}]}}
{"type":"custom-title","customTitle":"Bug Hunt Session"}
"#;

const CODEX_SAMPLE_JSONL: &str = r#"{"type":"session_meta","timestamp":"2026-12-21T08:00:00Z","payload":{"id":"codex-sess-beta","cwd":"/home/bob/service","timestamp":"2026-12-21T08:00:00Z"}}
{"type":"turn_context","timestamp":"2026-12-21T08:00:01Z","payload":{"model":"gpt-5.2-codex"}}
{"type":"event_msg","timestamp":"2026-12-21T08:00:02Z","payload":{"type":"user_message","message":"Run unit tests and summarize"}}
{"type":"response_item","timestamp":"2026-12-21T08:00:02Z","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Run unit tests and summarize"}]}}
{"type":"response_item","timestamp":"2026-12-21T08:00:03Z","payload":{"type":"reasoning","summary":[{"type":"summary_text","text":"Executing cargo test via local shell."}]}}
{"type":"response_item","timestamp":"2026-12-21T08:00:04Z","payload":{"type":"function_call","call_id":"call_shell_alpha","name":"bash","arguments":"{\"command\":\"cargo test\"}"}}
{"type":"response_item","timestamp":"2026-12-21T08:00:05Z","payload":{"type":"function_call_output","call_id":"call_shell_alpha","output":"test result: ok. 5 passed"}}
{"type":"response_item","timestamp":"2026-12-21T08:00:06Z","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"All 5 unit tests passed."}]}}
{"type":"event_msg","timestamp":"2026-12-21T08:00:07Z","payload":{"type":"thread_name_updated","thread_name":"Codex Test Run"}}
{"type":"event_msg","timestamp":"2026-12-21T08:00:08Z","payload":{"type":"thread_rolled_back","num_turns":1}}
{"type":"response_item","timestamp":"2026-12-21T08:00:09Z","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Try integration tests instead"}]}}
{"type":"compacted","timestamp":"2026-12-21T08:00:10Z","payload":{"message":"Prior turn summarized."}}
"#;

const ANTIGRAVITY_SAMPLE_JSONL: &str = r#"{"step_index":3,"type":"EXECUTION_RESULT","source":"MODEL","status":"DONE","created_at":"2026-12-22T12:00:03Z","content":"Step Id: 3\nCreated At: 2026-12-22T12:00:03Z\nCompleted At: 2026-12-22T12:00:04Z\nFound 4 matching symbols"}
{"step_index":1,"type":"USER_INPUT","source":"USER","created_at":"2026-12-22T12:00:00Z","conversation_id":"agy-conv-gamma","workspace":"/home/carol/workspace","title":"Antigravity Audit","content":"<USER_REQUEST>\nFind all parser entrypoints\n</USER_REQUEST>"}
{"step_index":2,"type":"PLANNER_RESPONSE","source":"MODEL","status":"DONE","created_at":"2026-12-22T12:00:01Z","model":"gemini-3-pro","thinking":"Search the codebase with grep.","content":"Searching for parser entrypoints.","input_tokens":500,"output_tokens":120,"cache_read_tokens":80,"tool_calls":[{"name":"grep","args":{"query":"fn parse"}}]}
{"step_index":4,"type":"CHECKPOINT","created_at":"2026-12-22T12:00:05Z","content":"Completed parser discovery phase."}
"#;

#[test]
fn claude_jsonl_import_preserves_messages_tools_bash_and_branches() {
    assert_eq!(
        detect_foreign_source(CLAUDE_SAMPLE_JSONL),
        Some(ForeignSource::Claude)
    );
    assert_eq!(
        ForeignSource::parse_tag("@claude").unwrap(),
        ForeignSource::Claude
    );

    let session = import_session_from_str(
        ForeignSource::Claude,
        CLAUDE_SAMPLE_JSONL,
        &ImportLimits::default(),
        &ImportMetadataHint::default(),
    )
    .expect("Claude JSONL should import cleanly");

    assert_eq!(session.id.as_str(), "claude-sess-alpha");
    assert_eq!(session.title.as_deref(), Some("Bug Hunt Session"));
    assert_eq!(session.cwd.as_deref(), Some("/home/alice/project"));
    assert_eq!(session.branches.len(), 2);

    // Check assistant usage checked sum (120 + 45 + 30 + 5 = 200) and paired tool_result name.
    let assistant = session
        .messages
        .iter()
        .find(|msg| msg.role == MessageRole::Assistant && msg.usage.is_some())
        .expect("assistant message with usage should exist");
    assert_eq!(assistant.usage.unwrap().total_tokens, 200);

    let tool_result = session
        .messages
        .iter()
        .find(|msg| msg.role == MessageRole::ToolResult)
        .expect("tool result message should exist");
    assert!(matches!(
        tool_result.blocks.first(),
        Some(MessageContentBlock::ToolResult { tool_name, output, is_error: false, .. })
            if tool_name == "read" && output == "fn main() {}"
    ));

    // Check bash input + stdout folded into one BashExecution message.
    let bash_msgs: Vec<&ImportedMessage> = session
        .messages
        .iter()
        .filter(|msg| msg.role == MessageRole::BashExecution)
        .collect();
    assert_eq!(bash_msgs.len(), 1);
    assert_eq!(bash_msgs[0].blocks.len(), 2);

    // Harness `<system-reminder>` turn should be marked meta.
    assert!(session.messages.iter().any(|msg| msg.is_meta));
}

#[test]
fn codex_jsonl_import_deduplicates_events_and_forks_on_rollback() {
    assert_eq!(
        detect_foreign_source(CODEX_SAMPLE_JSONL),
        Some(ForeignSource::Codex)
    );
    assert_eq!(
        ForeignSource::parse_tag("@codex").unwrap(),
        ForeignSource::Codex
    );

    let session = import_session_from_str(
        ForeignSource::Codex,
        CODEX_SAMPLE_JSONL,
        &ImportLimits::default(),
        &ImportMetadataHint::default(),
    )
    .expect("Codex JSONL should import cleanly");

    assert_eq!(session.id.as_str(), "codex-sess-beta");
    assert_eq!(session.title.as_deref(), Some("Codex Test Run"));
    assert_eq!(session.cwd.as_deref(), Some("/home/bob/service"));
    assert_eq!(session.branches.len(), 2);
    assert_eq!(session.active_branch_id.as_str(), "rollback-1");

    // Duplicate `user_message` event matching canonical `response_item` must not double-emit.
    let first_prompt_matches = session
        .messages
        .iter()
        .filter(|msg| msg.plain_text().contains("Run unit tests and summarize"))
        .count();
    assert_eq!(first_prompt_matches, 1);

    // Paired tool result inherits tool name `bash` from `function_call`.
    let tool_res = session
        .messages
        .iter()
        .find(|msg| msg.role == MessageRole::ToolResult)
        .expect("Codex tool result should exist");
    assert!(matches!(
        tool_res.blocks.first(),
        Some(MessageContentBlock::ToolResult { tool_name, .. }) if tool_name == "bash"
    ));

    // Compaction entry preserved.
    assert!(
        session
            .messages
            .iter()
            .any(|msg| msg.role == MessageRole::Compaction)
    );
}

#[test]
fn antigravity_jsonl_import_orders_steps_and_pairs_model_tool_outputs() {
    assert_eq!(
        detect_foreign_source(ANTIGRAVITY_SAMPLE_JSONL),
        Some(ForeignSource::Antigravity)
    );
    assert_eq!(
        ForeignSource::parse_tag("@agy").unwrap(),
        ForeignSource::Antigravity
    );

    let session = import_session_from_str(
        ForeignSource::Antigravity,
        ANTIGRAVITY_SAMPLE_JSONL,
        &ImportLimits::default(),
        &ImportMetadataHint::default(),
    )
    .expect("Antigravity JSONL should import cleanly");

    assert_eq!(session.id.as_str(), "agy-conv-gamma");
    assert_eq!(session.title.as_deref(), Some("Antigravity Audit"));
    assert_eq!(session.cwd.as_deref(), Some("/home/carol/workspace"));
    assert_eq!(session.messages.len(), 4);

    // First message is step 1 USER_INPUT with `<USER_REQUEST>` wrapper stripped.
    assert_eq!(session.messages[0].role, MessageRole::User);
    assert_eq!(
        session.messages[0].plain_text(),
        "Find all parser entrypoints"
    );

    // Second message is PLANNER_RESPONSE with thinking + usage.
    assert_eq!(session.messages[1].role, MessageRole::Assistant);
    assert_eq!(session.messages[1].usage.unwrap().total_tokens, 700);

    // Third message is paired MODEL tool output with bookkeeping header stripped.
    assert_eq!(session.messages[2].role, MessageRole::ToolResult);
    assert!(matches!(
        session.messages[2].blocks.first(),
        Some(MessageContentBlock::ToolResult { tool_name, output, .. })
            if tool_name == "grep" && output == "Found 4 matching symbols"
    ));

    // Fourth message is CHECKPOINT compaction.
    assert_eq!(session.messages[3].role, MessageRole::Compaction);
}

#[test]
fn importers_enforce_bounded_size_and_confined_file_reads() {
    let tiny_limits = ImportLimits {
        max_input_bytes: 64,
        ..ImportLimits::default()
    };
    let err = import_session_from_str(
        ForeignSource::Claude,
        CLAUDE_SAMPLE_JSONL,
        &tiny_limits,
        &ImportMetadataHint::default(),
    )
    .expect_err("oversized transcript must fail closed");
    assert!(matches!(
        err,
        SessionOpsError::LimitExceeded {
            resource: "import_input_bytes",
            ..
        }
    ));

    let temp_dir = TempDir::new().expect("tempdir");
    let file_path = temp_dir.path().join("sample.jsonl");
    fs::write(&file_path, CODEX_SAMPLE_JSONL).expect("write transcript");

    let from_path =
        import_session_from_path(ForeignSource::Codex, &file_path, &ImportLimits::default())
            .expect("regular file import should succeed");
    assert_eq!(from_path.id.as_str(), "codex-sess-beta");

    let root = ConfinedRoot::open(temp_dir.path()).expect("confined root");
    let from_root = import_session_from_confined_root(
        ForeignSource::Codex,
        &root,
        "sample.jsonl",
        &ImportLimits::default(),
    )
    .expect("confined root import should succeed");
    assert_eq!(from_root.id.as_str(), "codex-sess-beta");

    #[cfg(unix)]
    {
        let link_path = temp_dir.path().join("link.jsonl");
        std::os::unix::fs::symlink(&file_path, &link_path).expect("create symlink");
        let sym_err =
            import_session_from_path(ForeignSource::Codex, &link_path, &ImportLimits::default())
                .expect_err("symlink transcript must be refused");
        assert!(matches!(sym_err, SessionOpsError::SecurityPolicy(_)));
    }
}

#[test]
fn html_export_renders_offline_themed_viewer_with_branches_tools_and_subagents() {
    let mut session = import_session_from_str(
        ForeignSource::Claude,
        CLAUDE_SAMPLE_JSONL,
        &ImportLimits::default(),
        &ImportMetadataHint::default(),
    )
    .expect("import sample");

    session.subagent_traces.push(SubagentTrace {
        trace_id: "sub-audit".to_owned(),
        agent_name: "Security Reviewer".to_owned(),
        parent_message_id: Some(session.messages[0].id.clone()),
        started_at_ms: 1_766_224_802_000,
        finished_at_ms: Some(1_766_224_804_500),
        status: "completed".to_owned(),
        summary: Some("Verified zero unsafe blocks.".to_owned()),
        messages: Vec::new(),
    });

    let options = HtmlExportOptions {
        theme_mode: ExportThemeMode::Dark,
        ..HtmlExportOptions::default()
    };
    let html = export_session_to_html(&session, &options).expect("export HTML");

    assert!(html.contains("data-theme=\"dark\""));
    assert!(html.contains("oms-theme-toggle"));
    assert!(html.contains("branch-switcher"));
    assert!(html.contains("details class=\"tool-card\""));
    assert!(html.contains("subagent-timeline"));
    assert!(html.contains("Security Reviewer"));
    assert!(html.contains("Content-Security-Policy"));
    // Zero external CDN references!
    assert!(!html.contains("https://"));
    assert!(!html.contains("http://"));
    assert!(!html.contains("<script src="));
    assert!(!html.contains("<link rel=\"stylesheet\""));

    let temp_dir = TempDir::new().expect("tempdir");
    let out_file = temp_dir.path().join("export.html");
    let written = write_session_html_file(&session, &out_file, &options).expect("write HTML");
    assert_eq!(written, html.len());
    assert_eq!(fs::read_to_string(&out_file).expect("read HTML"), html);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&out_file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn html_export_escapes_xss_payloads_across_html_attributes_json_and_css() {
    let xss_script = "</script><script>alert('xss')</script>";
    let xss_attr = "\" autofocus onfocus=\"alert(1)\" x=\"";
    let xss_img = "<img src=x onerror=alert(1)><!--\u{2028}\u{2029}";

    assert!(!escape_html_text(xss_script).contains("<script>"));
    assert!(!escape_html_attr(xss_attr).contains('"'));

    let escaped_json =
        escape_json_for_script_tag(&json!({ "evil": xss_script, "comment": xss_img }))
            .expect("escape JSON");
    assert!(!escaped_json.contains("</script>"));
    assert!(!escaped_json.contains("<!--"));
    assert!(!escaped_json.contains('\u{2028}'));
    assert!(!escaped_json.contains('\u{2029}'));
    assert!(escaped_json.contains("\\u003c/script\\u003e"));

    let branch_id = ImportedBranchId::new("main").expect("branch id");
    let msg_id = ImportedMessageId::new("msg-xss").expect("msg id");
    let hostile_session = ImportedSession {
        id: ImportedSessionId::new("sess-xss").expect("session id"),
        source: ForeignSource::Claude,
        title: Some(format!("{xss_script} {xss_img}")),
        cwd: Some(format!("/tmp/{xss_attr}")),
        created_at_ms: 1_700_000_000_000,
        modified_at_ms: 1_700_000_001_000,
        forked_from: None,
        messages: vec![ImportedMessage {
            id: msg_id.clone(),
            parent_id: None,
            branch_id: branch_id.clone(),
            role: MessageRole::Assistant,
            timestamp_ms: 1_700_000_000_500,
            model: Some(xss_img.to_owned()),
            stop_reason: Some("stop".to_owned()),
            blocks: vec![
                MessageContentBlock::Text {
                    text: xss_script.to_owned(),
                },
                MessageContentBlock::ToolUse {
                    call_id: xss_attr.to_owned(),
                    name: xss_img.to_owned(),
                    arguments: json!({ "payload": xss_script }),
                },
            ],
            usage: None,
            is_meta: false,
            error_message: Some(xss_img.to_owned()),
        }],
        branches: vec![ImportedBranch {
            id: branch_id.clone(),
            name: xss_script.to_owned(),
            fork_from_message_id: None,
            head_message_id: Some(msg_id),
            message_count: 1,
        }],
        active_branch_id: branch_id,
        subagent_traces: Vec::new(),
        warnings: Vec::new(),
    };

    let html = export_session_to_html(&hostile_session, &HtmlExportOptions::default())
        .expect("export hostile session");
    let (dom_part, script_tail) = html
        .split_once("<script id=\"oms-session-data\" type=\"application/json\">")
        .expect("embedded JSON script tag must exist");
    let (json_payload, _) = script_tail
        .split_once("</script>")
        .expect("closing script tag must exist");

    assert!(!dom_part.contains("<script>alert"));
    assert!(!dom_part.contains("<img src=x"));
    assert!(!dom_part.contains("\" autofocus onfocus="));
    assert!(!json_payload.contains('<'));
    assert!(!json_payload.contains('>'));
    assert!(!json_payload.contains('&'));
    assert!(!json_payload.contains('\u{2028}'));
    assert!(!json_payload.contains('\u{2029}'));
    let roundtrip: ImportedSession =
        serde_json::from_str(json_payload).expect("embedded JSON payload must round-trip cleanly");
    assert_eq!(roundtrip.id, hostile_session.id);

    // Malicious CSS token values must fail closed.
    let mut bad_tokens = ThemeTokens::oms_dark();
    bad_tokens.bg = "#000; } body { background: url(https://evil.example/a.png);".to_owned();
    let css_err = validate_css_token_value("--bg", &bad_tokens.bg)
        .expect_err("CSS injection token must fail closed");
    assert!(matches!(css_err, SessionOpsError::SecurityPolicy(_)));

    let bad_opts = HtmlExportOptions {
        dark_tokens: bad_tokens,
        ..HtmlExportOptions::default()
    };
    let export_err = export_session_to_html(&hostile_session, &bad_opts)
        .expect_err("export with injected CSS token must fail closed");
    assert!(matches!(export_err, SessionOpsError::SecurityPolicy(_)));
}

#[test]
fn importers_handle_pretty_printed_json_duplicate_steps_user_request_newlines_and_multibyte_ids() {
    // 1. Antigravity: leading newline without trailing newline in `<USER_REQUEST>` + duplicate
    //    `step_index` entries must both be preserved.
    let agy_pretty = r#"{
  "entries": [
    {
      "step_index": 1,
      "type": "USER_INPUT",
      "source": "USER",
      "created_at": "2026-12-22T12:00:00Z",
      "conversation_id": "agy-pretty",
      "content": "<USER_REQUEST>\nOnly leading newline"
    },
    {
      "step_index": 2,
      "type": "PLANNER_RESPONSE",
      "source": "MODEL",
      "status": "DONE",
      "created_at": "2026-12-22T12:00:01Z",
      "content": "First step 2 response"
    },
    {
      "step_index": 2,
      "type": "PLANNER_RESPONSE",
      "source": "MODEL",
      "status": "DONE",
      "created_at": "2026-12-22T12:00:02Z",
      "content": "Second duplicate step 2 response"
    }
  ]
}"#;
    // Close `<USER_REQUEST>` tag cleanly in the fixture.
    let agy_pretty = agy_pretty.replace(
        "Only leading newline",
        "Only leading newline</USER_REQUEST>",
    );

    assert_eq!(
        detect_foreign_source(&agy_pretty),
        Some(ForeignSource::Antigravity)
    );
    let agy_session = import_session_from_str(
        ForeignSource::Antigravity,
        &agy_pretty,
        &ImportLimits::default(),
        &ImportMetadataHint::default(),
    )
    .expect("pretty-printed wrapped JSON must parse");
    assert_eq!(agy_session.messages.len(), 3);
    assert_eq!(agy_session.messages[0].plain_text(), "Only leading newline");
    assert_eq!(
        agy_session.messages[1].plain_text(),
        "First step 2 response"
    );
    assert_eq!(
        agy_session.messages[2].plain_text(),
        "Second duplicate step 2 response"
    );

    // 2. Multiple concatenated multi-line pretty-printed JSON objects.
    let concatenated_pretty = r#"{
  "type": "user",
  "uuid": "u-pretty-a",
  "sessionId": "pretty-concat",
  "timestamp": "2026-12-20T10:00:00Z",
  "message": {
    "role": "user",
    "content": "First pretty record"
  }
}
{
  "type": "assistant",
  "uuid": "a-pretty-b",
  "parentUuid": "u-pretty-a",
  "timestamp": "2026-12-20T10:00:01Z",
  "message": {
    "role": "assistant",
    "content": [{ "type": "text", "text": "Second pretty record" }]
  }
}"#;
    assert_eq!(
        detect_foreign_source(concatenated_pretty),
        Some(ForeignSource::Claude)
    );
    let pretty_claude = import_session_from_str(
        ForeignSource::Claude,
        concatenated_pretty,
        &ImportLimits::default(),
        &ImportMetadataHint::default(),
    )
    .expect("concatenated pretty-printed JSON objects must parse");
    assert_eq!(pretty_claude.messages.len(), 2);

    // 3. Multi-byte UTF-8 UUID > 256 bytes and space near truncation boundary + collision.
    let multibyte_uuid = format!("{} {} tail", "🚀".repeat(48), "   ");
    let claude_multibyte = format!(
        "{}\n{}\n",
        json!({
            "type": "user",
            "uuid": multibyte_uuid,
            "sessionId": "utf8-id-sess",
            "timestamp": "2026-12-20T10:00:00Z",
            "message": { "role": "user", "content": "First turn" }
        }),
        json!({
            "type": "user",
            "uuid": multibyte_uuid,
            "sessionId": "utf8-id-sess",
            "timestamp": "2026-12-20T10:00:01Z",
            "message": { "role": "user", "content": "Second turn" }
        })
    );
    let mb_session = import_session_from_str(
        ForeignSource::Claude,
        &claude_multibyte,
        &ImportLimits::default(),
        &ImportMetadataHint::default(),
    )
    .expect("multibyte UUID with whitespace near truncation must import cleanly");
    assert_eq!(mb_session.messages.len(), 2);
    assert_ne!(mb_session.messages[0].id, mb_session.messages[1].id);
    for msg in &mb_session.messages {
        assert!(msg.id.as_str().len() <= 256);
        assert_eq!(msg.id.as_str().trim(), msg.id.as_str());
    }

    // 4. import_session_from_path refuses symlinked parent/grandparent directories.
    #[cfg(unix)]
    {
        let temp_dir = TempDir::new().expect("tempdir");
        let real_parent = temp_dir.path().join("real");
        let sub = real_parent.join("sub");
        fs::create_dir_all(&sub).expect("create sub");
        fs::write(sub.join("sample.jsonl"), CODEX_SAMPLE_JSONL).expect("write");
        let sym_parent = temp_dir.path().join("sym-parent");
        std::os::unix::fs::symlink(&real_parent, &sym_parent).expect("symlink parent");
        let err = import_session_from_path(
            ForeignSource::Codex,
            &sym_parent.join("sub").join("sample.jsonl"),
            &ImportLimits::default(),
        )
        .expect_err("symlinked parent directory must fail closed");
        assert!(matches!(err, SessionOpsError::SecurityPolicy(_)));
    }
}

#[test]
fn html_export_excludes_thinking_and_subagent_traces_from_embedded_json_when_disabled() {
    let branch_id = ImportedBranchId::new("main").expect("branch id");
    let msg_id = ImportedMessageId::new("msg-main").expect("msg id");
    let sub_msg_id = ImportedMessageId::new("msg-sub").expect("sub msg id");
    let session = ImportedSession {
        id: ImportedSessionId::new("sess-filter").expect("session id"),
        source: ForeignSource::Claude,
        title: Some("Filtering Test".to_owned()),
        cwd: Some("/workspace/app".to_owned()),
        created_at_ms: 1_760_000_000_000,
        modified_at_ms: 1_760_000_005_000,
        forked_from: None,
        messages: vec![ImportedMessage {
            id: msg_id.clone(),
            parent_id: None,
            branch_id: branch_id.clone(),
            role: MessageRole::Assistant,
            timestamp_ms: 1_760_000_001_000,
            model: Some("claude-sonnet-4-5".to_owned()),
            stop_reason: Some("stop".to_owned()),
            blocks: vec![
                MessageContentBlock::Thinking {
                    thinking: "EXCLUDED_MAIN_THINKING_SENTINEL".to_owned(),
                },
                MessageContentBlock::Text {
                    text: "VISIBLE_MAIN_ANSWER_SENTINEL".to_owned(),
                },
            ],
            usage: None,
            is_meta: false,
            error_message: None,
        }],
        branches: vec![ImportedBranch {
            id: branch_id.clone(),
            name: "main".to_owned(),
            fork_from_message_id: None,
            head_message_id: Some(msg_id.clone()),
            message_count: 1,
        }],
        active_branch_id: branch_id.clone(),
        subagent_traces: vec![SubagentTrace {
            trace_id: "trace-secret-sentinel".to_owned(),
            agent_name: "ExcludedSubagentName".to_owned(),
            parent_message_id: Some(msg_id),
            started_at_ms: 1_760_000_002_000,
            finished_at_ms: Some(1_760_000_004_000),
            status: "completed".to_owned(),
            summary: Some("EXCLUDED_SUBAGENT_SUMMARY_SENTINEL".to_owned()),
            messages: vec![ImportedMessage {
                id: sub_msg_id,
                parent_id: None,
                branch_id,
                role: MessageRole::Assistant,
                timestamp_ms: 1_760_000_003_000,
                model: None,
                stop_reason: None,
                blocks: vec![
                    MessageContentBlock::Thinking {
                        thinking: "EXCLUDED_SUBAGENT_THINKING_SENTINEL".to_owned(),
                    },
                    MessageContentBlock::Text {
                        text: "VISIBLE_SUBAGENT_BODY_SENTINEL".to_owned(),
                    },
                ],
                usage: None,
                is_meta: false,
                error_message: None,
            }],
        }],
        warnings: Vec::new(),
    };

    let extract_embedded_session = |html: &str| -> ImportedSession {
        let (_, tail) = html
            .split_once("<script id=\"oms-session-data\" type=\"application/json\">")
            .expect("embedded JSON script tag");
        let (json_str, _) = tail.split_once("</script>").expect("closing script tag");
        serde_json::from_str(json_str).expect("embedded JSON deserializes")
    };

    // Exclude thinking blocks while keeping subagent traces.
    let no_thinking_html = export_session_to_html(
        &session,
        &HtmlExportOptions {
            include_thinking: false,
            include_subagent_traces: true,
            ..HtmlExportOptions::default()
        },
    )
    .expect("export without thinking");
    assert!(!no_thinking_html.contains("EXCLUDED_MAIN_THINKING_SENTINEL"));
    assert!(!no_thinking_html.contains("EXCLUDED_SUBAGENT_THINKING_SENTINEL"));
    assert!(no_thinking_html.contains("VISIBLE_MAIN_ANSWER_SENTINEL"));
    assert!(no_thinking_html.contains("VISIBLE_SUBAGENT_BODY_SENTINEL"));
    let embedded_no_thinking = extract_embedded_session(&no_thinking_html);
    assert!(
        embedded_no_thinking.messages[0]
            .blocks
            .iter()
            .all(|block| !matches!(block, MessageContentBlock::Thinking { .. }))
    );
    assert!(
        embedded_no_thinking.subagent_traces[0].messages[0]
            .blocks
            .iter()
            .all(|block| !matches!(block, MessageContentBlock::Thinking { .. }))
    );

    // Keep thinking blocks while excluding subagent traces.
    let no_traces_html = export_session_to_html(
        &session,
        &HtmlExportOptions {
            include_thinking: true,
            include_subagent_traces: false,
            ..HtmlExportOptions::default()
        },
    )
    .expect("export without subagent traces");
    assert!(no_traces_html.contains("EXCLUDED_MAIN_THINKING_SENTINEL"));
    for leaked in [
        "trace-secret-sentinel",
        "ExcludedSubagentName",
        "EXCLUDED_SUBAGENT_SUMMARY_SENTINEL",
        "EXCLUDED_SUBAGENT_THINKING_SENTINEL",
        "VISIBLE_SUBAGENT_BODY_SENTINEL",
    ] {
        assert!(
            !no_traces_html.contains(leaked),
            "excluded subagent trace leaked `{leaked}` into HTML"
        );
    }
    let embedded_no_traces = extract_embedded_session(&no_traces_html);
    assert_eq!(embedded_no_traces.subagent_traces.len(), 0);

    // Exclude both thinking blocks and subagent traces.
    let stripped_html = export_session_to_html(
        &session,
        &HtmlExportOptions {
            include_thinking: false,
            include_subagent_traces: false,
            ..HtmlExportOptions::default()
        },
    )
    .expect("export with both excluded");
    assert!(!stripped_html.contains("EXCLUDED_MAIN_THINKING_SENTINEL"));
    assert!(!stripped_html.contains("EXCLUDED_SUBAGENT_SUMMARY_SENTINEL"));
    assert!(stripped_html.contains("VISIBLE_MAIN_ANSWER_SENTINEL"));
}

#[test]
fn css_token_validator_rejects_external_resource_functions_urls_and_unbalanced_delimiters() {
    let rejected_values = [
        "image-set(\"https://evil.example/leak.png\" 1x)",
        "image-set(\"relative.png\" 1x)",
        "-webkit-image-set(\"https://evil.example/leak.png\" 1x)",
        "-webkit-image-set(\"relative.png\" 1x)",
        "src(\"https://evil.example/font.woff2\")",
        "src(\"relative.woff2\")",
        "image(\"relative.png\")",
        "cross-fade(50% \"a.png\", \"b.png\")",
        "https://evil.example/leak.png",
        "http://evil.example/leak.png",
        "//evil.example/leak.png",
        "data:image/svg+xml,<svg/>",
        "\"unclosed double quote",
        "'unclosed single quote",
        "ui-monospace, \"SF Mono",
        "rgba(255, 0, 0, 0.5",
        "rgba(255, 0, 0, 0.5))",
        "@charset \"utf-8\"",
        "custom-loader(foo)",
    ];

    for bad_value in rejected_values {
        let Err(err) = validate_css_token_value("--bg", bad_value) else {
            panic!("CSS token `{bad_value}` must fail closed");
        };
        assert!(
            matches!(err, SessionOpsError::SecurityPolicy(_)),
            "expected SecurityPolicy for `{bad_value}`, got {err:?}"
        );
    }

    let allowed_values = [
        "#000000",
        "rgba(237, 74, 191, 0.14)",
        "oklch(0.7 0.15 320 / 0.8)",
        "color-mix(in srgb, #f068c8 40%, transparent)",
        "ui-monospace, 'JetBrains Mono', \"SF Mono\", monospace",
        "linear-gradient(135deg, #111111, #222222)",
    ];
    for good_value in allowed_values {
        validate_css_token_value("--accent", good_value)
            .unwrap_or_else(|err| panic!("legitimate CSS token `{good_value}` must pass: {err}"));
    }

    // Confirm export_session_to_html rejects hostile CSS token values end-to-end.
    let session = import_session_from_str(
        ForeignSource::Claude,
        CLAUDE_SAMPLE_JSONL,
        &ImportLimits::default(),
        &ImportMetadataHint::default(),
    )
    .expect("import");
    let mut bad_light = ThemeTokens::oms_light();
    bad_light.bg = "image-set(\"https://evil.example/leak.png\" 1x)".to_owned();
    let export_err = export_session_to_html(
        &session,
        &HtmlExportOptions {
            light_tokens: bad_light,
            ..HtmlExportOptions::default()
        },
    )
    .expect_err("export with image-set CSS token must fail closed");
    assert!(matches!(export_err, SessionOpsError::SecurityPolicy(_)));
}

#[test]
fn html_export_file_writer_refuses_symlinked_grandparent_parent_and_leaf_targets() {
    #[cfg(unix)]
    {
        let session = import_session_from_str(
            ForeignSource::Claude,
            CLAUDE_SAMPLE_JSONL,
            &ImportLimits::default(),
            &ImportMetadataHint::default(),
        )
        .expect("import sample session");
        let options = HtmlExportOptions::default();

        let temp_dir = TempDir::new().expect("tempdir");
        let real_root = temp_dir.path().join("real-root");
        let nested_exports = real_root.join("level-one").join("exports");
        fs::create_dir_all(&nested_exports).expect("create exports dir");
        let real_report = nested_exports.join("session.html");
        fs::write(&real_report, b"original-untouched-report").expect("seed original report");

        // 1. Symlinked grandparent directory must fail closed without touching target or leaving
        //    temporary files.
        let sym_grandparent = temp_dir.path().join("sym-grandparent");
        std::os::unix::fs::symlink(&real_root, &sym_grandparent)
            .expect("create symlinked grandparent");
        let gp_err = write_session_html_file(
            &session,
            &sym_grandparent
                .join("level-one")
                .join("exports")
                .join("session.html"),
            &options,
        )
        .expect_err("HTML export through symlinked grandparent must fail closed");
        assert!(matches!(gp_err, SessionOpsError::SecurityPolicy(_)));
        assert_eq!(
            fs::read(&real_report).expect("read original report"),
            b"original-untouched-report"
        );
        let entries: Vec<_> = fs::read_dir(&nested_exports)
            .expect("read exports dir")
            .collect::<Result<Vec<_>, _>>()
            .expect("dir entries");
        assert_eq!(entries.len(), 1, "rejected write must leave no temp files");

        // 2. Symlinked parent directory must fail closed.
        let sym_parent = temp_dir.path().join("sym-parent");
        std::os::unix::fs::symlink(&nested_exports, &sym_parent).expect("create symlinked parent");
        let parent_err =
            write_session_html_file(&session, &sym_parent.join("session.html"), &options)
                .expect_err("HTML export through symlinked parent must fail closed");
        assert!(matches!(parent_err, SessionOpsError::SecurityPolicy(_)));
        assert_eq!(
            fs::read(&real_report).expect("read original report"),
            b"original-untouched-report"
        );

        // 3. Symlinked leaf (pointing to existing file or dangling) must fail closed.
        let sym_leaf = temp_dir.path().join("sym-leaf.html");
        std::os::unix::fs::symlink(&real_report, &sym_leaf).expect("create leaf symlink");
        let leaf_err = write_session_html_file(&session, &sym_leaf, &options)
            .expect_err("HTML export to symlinked leaf must fail closed");
        assert!(matches!(leaf_err, SessionOpsError::SecurityPolicy(_)));
        assert_eq!(
            fs::read(&real_report).expect("read original report"),
            b"original-untouched-report"
        );

        let dangling_target = temp_dir.path().join("must-never-exist.html");
        let dangling_leaf = temp_dir.path().join("dangling-leaf.html");
        std::os::unix::fs::symlink(&dangling_target, &dangling_leaf)
            .expect("create dangling leaf symlink");
        let dangling_err = write_session_html_file(&session, &dangling_leaf, &options)
            .expect_err("HTML export to dangling symlink must fail closed");
        assert!(matches!(dangling_err, SessionOpsError::SecurityPolicy(_)));
        assert!(
            !dangling_target.exists(),
            "rejected dangling symlink write must never create target"
        );
    }
}

#[test]
fn html_export_renders_oms_source_and_round_trips_embedded_json() {
    assert_eq!(ForeignSource::Oms.display_name(), "OMS");
    assert_eq!(ForeignSource::Oms.tag(), "@oms");
    assert_eq!(ForeignSource::Oms.slug(), "oms");
    assert_eq!(ForeignSource::Oms.to_string(), "@oms");
    assert_eq!(
        ForeignSource::parse_tag("@oms").expect("parse @oms tag"),
        ForeignSource::Oms
    );
    assert_eq!(
        ForeignSource::parse_tag("oms").expect("parse oms slug"),
        ForeignSource::Oms
    );
    assert_eq!(
        ForeignSource::parse_tag("  OMS  ").expect("parse uppercase OMS tag"),
        ForeignSource::Oms
    );

    let branch_id = ImportedBranchId::new("branch-1").expect("branch id");
    let msg_id = ImportedMessageId::new("m-1").expect("msg id");
    let oms_session = ImportedSession {
        id: ImportedSessionId::new("sess-42").expect("session id"),
        source: ForeignSource::Oms,
        title: Some("Native OMS Session".to_owned()),
        cwd: Some("/workspace/oms".to_owned()),
        created_at_ms: 1_766_300_000_000,
        modified_at_ms: 1_766_300_005_000,
        forked_from: None,
        messages: vec![ImportedMessage {
            id: msg_id.clone(),
            parent_id: None,
            branch_id: branch_id.clone(),
            role: MessageRole::User,
            timestamp_ms: 1_766_300_001_000,
            model: None,
            stop_reason: None,
            blocks: vec![MessageContentBlock::Text {
                text: "Verify OMS native HTML export source label.".to_owned(),
            }],
            usage: None,
            is_meta: false,
            error_message: None,
        }],
        branches: vec![ImportedBranch {
            id: branch_id.clone(),
            name: "Branch 1".to_owned(),
            fork_from_message_id: None,
            head_message_id: Some(msg_id),
            message_count: 1,
        }],
        active_branch_id: branch_id,
        subagent_traces: Vec::new(),
        warnings: Vec::new(),
    };

    let options = HtmlExportOptions::default();
    let html = export_session_to_html(&oms_session, &options).expect("export native OMS HTML");
    assert!(html.contains("<span>Source: OMS</span>"));
    assert!(!html.contains("Source: Claude Code"));

    let (_, script_tail) = html
        .split_once("<script id=\"oms-session-data\" type=\"application/json\">")
        .expect("embedded JSON script tag must exist");
    let (json_payload, _) = script_tail
        .split_once("</script>")
        .expect("closing script tag must exist");
    assert!(json_payload.contains("\"source\":\"oms\""));
    let roundtrip: ImportedSession =
        serde_json::from_str(json_payload).expect("embedded native OMS JSON must round-trip");
    assert_eq!(roundtrip.source, ForeignSource::Oms);

    let temp_dir = TempDir::new().expect("tempdir");
    let out_file = temp_dir.path().join("native-oms.html");
    let bytes = write_session_html_file(&oms_session, &out_file, &options)
        .expect("write native OMS HTML file");
    assert_eq!(bytes, html.len());
    let disk_html = fs::read_to_string(&out_file).expect("read written HTML");
    assert!(disk_html.contains("<span>Source: OMS</span>"));
}

#[test]
fn foreign_session_importers_reject_native_oms_source() {
    let limits = ImportLimits::default();
    let hint = ImportMetadataHint::default();

    let str_err = import_session_from_str(ForeignSource::Oms, CLAUDE_SAMPLE_JSONL, &limits, &hint)
        .expect_err("import_session_from_str must reject ForeignSource::Oms");
    assert!(matches!(str_err, SessionOpsError::InvalidInput(_)));

    let bytes_err = import_session_from_bytes(
        ForeignSource::Oms,
        CLAUDE_SAMPLE_JSONL.as_bytes(),
        &limits,
        &hint,
    )
    .expect_err("import_session_from_bytes must reject ForeignSource::Oms");
    assert!(matches!(bytes_err, SessionOpsError::InvalidInput(_)));

    let temp_dir = TempDir::new().expect("tempdir");
    let missing_path = temp_dir.path().join("does-not-exist.jsonl");
    let missing_err = import_session_from_path(ForeignSource::Oms, &missing_path, &limits)
        .expect_err("import_session_from_path must reject ForeignSource::Oms before file I/O");
    assert!(matches!(missing_err, SessionOpsError::InvalidInput(_)));

    let sample_path = temp_dir.path().join("sample.jsonl");
    fs::write(&sample_path, CLAUDE_SAMPLE_JSONL).expect("write sample transcript");
    let path_err = import_session_from_path(ForeignSource::Oms, &sample_path, &limits)
        .expect_err("import_session_from_path must reject ForeignSource::Oms");
    assert!(matches!(path_err, SessionOpsError::InvalidInput(_)));

    let root = ConfinedRoot::open(temp_dir.path()).expect("confined root");
    let root_err =
        import_session_from_confined_root(ForeignSource::Oms, &root, "sample.jsonl", &limits)
            .expect_err("import_session_from_confined_root must reject ForeignSource::Oms");
    assert!(matches!(root_err, SessionOpsError::InvalidInput(_)));
}
