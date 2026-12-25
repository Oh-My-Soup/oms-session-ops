//! Behavior tests for deterministic allowlist session anonymization and incremental SQLite FTS5
//! transcript archiving and cross-project search.

use std::{
    fs::{self, OpenOptions},
    io::Write,
};

use oms_session_ops::{
    AnonymizerConfig, ArchiveSearchQuery, DEFAULT_MAX_ANONYMIZE_BYTES, DumpMode, ForeignSource,
    HtmlExportOptions, ImportLimits, ImportMetadataHint, ImportedBranch, ImportedBranchId,
    ImportedMessage, ImportedMessageId, ImportedSession, ImportedSessionId,
    MAX_ERROR_DIAGNOSTIC_BYTES, MessageContentBlock, MessageRole, PseudonymStyle,
    REDACTED_SECRET_PLACEHOLDER, SecretSalt, SessionAnonymizer, SessionOpsError,
    TextAnonymizePolicy, TranscriptArchive, export_session_to_html, import_session_from_str,
    parse_dump_command, redact_diagnostic_text,
};
use serde_json::json;
use tempfile::TempDir;

#[test]
fn dump_command_parser_handles_all_anon_and_output_flags() {
    let bare = parse_dump_command("/dump").expect("bare /dump defaults to anon");
    assert_eq!(bare.mode, DumpMode::Anon);
    assert_eq!(bare.output_path, None);

    let all_cmd = parse_dump_command("/dump all --output transcript.jsonl").expect("all mode");
    assert_eq!(all_cmd.mode, DumpMode::All);
    assert_eq!(all_cmd.output_path.as_deref(), Some("transcript.jsonl"));

    let anon_cmd = parse_dump_command("/dump anon -o safe.jsonl").expect("anon mode");
    assert_eq!(anon_cmd.mode, DumpMode::Anon);
    assert_eq!(anon_cmd.output_path.as_deref(), Some("safe.jsonl"));

    let conflict = parse_dump_command("/dump all anon").expect_err("conflicting modes must fail");
    assert!(matches!(conflict, SessionOpsError::InvalidInput(_)));
}

#[test]
fn anonymizer_produces_deterministic_salted_pseudonyms_and_scrubs_all_pii_classes() {
    let salt = SecretSalt::new(b"deterministic-test-salt-key").expect("valid salt");
    assert_eq!(format!("{salt:?}"), "SecretSalt([REDACTED])");
    assert_eq!(format!("{salt}"), "[REDACTED]");

    let build_config = || {
        let mut cfg = AnonymizerConfig::with_salt(salt.clone());
        cfg.known_usernames.push("alice".to_owned());
        cfg.known_hostnames.push("bastion-prod".to_owned());
        cfg.known_repos.push("secret-billing".to_owned());
        cfg
    };

    let sample_text = concat!(
        "User alice on bastion-prod (prod-db-01.internal.corp) opened ",
        "/home/alice/secret-billing/src/invoice.rs and C:\\Users\\alice\\secret-billing\\Cargo.toml. ",
        "Contact alice@acme.corp from 10.24.8.19:5432 or [2001:db8::42]:8443. ",
        "Fetched https://alice:supersecret@git.acme.corp/org/secret-billing with ",
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig ",
        "and ghp_1234567890abcdef1234567890abcdef and api_key=sk-ant-secretvalue123456. ",
        "Re-checking /home/alice/secret-billing/src/invoice.rs for alice@acme.corp."
    );

    let mut first = SessionAnonymizer::new(build_config());
    let out_first = first.anonymize_text(sample_text);

    let mut second = SessionAnonymizer::new(build_config());
    let out_second = second.anonymize_text(sample_text);

    // Strictly deterministic across runs with the same salt.
    assert_eq!(out_first, out_second);

    // Original PII and credentials must be completely absent.
    for sensitive in [
        "alice",
        "bastion-prod",
        "prod-db-01.internal.corp",
        "secret-billing",
        "invoice.rs",
        "acme.corp",
        "10.24.8.19",
        "2001:db8::42",
        "supersecret",
        "eyJhbGciOi",
        "ghp_1234567890",
        "sk-ant-secretvalue",
    ] {
        assert!(
            !out_first.contains(sensitive),
            "anonymized text leaked `{sensitive}`: {out_first}"
        );
    }

    // Stable pseudonyms appear consistently.
    assert!(out_first.contains("user_1"));
    assert!(out_first.contains("repo_1"));
    assert!(out_first.contains("host_1"));
    assert!(out_first.contains("email_1@example.invalid"));
    assert!(out_first.contains("ip_1:5432"));
    assert!(out_first.contains("[ip_2]:8443"));
    assert!(out_first.contains("https://url_1"));
    assert!(out_first.contains("secret_1"));
    assert!(first.stats().paths_scrubbed >= 2);
    assert!(first.stats().emails_scrubbed >= 2);
    assert!(first.stats().credentials_scrubbed >= 3);

    // SaltedHash mode produces unlinkable tags under different salts.
    let mut cfg_alpha = build_config();
    cfg_alpha.style = PseudonymStyle::SaltedHash;
    let mut cfg_beta = build_config();
    cfg_beta.salt = SecretSalt::new(b"completely-different-salt").expect("salt");
    cfg_beta.style = PseudonymStyle::SaltedHash;

    let alpha_path = SessionAnonymizer::new(cfg_alpha).anonymize_path("/home/alice/secret-billing");
    let beta_path = SessionAnonymizer::new(cfg_beta).anonymize_path("/home/alice/secret-billing");
    assert_ne!(alpha_path, beta_path);

    // PEM private key blocks are scrubbed as a single credential pseudonym.
    let pem_input = "key:\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQ==\n-----END PRIVATE KEY-----\ndone";
    let pem_out = first.anonymize_text(pem_input);
    assert!(!pem_out.contains("MIIEvQIBADANBgkqhkiG9w0BAQ"));
    assert!(!pem_out.contains("BEGIN PRIVATE KEY"));

    // Error diagnostic scrubber strips secrets and clamps oversized payloads.
    let diag = redact_diagnostic_text(
        "Authorization: Bearer topsecretjwt12345\nfailed https://alice:pass@host.internal/api ghp_1234567890abcdef1234567890abcdef",
    );
    assert!(!diag.contains("topsecretjwt"));
    assert!(!diag.contains("alice:pass"));
    assert!(!diag.contains("ghp_1234567890"));
    assert!(diag.contains(REDACTED_SECRET_PLACEHOLDER));

    let huge = "a".repeat(MAX_ERROR_DIAGNOSTIC_BYTES + 500);
    let clamped = redact_diagnostic_text(&huge);
    assert!(clamped.len() <= MAX_ERROR_DIAGNOSTIC_BYTES + 3);
}

#[test]
fn anonymizer_allowlist_jsonl_keeps_safe_metadata_and_redacts_unknown_fields() {
    let salt = SecretSalt::new(b"allowlist-salt").expect("salt");
    let mut cfg = AnonymizerConfig::with_salt(salt);
    cfg.text_policy = TextAnonymizePolicy::RedactEnvelope;

    let mut anon = SessionAnonymizer::new(cfg);
    let record = json!({
        "type": "assistant",
        "role": "assistant",
        "model": "claude-sonnet-4-5",
        "input_tokens": 420,
        "cwd": "/home/alice/private-app",
        "command": "cargo test --workspace /home/alice/private-app/Cargo.toml",
        "toolName": "read",
        "text": "Sensitive private business logic discussion",
        "customExtensionSecret": { "tenant": "acme-banking", "ssn": "123-45-6789" }
    });

    let jsonl_in = serde_json::to_string(&record).expect("encode");
    let jsonl_out = anon
        .anonymize_jsonl(&jsonl_in, DEFAULT_MAX_ANONYMIZE_BYTES)
        .expect("anonymize jsonl");
    let parsed: serde_json::Value = serde_json::from_str(&jsonl_out).expect("decode");

    // Allowlisted metadata kept.
    assert_eq!(parsed["model"], "claude-sonnet-4-5");
    assert_eq!(parsed["input_tokens"], 420);
    assert_eq!(parsed["toolName"], "read");
    assert_eq!(parsed["cwd"], "/home/user_1/repo_1");

    // Shell command keeps safe program/subcommand/flag while scrubbing path.
    let cmd = parsed["command"].as_str().expect("command string");
    assert!(cmd.starts_with("cargo test --workspace "));
    assert!(!cmd.contains("alice"));
    assert!(!cmd.contains("private-app"));

    // Prose replaced by size-annotated envelope.
    let text = parsed["text"].as_str().expect("redacted text");
    assert!(text.starts_with("[redacted "));
    assert!(!text.contains("Sensitive"));

    // Unknown extension key tokenized and value made opaque.
    assert!(parsed.get("customExtensionSecret").is_none());
    assert!(parsed.get("field_1").is_some());
    assert!(!jsonl_out.contains("acme-banking"));
    assert!(!jsonl_out.contains("123-45-6789"));
    assert_eq!(anon.stats().opaque_fields_scrubbed, 1);
}

#[test]
fn archive_indexes_sessions_privately_and_supports_filtered_fts5_search() {
    let temp_dir = TempDir::new().expect("tempdir");
    let db_path = temp_dir.path().join("transcripts.db");

    {
        let mut archive = TranscriptArchive::open(&db_path).expect("open transcripts.db");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&db_path)
                .expect("db metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "transcripts.db must be private 0600");
        }

        let alpha_session = build_sample_session(
            "sess-alpha",
            "/workspace/payments",
            "Payments Retry Logic",
            1_760_000_000_000,
            "Implement idempotent webhook retry with exponential backoff",
            "Added idempotency keys and backoff jitter to webhook worker.",
        );
        let beta_session = build_sample_session(
            "sess-beta",
            "/workspace/search",
            "Search Tokenizer",
            1_765_000_000_000,
            "Fix FTS5 snippet highlighting for hyphenated webhook tokens",
            "Updated unicode61 query quoting for safe FTS5 search.",
        );

        let first_report = archive.index_session(&alpha_session).expect("index alpha");
        assert_eq!(first_report.messages_indexed, 2);
        assert!(!first_report.skipped_unchanged);

        // Re-indexing unchanged session is an incremental no-op.
        let repeat_report = archive
            .index_session(&alpha_session)
            .expect("re-index alpha");
        assert!(repeat_report.skipped_unchanged);

        let beta_report = archive.index_session(&beta_session).expect("index beta");
        assert_eq!(beta_report.messages_indexed, 2);

        // Cross-project search matches both sessions with `<mark>` snippet highlighting.
        let all_hits = archive
            .search_archive(&ArchiveSearchQuery::new("webhook"))
            .expect("cross-project search");
        assert_eq!(all_hits.len(), 3);
        assert!(all_hits.iter().all(|hit| hit.snippet.contains("<mark>")));

        // Project filter scopes strictly to `/workspace/payments`.
        let mut scoped_query = ArchiveSearchQuery::new("webhook");
        scoped_query.project_cwd = Some("/workspace/payments".to_owned());
        let scoped_hits = archive
            .search_archive(&scoped_query)
            .expect("project-filtered search");
        assert_eq!(scoped_hits.len(), 2);
        assert!(
            scoped_hits
                .iter()
                .all(|hit| hit.project_cwd == "/workspace/payments")
        );

        // Date filter scopes strictly to newer beta session.
        let mut date_query = ArchiveSearchQuery::new("webhook");
        date_query.since_ms = Some(1_764_000_000_000);
        let date_hits = archive
            .search_archive(&date_query)
            .expect("date-filtered search");
        assert_eq!(date_hits.len(), 1);
        assert_eq!(date_hits[0].session_id.as_str(), "sess-beta");

        // Role filter scopes to assistant messages only.
        let mut role_query = ArchiveSearchQuery::new("webhook");
        role_query.role = Some(MessageRole::Assistant);
        let role_hits = archive
            .search_archive(&role_query)
            .expect("role-filtered search");
        assert_eq!(role_hits.len(), 1);
        assert_eq!(role_hits[0].role, MessageRole::Assistant);

        // Hostile FTS5 operator syntax never throws SQL errors.
        let safe_hits = archive
            .search_archive(&ArchiveSearchQuery::new("webhook\" OR NOT * NEAR:(foo)"))
            .expect("FTS5 special characters must be safely quoted");
        assert_eq!(safe_hits.len(), 0);

        let projects = archive.list_projects(10).expect("list projects");
        assert_eq!(projects.len(), 2);
        let stats = archive.stats().expect("stats");
        assert_eq!(stats.session_count, 2);
        assert_eq!(stats.message_count, 4);
        assert_eq!(stats.project_count, 2);

        assert!(archive.remove_session(&alpha_session.id).expect("remove"));
        assert_eq!(
            archive.stats().expect("stats after remove").session_count,
            1
        );

        archive
            .close()
            .expect("close archive cleanly before tempdir drop");
    }
    drop(temp_dir);
}

#[test]
fn archive_tails_appended_jsonl_files_incrementally_and_recovers_on_truncation() {
    let temp_dir = TempDir::new().expect("tempdir");
    let db_path = temp_dir.path().join("tail.db");
    let jsonl_path = temp_dir.path().join("claude-live.jsonl");

    let initial_line = concat!(
        r#"{"type":"user","uuid":"u1","sessionId":"live-tail","cwd":"/repo/live","timestamp":"2026-12-23T09:00:00Z","message":{"role":"user","content":"Initial alpha discovery note"}}"#,
        "\n"
    );
    fs::write(&jsonl_path, initial_line).expect("write initial jsonl");

    {
        let mut archive = TranscriptArchive::open(&db_path).expect("open archive");
        let limits = ImportLimits::default();

        let pass_initial = archive
            .index_jsonl_file(ForeignSource::Claude, &jsonl_path, &limits)
            .expect("initial tail pass");
        assert!(pass_initial.full_reindex);
        assert_eq!(pass_initial.messages_added, 1);

        // Second pass without changes skips completely.
        let pass_noop = archive
            .index_jsonl_file(ForeignSource::Claude, &jsonl_path, &limits)
            .expect("unchanged tail pass");
        assert!(pass_noop.skipped_unchanged);
        assert_eq!(pass_noop.messages_added, 0);

        // Append a new line; incremental tail indexes only the newly added message.
        let appended_line = concat!(
            r#"{"type":"assistant","uuid":"a1","parentUuid":"u1","timestamp":"2026-12-23T09:01:00Z","message":{"role":"assistant","model":"claude-sonnet-4-5","content":[{"type":"text","text":"Appended zeta diagnosis output"}]}}"#,
            "\n"
        );
        let mut file = OpenOptions::new()
            .append(true)
            .open(&jsonl_path)
            .expect("open append");
        file.write_all(appended_line.as_bytes()).expect("append");
        file.flush().expect("flush");
        drop(file);

        let pass_append = archive
            .index_jsonl_file(ForeignSource::Claude, &jsonl_path, &limits)
            .expect("append tail pass");
        assert!(!pass_append.full_reindex);
        assert!(!pass_append.skipped_unchanged);
        assert_eq!(pass_append.messages_added, 1);
        assert_eq!(archive.stats().expect("stats").message_count, 2);

        let hits = archive
            .search_archive(&ArchiveSearchQuery::new("zeta"))
            .expect("search appended line");
        assert_eq!(hits.len(), 1);

        // Truncate/rewrite file with shorter content -> full re-index replaces old messages cleanly.
        let rewritten = concat!(
            r#"{"type":"user","uuid":"u9","sessionId":"live-tail","cwd":"/repo/live","timestamp":"2026-12-23T10:00:00Z","message":{"role":"user","content":"Fresh rewrite omega"}}"#,
            "\n"
        );
        fs::write(&jsonl_path, rewritten).expect("rewrite shorter file");

        let pass_rewrite = archive
            .index_jsonl_file(ForeignSource::Claude, &jsonl_path, &limits)
            .expect("rewrite tail pass");
        assert!(pass_rewrite.full_reindex);
        assert_eq!(pass_rewrite.messages_added, 1);
        assert_eq!(
            archive
                .search_archive(&ArchiveSearchQuery::new("zeta"))
                .expect("stale hit gone")
                .len(),
            0
        );
        assert_eq!(
            archive
                .search_archive(&ArchiveSearchQuery::new("omega"))
                .expect("new hit present")
                .len(),
            1
        );

        archive.close().expect("close archive before tempdir drop");
    }
    drop(temp_dir);
}

#[test]
fn end_to_end_import_anonymize_export_html_and_archive_pipeline_preserves_privacy() {
    let raw_claude = concat!(
        r#"{"type":"user","uuid":"u1","sessionId":"e2e-priv","cwd":"/home/diana/fin-core","timestamp":"2026-12-24T11:00:00Z","message":{"role":"user","content":"Check diana@fin-core.corp token ghp_abcdef0123456789abcdef0123456789 on 192.168.10.5"}}"#,
        "\n",
        r#"{"type":"assistant","uuid":"a1","parentUuid":"u1","timestamp":"2026-12-24T11:00:05Z","message":{"role":"assistant","model":"claude-sonnet-4-5","content":[{"type":"text","text":"Rotated secret and hardened /home/diana/fin-core/src/auth.rs"}]}}"#,
        "\n"
    );

    let imported = import_session_from_str(
        ForeignSource::Claude,
        raw_claude,
        &ImportLimits::default(),
        &ImportMetadataHint::default(),
    )
    .expect("import");

    let salt = SecretSalt::new(b"e2e-pipeline-salt").expect("salt");
    let mut cfg = AnonymizerConfig::with_salt(salt);
    cfg.known_usernames.push("diana".to_owned());
    let mut anonymizer = SessionAnonymizer::new(cfg);
    let sanitized = anonymizer.anonymize_session(&imported);

    let html = export_session_to_html(&sanitized, &HtmlExportOptions::default()).expect("export");
    for leaked in ["diana", "fin-core", "ghp_abcdef", "192.168.10.5"] {
        assert!(!html.contains(leaked), "HTML leaked `{leaked}`");
    }
    assert!(html.contains("user_1"));
    assert!(html.contains("repo_1"));

    let mut archive = TranscriptArchive::open_in_memory().expect("in-memory archive");
    archive.index_session(&sanitized).expect("index sanitized");
    let hits = archive
        .search_archive(&ArchiveSearchQuery::new("secret_1"))
        .expect("search pseudonym");
    assert_eq!(hits.len(), 1);
    archive.close().expect("close");
}

#[test]
fn anonymizer_scrubs_urls_with_secret_queries_nested_urls_cookies_quoted_headers_and_colon_suffixes()
 {
    let salt = SecretSalt::new(b"scrub-bypass-regression-salt").expect("salt");
    let mut cfg = AnonymizerConfig::with_salt(salt);
    cfg.known_usernames.push("alice".to_owned());
    cfg.known_repos.push("secret-billing".to_owned());
    let mut anon = SessionAnonymizer::new(cfg);

    let hostile = concat!(
        "URL1 https://alice:hunter2@internal.corp/api?token=abc ",
        "URL2 https://alice:hunter2@internal.corp/org/secret-billing?page=1 ",
        "URL3 https://alice:hunter2@internal.corp/login?next=https://victim.corp/panel ",
        "REL login?next=https://alice:hunter2@internal.corp/cb&token=tok999 ",
        "QUERY ?next=https://alice:hunter2@internal.corp/q&secret=sec888\n",
        "Cookie: session=sess111; csrf=csrf222; auth=auth333\n",
        "curl -H \"Cookie: sid=cook444; pref=cook555\" ",
        "-H \"Authorization: Bearer quotedjwt666\" ",
        "-H 'X-Api-Key: quotedkey777' ",
        "{\"Authorization\": \"Bearer jsonjwt888\"} ",
        "Proxy-Authorization: Basic cHJveHk6cGFzcw==\n",
        "alice: alice@acme.corp: 10.24.8.19: prod-db-01.internal.corp: 2001:db8::"
    );

    let out = anon.anonymize_text(hostile);
    for leaked in [
        "alice",
        "hunter2",
        "internal.corp",
        "secret-billing",
        "victim.corp",
        "tok999",
        "sec888",
        "sess111",
        "csrf222",
        "auth333",
        "cook444",
        "cook555",
        "quotedjwt666",
        "quotedkey777",
        "jsonjwt888",
        "cHJveHk6cGFzcw",
        "acme.corp",
        "10.24.8.19",
        "prod-db-01",
        "2001:db8::",
    ] {
        assert!(
            !out.contains(leaked),
            "anonymized text leaked `{leaked}`:\n{out}"
        );
    }
    assert!(out.contains("https://url_"));
    assert!(out.contains("email_1@example.invalid:"));
    assert!(out.contains("ip_1:"));
}

#[test]
fn anonymizer_blocks_sensitive_values_in_metadata_tool_args_and_url_fields() {
    let salt = SecretSalt::new(b"metadata-hardening-salt").expect("salt");
    let mut cfg = AnonymizerConfig::with_salt(salt);
    cfg.known_usernames.push("alice".to_owned());
    let mut anon = SessionAnonymizer::new(cfg);

    let record = json!({
        "type": "assistant",
        "role": "assistant",
        "model": "anthropic/claude-sonnet-4-5",
        "timestamp": "2026-12-20T10:00:00Z",
        "input_tokens": 420,
        "id": "https://alice:hunter2@corp.internal:8443/v1",
        "provider": "alice@acme.corp",
        "api": "10.24.8.19:5432",
        "session_id": "ghp_1234567890abcdef1234567890abcdef",
        "parentId": "sk-ant-api03-secretvalue123456",
        "branch_id": "prod-db-01.internal.corp",
        "status": "db.staging.mybank",
        "version": "alice",
        "output_tokens": "https://alice:hunter2@corp.internal/leaked",
        "url": "https://alice:hunter2@corp.internal/api?token=xyz",
        "arguments": {
            "limit": "https://alice:hunter2@corp.internal/limit",
            "offset": { "secret": "ghp_abcdef1234567890abcdef1234567890" },
            "timeout": 30,
            "start_line": "alice@acme.corp",
            "end_line": 100
        }
    });

    let anonymized = anon.anonymize_json_record(&record);
    let encoded = serde_json::to_string(&anonymized).expect("encode");

    // Legitimate metadata & numeric tool args preserved.
    assert_eq!(anonymized["model"], "anthropic/claude-sonnet-4-5");
    assert_eq!(anonymized["timestamp"], "2026-12-20T10:00:00Z");
    assert_eq!(anonymized["input_tokens"], 420);
    assert_eq!(anonymized["arguments"]["timeout"], 30);
    assert_eq!(anonymized["arguments"]["end_line"], 100);

    // `"url"` field is scrubbed as URL (`https://url_...`), not as a filesystem path.
    let scrubbed_url = anonymized["url"].as_str().expect("url string");
    assert!(
        scrubbed_url.starts_with("https://url_"),
        "expected URL pseudonym, got `{scrubbed_url}`"
    );

    // Zero sensitive values leak anywhere in the JSON output.
    for leaked in [
        "alice",
        "hunter2",
        "corp.internal",
        "acme.corp",
        "10.24.8.19",
        "ghp_1234567890",
        "ghp_abcdef",
        "sk-ant-api03",
        "prod-db-01",
        "mybank",
        "xyz",
    ] {
        assert!(
            !encoded.contains(leaked),
            "JSON output leaked `{leaked}`: {encoded}"
        );
    }
}

#[test]
fn error_debug_and_redactor_scrub_signed_urls_quoted_bearer_without_corrupting_benign_words() {
    let raw_err = SessionOpsError::Network(
        "HTTPS request failed for https://alice:hunter2@objects.githubusercontent.com/asset?a=1&X-Amz-Signature=deadbeef99&token=tok12345 with \"Bearer quotedsecret77\" and 'Basic dXNlcjpwYXNz'"
            .to_owned(),
    );
    let debug_text = format!("{raw_err:?}");
    let display_text = format!("{raw_err}");

    for rendered in [&debug_text, &display_text] {
        for leaked in [
            "alice:hunter2",
            "hunter2",
            "deadbeef99",
            "tok12345",
            "quotedsecret77",
            "dXNlcjpwYXNz",
        ] {
            assert!(
                !rendered.contains(leaked),
                "error output leaked `{leaked}`: {rendered}"
            );
        }
        assert!(rendered.contains("a=1"));
        assert!(rendered.contains(REDACTED_SECRET_PLACEHOLDER));
    }

    // Benign words containing `sk-` must NOT be over-redacted.
    let benign = redact_diagnostic_text("i/o warning: disk-full during task-notification");
    assert_eq!(benign, "i/o warning: disk-full during task-notification");
}

#[test]
fn archive_handles_prefix_truncation_session_id_rewrite_long_ids_blank_lines_and_symlink_parents() {
    let temp_dir = TempDir::new().expect("tempdir");
    let db_path = temp_dir.path().join("edge-tail.db");
    let jsonl_path = temp_dir.path().join("live.jsonl");

    let line_a = concat!(
        r#"{"type":"user","uuid":"u1","sessionId":"sess-one","cwd":"/repo/a","timestamp":"2026-12-23T09:00:00Z","message":{"role":"user","content":"Initial alpha prefix message"}}"#,
        "\n"
    );
    let long_uuid = "x".repeat(240);
    let line_b = format!(
        "{{\"type\":\"assistant\",\"uuid\":\"{long_uuid}\",\"parentUuid\":\"u1\",\"timestamp\":\"2026-12-23T09:01:00Z\",\"message\":{{\"role\":\"assistant\",\"content\":[{{\"type\":\"text\",\"text\":\"Appended beta ghost candidate\"}}]}}}}\n"
    );

    fs::write(&jsonl_path, line_a).expect("write line A");

    {
        let mut archive = TranscriptArchive::open(&db_path).expect("open archive");
        let limits = ImportLimits::default();

        // 1. Initial index.
        let r1 = archive
            .index_jsonl_file(ForeignSource::Claude, &jsonl_path, &limits)
            .expect("initial pass");
        assert_eq!(r1.messages_added, 1);

        // 2. Append blank lines only -> must NOT fail with Parse error.
        let mut blank_file = OpenOptions::new().append(true).open(&jsonl_path).unwrap();
        blank_file.write_all(b"\n   \n").unwrap();
        blank_file.flush().unwrap();
        drop(blank_file);
        let r_blank = archive
            .index_jsonl_file(ForeignSource::Claude, &jsonl_path, &limits)
            .expect("blank line append must succeed");
        assert_eq!(r_blank.messages_added, 0);

        // 3. Append line B with 240-byte UUID -> synthetic off-{offset}-{id} stays <= 256 bytes and
        //    search_archive succeeds cleanly.
        let mut append_file = OpenOptions::new().append(true).open(&jsonl_path).unwrap();
        append_file.write_all(line_b.as_bytes()).unwrap();
        append_file.flush().unwrap();
        drop(append_file);
        let r_append = archive
            .index_jsonl_file(ForeignSource::Claude, &jsonl_path, &limits)
            .expect("long-id append pass");
        assert_eq!(r_append.messages_added, 1);
        let beta_hits = archive
            .search_archive(&ArchiveSearchQuery::new("beta"))
            .expect("search_archive must handle bounded synthetic message ID");
        assert_eq!(beta_hits.len(), 1);
        assert!(beta_hits[0].message_id.as_str().len() <= 256);

        // 4. Truncate file back to its EXACT initial prefix (line_a) -> must clear ghost message B!
        fs::write(&jsonl_path, line_a).expect("truncate back to initial prefix");
        let r_trunc = archive
            .index_jsonl_file(ForeignSource::Claude, &jsonl_path, &limits)
            .expect("truncate to initial prefix");
        assert!(r_trunc.full_reindex);
        assert_eq!(
            archive
                .search_archive(&ArchiveSearchQuery::new("beta"))
                .expect("search after truncation")
                .len(),
            0,
            "deleted ghost message must not survive truncation back to initial prefix"
        );
        assert_eq!(archive.stats().expect("stats").message_count, 1);

        // 5. Rewrite file with a DIFFERENT session_id -> must not hit UNIQUE violation on file_path.
        let new_session_line = concat!(
            r#"{"type":"user","uuid":"u2","sessionId":"sess-two","cwd":"/repo/b","timestamp":"2026-12-23T11:00:00Z","message":{"role":"user","content":"Brand new gamma session"}}"#,
            "\n"
        );
        // Make it shorter than `line_a` to trigger full reindex path directly.
        assert!(new_session_line.len() < line_a.len());
        fs::write(&jsonl_path, new_session_line).expect("rewrite with new session_id");
        let r_new_sess = archive
            .index_jsonl_file(ForeignSource::Claude, &jsonl_path, &limits)
            .expect("rewrite with new session_id must not fail UNIQUE constraint");
        assert!(r_new_sess.full_reindex);
        assert_eq!(r_new_sess.session_id.as_str(), "sess-two");
        assert_eq!(
            archive
                .search_archive(&ArchiveSearchQuery::new("alpha"))
                .expect("old session cleared")
                .len(),
            0
        );
        assert_eq!(
            archive
                .search_archive(&ArchiveSearchQuery::new("gamma"))
                .expect("new session indexed")
                .len(),
            1
        );

        // 6. Symlinked parent directory must be refused fail-closed.
        #[cfg(unix)]
        {
            let real_dir = temp_dir.path().join("real-parent");
            let nested = real_dir.join("nested");
            fs::create_dir_all(&nested).expect("create nested");
            fs::write(nested.join("sub.jsonl"), line_a).expect("write nested jsonl");
            let sym_parent = temp_dir.path().join("sym-parent");
            std::os::unix::fs::symlink(&real_dir, &sym_parent).expect("symlink parent");
            let err = archive
                .index_jsonl_file(
                    ForeignSource::Claude,
                    &sym_parent.join("nested").join("sub.jsonl"),
                    &limits,
                )
                .expect_err("symlinked ancestor directory must be refused");
            assert!(matches!(err, SessionOpsError::SecurityPolicy(_)));
        }

        archive.close().expect("close archive before tempdir drop");
    }
    drop(temp_dir);
}

fn build_sample_session(
    id: &str,
    cwd: &str,
    title: &str,
    ts_ms: i64,
    user_text: &str,
    assistant_text: &str,
) -> ImportedSession {
    let branch_id = ImportedBranchId::new("main").expect("branch id");
    let u_id = ImportedMessageId::new(format!("{id}-u")).expect("user msg id");
    let a_id = ImportedMessageId::new(format!("{id}-a")).expect("assistant msg id");
    ImportedSession {
        id: ImportedSessionId::new(id).expect("session id"),
        source: ForeignSource::Codex,
        title: Some(title.to_owned()),
        cwd: Some(cwd.to_owned()),
        created_at_ms: ts_ms,
        modified_at_ms: ts_ms.saturating_add(5_000),
        forked_from: None,
        messages: vec![
            ImportedMessage {
                id: u_id.clone(),
                parent_id: None,
                branch_id: branch_id.clone(),
                role: MessageRole::User,
                timestamp_ms: ts_ms,
                model: None,
                stop_reason: None,
                blocks: vec![MessageContentBlock::Text {
                    text: user_text.to_owned(),
                }],
                usage: None,
                is_meta: false,
                error_message: None,
            },
            ImportedMessage {
                id: a_id.clone(),
                parent_id: Some(u_id),
                branch_id: branch_id.clone(),
                role: MessageRole::Assistant,
                timestamp_ms: ts_ms.saturating_add(5_000),
                model: Some("gpt-5.2-codex".to_owned()),
                stop_reason: Some("stop".to_owned()),
                blocks: vec![MessageContentBlock::Text {
                    text: assistant_text.to_owned(),
                }],
                usage: None,
                is_meta: false,
                error_message: None,
            },
        ],
        branches: vec![ImportedBranch {
            id: branch_id.clone(),
            name: "main".to_owned(),
            fork_from_message_id: None,
            head_message_id: Some(a_id),
            message_count: 2,
        }],
        active_branch_id: branch_id,
        subagent_traces: Vec::new(),
        warnings: Vec::new(),
    }
}
