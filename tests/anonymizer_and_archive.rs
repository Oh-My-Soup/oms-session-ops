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
    REDACTED_SECRET_PLACEHOLDER, SecretSalt, SessionAnonymizer, SessionOpsError, SubagentTrace,
    TextAnonymizePolicy, TranscriptArchive, detect_foreign_source, export_session_to_html,
    import_session_from_str, parse_dump_command, redact_diagnostic_text,
};
use serde_json::json;
use tempfile::TempDir;

fn sample_anonymizer() -> SessionAnonymizer {
    let salt = SecretSalt::new(b"config-file-salt").expect("salt");
    let mut config = AnonymizerConfig::with_salt(salt);
    config.known_usernames.push("alice".to_owned());
    config.known_hostnames.push("alice-laptop".to_owned());
    SessionAnonymizer::new(config)
}

#[test]
fn anonymizer_masks_secrets_in_config_files() {
    for (text, leaked) in [
        (
            "[default]\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG\nregion = eu-west-1",
            "wJalr",
        ),
        ("password: S3cret", "S3cret"),
        ("  - db.password: S3cret # note", "S3cret"),
        ("password: correct horse battery", "battery"),
        ("password = \"S3cret\"", "S3cret"),
        ("password=\"two words\"", "words"),
        ("db = { user = \"bob\", password = \"S3cret\" }", "S3cret"),
        ("password =S3cret", "S3cret"),
        ("app.yml:3:client_secret: S3cret", "S3cret"),
        (r#"{\"password\": \"S3cret\"}"#, "S3cret"),
        ("\"password\" : \"S3cret\"", "S3cret"),
    ] {
        let out = sample_anonymizer().anonymize_text(text);
        assert!(!out.contains(leaked), "`{text}` leaked: {out}");
        assert!(out.contains("secret_1"), "`{text}`: {out}");
    }

    for unchanged in [
        "max_tokens = 4096",
        "requires_password: false",
        "let kind = Token::new(3);",
        "error in secret.rs:12",
        "if token == other",
    ] {
        assert_eq!(sample_anonymizer().anonymize_text(unchanged), unchanged);
    }
}

#[test]
fn anonymizer_masks_tokens_by_their_prefix() {
    // The parts are joined here, so that secret scanners do not report this file.
    for (prefix, rest) in [
        ("sk_live_", "51HxAbCdEfGhIjKlMnOpQrSt"),
        ("rk_test_", "51HxAbCdEfGhIjKlMnOpQrSt"),
        ("whsec_", "AbCdEfGhIjKlMnOpQrStUvWx"),
        ("hf_", "AbCdEfGhIjKlMnOpQrStUvWxYz"),
        ("xai-", "AbCdEfGhIjKlMnOpQrStUvWx"),
        ("gsk_", "AbCdEfGhIjKlMnOpQrStUvWx"),
        (
            "eyJ",
            "0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln",
        ),
    ] {
        let out = sample_anonymizer().anonymize_text(&format!("used ({prefix}{rest}) here"));
        assert_eq!(out, "used (secret_1) here", "{prefix}");
    }

    let code = "call hf_hub_download first";
    assert_eq!(sample_anonymizer().anonymize_text(code), code);
}

#[test]
fn anonymizer_finds_known_names_and_paths_inside_longer_words() {
    for text in [
        "-rw-r--r-- 1 alice staff 12 Dec 24 notes",
        "open(\"/home/alice/x\")",
        "alice:x:1000:1000::/home/alice:/bin/bash",
        "chown(Alice,staff)",
        "at alice-laptop.local",
    ] {
        let out = sample_anonymizer().anonymize_text(text);
        assert!(!out.to_lowercase().contains("alice"), "`{text}`: {out}");
    }
    assert_eq!(
        sample_anonymizer().anonymize_text("open(\"/home/bob/x\")"),
        "open(\"/home/user_1/repo_1\")"
    );
    let other = "malice and chalice";
    assert_eq!(sample_anonymizer().anonymize_text(other), other);
}

#[test]
fn archive_indexes_a_long_codex_file_also_after_a_pass_with_the_wrong_source() {
    let line = r#"{"timestamp":"2026-12-24T10:00:00Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"find the zebra"}]}}"#;
    let transcript = format!("{line}\n").repeat(100);
    assert_eq!(
        detect_foreign_source(&transcript),
        Some(ForeignSource::Codex)
    );

    let temp_dir = TempDir::new().expect("tempdir");
    let path = temp_dir.path().join("rollout.jsonl");
    fs::write(&path, &transcript).expect("write transcript");
    let mut archive = TranscriptArchive::open_in_memory().expect("archive");
    let limits = ImportLimits::default();

    let wrong = archive
        .index_jsonl_file(ForeignSource::Claude, &path, &limits)
        .expect("wrong source finds nothing");
    assert_eq!((wrong.messages_added, wrong.indexed_offset), (0, 0));
    assert_eq!(archive.stats().expect("stats").session_count, 0);

    let right = archive
        .index_jsonl_file(ForeignSource::Codex, &path, &limits)
        .expect("right source");
    assert!(right.messages_added > 0);
}

#[test]
fn archive_keeps_the_messages_of_two_files_with_the_same_session_id() {
    let temp_dir = TempDir::new().expect("tempdir");
    let mut archive = TranscriptArchive::open_in_memory().expect("archive");
    for (file, sidechain, text) in [
        ("parent.jsonl", false, "parent question"),
        ("skipped.jsonl", true, "sidechain question"),
        ("agent.jsonl", false, "agent question"),
    ] {
        let path = temp_dir.path().join(file);
        let record = json!({
            "type": "user",
            "uuid": "u1",
            "sessionId": "shared",
            "isSidechain": sidechain,
            "timestamp": "2026-12-24T10:00:00Z",
            "message": { "role": "user", "content": text },
        });
        fs::write(&path, format!("{record}\n")).expect("write transcript");
        archive
            .index_jsonl_file(ForeignSource::Claude, &path, &ImportLimits::default())
            .expect("index file");
    }

    let hits = archive
        .search_archive(&ArchiveSearchQuery::new("question"))
        .expect("search");
    assert_eq!(hits.len(), 2);
    let stats = archive.stats().expect("stats");
    assert_eq!((stats.session_count, stats.message_count), (1, 2));
}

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

#[test]
fn archive_open_refuses_dangling_symlinks_fifos_and_symlinked_sqlite_sidecars_and_preserves_locks()
{
    let temp_dir = TempDir::new().expect("tempdir");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        // Dangling symlink at `db_path` must fail closed without creating the target file.
        let dangling_target = temp_dir.path().join("must-never-be-created.db");
        let dangling_link = temp_dir.path().join("dangling.db");
        std::os::unix::fs::symlink(&dangling_target, &dangling_link)
            .expect("create dangling db symlink");
        let dangling_err = TranscriptArchive::open(&dangling_link)
            .expect_err("dangling symlink db_path must fail closed");
        assert!(matches!(dangling_err, SessionOpsError::SecurityPolicy(_)));
        assert!(
            !dangling_target.exists(),
            "opening a dangling symlink must never create its target"
        );

        // Direct FIFO and symlink-to-FIFO at `db_path` must fail closed immediately without
        // blocking on open().
        let fifo_path = temp_dir.path().join("archive-fifo.db");
        if std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .is_ok_and(|status| status.success())
        {
            let fifo_err = TranscriptArchive::open(&fifo_path)
                .expect_err("FIFO at db_path must fail closed without blocking");
            assert!(matches!(fifo_err, SessionOpsError::SecurityPolicy(_)));

            let fifo_link = temp_dir.path().join("fifo-link.db");
            std::os::unix::fs::symlink(&fifo_path, &fifo_link).expect("create symlink to FIFO");
            let fifo_link_err = TranscriptArchive::open(&fifo_link)
                .expect_err("symlink to FIFO at db_path must fail closed without blocking");
            assert!(matches!(fifo_link_err, SessionOpsError::SecurityPolicy(_)));
        }

        // Symlinked SQLite sidecars (`-wal`, `-shm`, `-journal`), both dangling and pointing to
        // existing files, must fail closed before SQLite opens or enables WAL mode.
        for suffix in ["-wal", "-shm", "-journal"] {
            let db_path = temp_dir
                .path()
                .join(format!("sidecar-dangling-{suffix}.db"));
            let target = temp_dir.path().join(format!("sidecar-target-{suffix}"));
            let mut sidecar = db_path.as_os_str().to_os_string();
            sidecar.push(suffix);
            std::os::unix::fs::symlink(&target, &sidecar).expect("create dangling sidecar symlink");
            let err = TranscriptArchive::open(&db_path)
                .expect_err("dangling symlinked sidecar must fail closed");
            assert!(
                matches!(err, SessionOpsError::SecurityPolicy(_)),
                "expected SecurityPolicy for dangling `{suffix}` sidecar, got {err:?}"
            );
            assert!(
                !target.exists(),
                "dangling `{suffix}` sidecar target must never be created"
            );

            let live_db = temp_dir.path().join(format!("sidecar-live-{suffix}.db"));
            let live_target = temp_dir.path().join(format!("live-target-{suffix}"));
            fs::write(&live_target, b"untouched-sentinel").expect("seed live target");
            let mut live_sidecar = live_db.as_os_str().to_os_string();
            live_sidecar.push(suffix);
            std::os::unix::fs::symlink(&live_target, &live_sidecar)
                .expect("create live sidecar symlink");
            let live_err = TranscriptArchive::open(&live_db)
                .expect_err("live symlinked sidecar must fail closed");
            assert!(
                matches!(live_err, SessionOpsError::SecurityPolicy(_)),
                "expected SecurityPolicy for live `{suffix}` sidecar, got {live_err:?}"
            );
            assert_eq!(
                fs::read(&live_target).expect("read sentinel"),
                b"untouched-sentinel",
                "symlinked `{suffix}` sidecar target must remain untouched"
            );
        }

        // Symlinked ancestor directory above `db_path` must fail closed before creating dirs.
        let real_parent = temp_dir.path().join("real-db-parent");
        fs::create_dir(&real_parent).expect("create real parent");
        let sym_parent = temp_dir.path().join("sym-db-parent");
        std::os::unix::fs::symlink(&real_parent, &sym_parent).expect("create parent symlink");
        let nested_under_sym = sym_parent.join("nested").join("transcripts.db");
        let anc_err = TranscriptArchive::open(&nested_under_sym)
            .expect_err("symlinked ancestor directory must fail closed");
        assert!(matches!(anc_err, SessionOpsError::SecurityPolicy(_)));
        assert!(!real_parent.join("nested").exists());

        // Existing DB and sidecar files are tightened to owner-only 0600 permissions.
        let perm_db = temp_dir.path().join("tighten-perms.db");
        {
            let archive = TranscriptArchive::open(&perm_db).expect("initial open");
            archive.close().expect("close");
        }
        fs::set_permissions(&perm_db, fs::Permissions::from_mode(0o644)).expect("loosen db mode");
        let mut wal_name = perm_db.as_os_str().to_os_string();
        wal_name.push("-wal");
        let wal_path = std::path::PathBuf::from(wal_name);
        fs::write(&wal_path, b"").expect("seed wal file");
        fs::set_permissions(&wal_path, fs::Permissions::from_mode(0o644)).expect("loosen wal mode");
        {
            let archive = TranscriptArchive::open(&perm_db).expect("reopen tightened db");
            let db_mode = fs::symlink_metadata(&perm_db)
                .expect("db meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(db_mode, 0o600);
            if let Ok(wal_meta) = fs::symlink_metadata(&wal_path) {
                assert_eq!(wal_meta.permissions().mode() & 0o777, 0o600);
            }
            archive.close().expect("close");
        }
    }

    // Opening an existing archive must NOT drop POSIX fcntl locks held by another in-process
    // SQLite connection on the same database file.
    let lock_db = temp_dir.path().join("lock-preserve.db");
    {
        let initial = TranscriptArchive::open(&lock_db).expect("initialize lock db");
        initial.close().expect("close initial");
    }
    {
        let holder = rusqlite::Connection::open(&lock_db).expect("open lock holder");
        holder
            .execute_batch(
                "PRAGMA busy_timeout = 0;
                 BEGIN IMMEDIATE;
                 INSERT OR REPLACE INTO meta (key, value) VALUES ('lock_probe', 'held');",
            )
            .expect("acquire WAL write lock");

        let reopened = TranscriptArchive::open(&lock_db)
            .expect("reopening WAL archive while another connection holds write lock must succeed");

        let contender = rusqlite::Connection::open(&lock_db).expect("open lock contender");
        contender
            .execute_batch("PRAGMA busy_timeout = 0;")
            .expect("set zero busy timeout");
        let contender_err = contender
            .execute_batch("BEGIN IMMEDIATE;")
            .expect_err("holder write lock must still be active after TranscriptArchive::open");
        assert!(
            matches!(
                contender_err.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
            ),
            "expected SQLITE_BUSY/LOCKED proving POSIX lock survived open, got {contender_err:?}"
        );

        holder.execute_batch("COMMIT;").expect("commit holder");
        contender.close().expect("close contender");
        holder.close().expect("close holder");
        reopened.close().expect("close reopened archive");
    }
    drop(temp_dir);
}

#[test]
fn anonymizer_scrubs_sensitive_tool_argument_keys_and_header_maps_in_scrub_pii_mode() {
    let salt = SecretSalt::new(b"tool-arg-secret-keys-salt").expect("salt");
    let cfg = AnonymizerConfig::with_salt(salt);
    assert_eq!(cfg.text_policy, TextAnonymizePolicy::ScrubPii);

    let tool_args = json!({
        "password": "unprefixed-raw-password-val",
        "api_key": "unprefixed-raw-apikey-val",
        "token": "unprefixed-raw-token-val",
        "client_secret": "unprefixed-raw-client-secret",
        "headers": {
            "X-Api-Key": "unprefixed-header-apikey",
            "Cookie": "sid=rawcookie111; csrf=rawcsrf222",
            "Set-Cookie": "auth=rawsetcookie333; HttpOnly",
            "Authorization": "Bearer rawbearer444",
            "Proxy-Authorization": "Basic cmF3cHJveHk6cGFzcw=="
        },
        "header_entries": [
            { "name": "X-Api-Key", "value": "pair-header-apikey-555" },
            { "header": "Authorization", "val": "Bearer pair-header-jwt-666" }
        ],
        "timeout": 30,
        "retries": 3
    });

    let branch_id = ImportedBranchId::new("main").expect("branch id");
    let msg_id = ImportedMessageId::new("m-tool").expect("msg id");
    let session = ImportedSession {
        id: ImportedSessionId::new("sess-tool-secrets").expect("session id"),
        source: ForeignSource::Claude,
        title: Some("HTTP Tool Call".to_owned()),
        cwd: Some("/home/alice/app".to_owned()),
        created_at_ms: 1_760_000_000_000,
        modified_at_ms: 1_760_000_001_000,
        forked_from: None,
        messages: vec![ImportedMessage {
            id: msg_id.clone(),
            parent_id: None,
            branch_id: branch_id.clone(),
            role: MessageRole::Assistant,
            timestamp_ms: 1_760_000_000_500,
            model: Some("claude-sonnet-4-5".to_owned()),
            stop_reason: Some("tool_use".to_owned()),
            blocks: vec![MessageContentBlock::ToolUse {
                call_id: "call_http_1".to_owned(),
                name: "fetch".to_owned(),
                arguments: tool_args.clone(),
            }],
            usage: None,
            is_meta: false,
            error_message: None,
        }],
        branches: vec![ImportedBranch {
            id: branch_id.clone(),
            name: "main".to_owned(),
            fork_from_message_id: None,
            head_message_id: Some(msg_id),
            message_count: 1,
        }],
        active_branch_id: branch_id,
        subagent_traces: Vec::new(),
        warnings: Vec::new(),
    };

    let mut session_anon = SessionAnonymizer::new(cfg.clone());
    let anon_session = session_anon.anonymize_session(&session);
    let session_json = serde_json::to_string(&anon_session).expect("serialize session");

    let mut record_anon = SessionAnonymizer::new(cfg);
    let raw_record = json!({
        "type": "tool_use",
        "name": "fetch",
        "arguments": tool_args
    });
    let anon_record = record_anon.anonymize_json_record(&raw_record);
    let record_json = serde_json::to_string(&anon_record).expect("serialize record");

    for rendered in [&session_json, &record_json] {
        for leaked in [
            "unprefixed-raw-password-val",
            "unprefixed-raw-apikey-val",
            "unprefixed-raw-token-val",
            "unprefixed-raw-client-secret",
            "unprefixed-header-apikey",
            "rawcookie111",
            "rawcsrf222",
            "rawsetcookie333",
            "rawbearer444",
            "cmF3cHJveHk6cGFzcw==",
            "pair-header-apikey-555",
            "pair-header-jwt-666",
        ] {
            assert!(
                !rendered.contains(leaked),
                "tool arguments leaked `{leaked}`: {rendered}"
            );
        }
        assert!(rendered.contains("secret_"));
    }

    assert_eq!(anon_record["arguments"]["timeout"], 30);
    assert_eq!(anon_record["arguments"]["retries"], 3);
    assert!(session_anon.stats().credentials_scrubbed >= 11);
    assert!(record_anon.stats().credentials_scrubbed >= 11);
}

#[test]
fn anonymizer_scrubs_session_message_branch_tool_and_trace_metadata_fields() {
    let salt = SecretSalt::new(b"structured-metadata-scrub-salt").expect("salt");
    let mut cfg = AnonymizerConfig::with_salt(salt);
    cfg.known_usernames.push("alice".to_owned());
    cfg.known_repos.push("secret-billing".to_owned());

    let branch_id = ImportedBranchId::new("prod-db-01.internal.corp").expect("branch id");
    let msg1_id =
        ImportedMessageId::new("https://alice:hunter2@corp.internal/msg/1").expect("msg1 id");
    let msg2_id = ImportedMessageId::new("ghp_1234567890abcdef1234567890abcdef").expect("msg2 id");
    let shared_call_id = "https://alice:hunter2@corp.internal/call/42".to_owned();

    let session = ImportedSession {
        id: ImportedSessionId::new("alice@acme.corp").expect("session id"),
        source: ForeignSource::Claude,
        title: Some("Investigation".to_owned()),
        cwd: Some("/home/alice/secret-billing".to_owned()),
        created_at_ms: 1_760_000_000_000,
        modified_at_ms: 1_760_000_005_000,
        forked_from: Some("parent-sess-alice".to_owned()),
        messages: vec![
            ImportedMessage {
                id: msg1_id.clone(),
                parent_id: None,
                branch_id: branch_id.clone(),
                role: MessageRole::Assistant,
                timestamp_ms: 1_760_000_001_000,
                model: Some("https://alice:hunter2@corp.internal/model-v1".to_owned()),
                stop_reason: Some("sk-ant-api03-stopsecret12345".to_owned()),
                blocks: vec![
                    MessageContentBlock::ToolUse {
                        call_id: shared_call_id.clone(),
                        name: "read".to_owned(),
                        arguments: json!({ "path": "/home/alice/secret-billing/src/main.rs" }),
                    },
                    MessageContentBlock::Attachment {
                        mime_type: "https://alice:hunter2@corp.internal/mime".to_owned(),
                        description: Some("diagram".to_owned()),
                        byte_len: 128,
                    },
                ],
                usage: None,
                is_meta: false,
                error_message: None,
            },
            ImportedMessage {
                id: msg2_id.clone(),
                parent_id: Some(msg1_id.clone()),
                branch_id: branch_id.clone(),
                role: MessageRole::ToolResult,
                timestamp_ms: 1_760_000_002_000,
                model: Some("10.24.8.19/private-model".to_owned()),
                stop_reason: Some("stop".to_owned()),
                blocks: vec![MessageContentBlock::ToolResult {
                    call_id: shared_call_id,
                    tool_name: "read".to_owned(),
                    output: "ok".to_owned(),
                    is_error: false,
                }],
                usage: None,
                is_meta: false,
                error_message: None,
            },
        ],
        branches: vec![ImportedBranch {
            id: branch_id.clone(),
            name: "feature/https://alice:hunter2@corp.internal/secret-billing".to_owned(),
            fork_from_message_id: Some(msg1_id.clone()),
            head_message_id: Some(msg2_id),
            message_count: 2,
        }],
        active_branch_id: branch_id,
        subagent_traces: vec![SubagentTrace {
            trace_id: "db.staging.mybank".to_owned(),
            agent_name: "alice-auditor".to_owned(),
            parent_message_id: Some(msg1_id),
            started_at_ms: 1_760_000_002_000,
            finished_at_ms: Some(1_760_000_004_000),
            status: "failed-on-prod-db-01.internal.corp".to_owned(),
            summary: Some("done".to_owned()),
            messages: Vec::new(),
        }],
        warnings: Vec::new(),
    };

    let mut anon = SessionAnonymizer::new(cfg.clone());
    let sanitized = anon.anonymize_session(&session);
    let sanitized_json = serde_json::to_string(&sanitized).expect("encode sanitized");
    let exported_html =
        export_session_to_html(&sanitized, &HtmlExportOptions::default()).expect("export html");

    for rendered in [&sanitized_json, &exported_html] {
        for leaked in [
            "alice",
            "hunter2",
            "acme.corp",
            "corp.internal",
            "prod-db-01",
            "secret-billing",
            "ghp_1234567890",
            "sk-ant-api03",
            "10.24.8.19",
            "mybank",
        ] {
            assert!(
                !rendered.contains(leaked),
                "anonymized session/HTML leaked `{leaked}`"
            );
        }
    }

    // Referential links across messages, branches, tool calls, and traces stay consistent.
    assert_eq!(
        sanitized.messages[1].parent_id,
        Some(sanitized.messages[0].id.clone())
    );
    assert_eq!(sanitized.messages[0].branch_id, sanitized.active_branch_id);
    assert_eq!(sanitized.branches[0].id, sanitized.active_branch_id);
    assert_eq!(
        sanitized.branches[0].fork_from_message_id,
        Some(sanitized.messages[0].id.clone())
    );
    assert_eq!(
        sanitized.branches[0].head_message_id,
        Some(sanitized.messages[1].id.clone())
    );
    assert_eq!(
        sanitized.subagent_traces[0].parent_message_id,
        Some(sanitized.messages[0].id.clone())
    );
    let use_call_id = match &sanitized.messages[0].blocks[0] {
        MessageContentBlock::ToolUse { call_id, .. } => call_id.as_str(),
        other => panic!("expected ToolUse, got {other:?}"),
    };
    let result_call_id = match &sanitized.messages[1].blocks[0] {
        MessageContentBlock::ToolResult { call_id, .. } => call_id.as_str(),
        other => panic!("expected ToolResult, got {other:?}"),
    };
    assert_eq!(use_call_id, result_call_id);

    // Safe metadata identifiers remain preserved verbatim.
    let mut safe_anon = SessionAnonymizer::new(cfg);
    let mut safe_session = build_sample_session(
        "sess-clean-1",
        "/home/bob/work",
        "Clean",
        1_760_000_000_000,
        "hi",
        "hello",
    );
    safe_session.messages[1]
        .blocks
        .push(MessageContentBlock::Attachment {
            mime_type: "image/png".to_owned(),
            description: None,
            byte_len: 16,
        });
    let safe_out = safe_anon.anonymize_session(&safe_session);
    assert_eq!(safe_out.id.as_str(), "sess-clean-1");
    assert_eq!(safe_out.active_branch_id.as_str(), "main");
    assert_eq!(safe_out.branches[0].name, "main");
    assert_eq!(safe_out.messages[1].model.as_deref(), Some("gpt-5.2-codex"));
    assert_eq!(safe_out.messages[1].stop_reason.as_deref(), Some("stop"));
    assert!(matches!(
        &safe_out.messages[1].blocks[1],
        MessageContentBlock::Attachment { mime_type, .. } if mime_type == "image/png"
    ));
}

#[test]
fn anonymizer_scrubs_compact_json_sensitive_headers_and_secrets_in_free_text() {
    let salt = SecretSalt::new(b"compact-json-headers-salt").expect("salt");
    let mut anon = SessionAnonymizer::new(AnonymizerConfig::with_salt(salt));

    let payload = concat!(
        "{\"X-Api-Key\":\"rawkey999\"}\n",
        "{\"Authorization\":\"Bearer secretjwt123\"}\n",
        "{\"Authorization\":\"Basic dXNlcjpwYXNz\"}\n",
        "{\"Proxy-Authorization\":\"Basic cHJveHk6c2VjcmV0\"}\n",
        "{\"Cookie\":\"sid=abc123\"}\n",
        "{\"Cookie\":\"sid=cook111; csrf=cook222\"}\n",
        "{\"Set-Cookie\":\"session=setcook333; HttpOnly\"}\n",
        "{'X-Api-Key':'singlequotedkey444'}\n",
        "{\"foo\":\"bar\",\"X-Api-Key\":\"multikey555\",\"Authorization\":\"Bearer multijwt666\",\"Cookie\":\"sid=multicook777\",\"next\":\"keepme\"}\n",
        "{\"headers\":{\"X-Api-Key\":\"nestedkey888\",\"Authorization\":\"Bearer nestedjwt999\"}}\n",
        "{\"password\":\"compactpass101\",\"url\":\"https://alice:hunter2@corp.internal/api\"}"
    );

    let scrubbed = anon.anonymize_text(payload);
    for leaked in [
        "rawkey999",
        "secretjwt123",
        "dXNlcjpwYXNz",
        "cHJveHk6c2VjcmV0",
        "sid=abc123",
        "cook111",
        "cook222",
        "setcook333",
        "singlequotedkey444",
        "multikey555",
        "multijwt666",
        "multicook777",
        "nestedkey888",
        "nestedjwt999",
        "compactpass101",
        "alice",
        "hunter2",
        "corp.internal",
    ] {
        assert!(
            !scrubbed.contains(leaked),
            "compact JSON free text leaked `{leaked}`:\n{scrubbed}"
        );
    }

    assert!(scrubbed.contains("\"foo\":\"bar\""));
    assert!(scrubbed.contains("\"next\":\"keepme\""));
    assert!(scrubbed.contains("secret_"));
    assert!(scrubbed.contains("https://url_"));
}

#[test]
fn anonymizer_scrubs_compact_json_arrays_of_objects_and_nested_collections_in_free_text() {
    let salt = SecretSalt::new(b"compact-json-arrays-salt").expect("salt");
    let mut cfg = AnonymizerConfig::with_salt(salt);
    cfg.known_usernames.push("alice".to_owned());
    let mut anon = SessionAnonymizer::new(cfg);

    let payload = concat!(
        "[{\"name\":\"alice\"},{\"X-Api-Key\":\"rawkey999\"}]\n",
        "[{\"a\":1},{\"password\":\"compactpass101\"}]\n",
        "[{\"a\":1},{\"Authorization\":\"Bearer secretjwt123\"}]\n",
        "[{\"a\":1},{\"Authorization\":\"Bearer multijwt456\"},{\"Cookie\":\"sid=cook111; csrf=cook222\"},{\"next\":\"keepme\"}]\n",
        "{\"items\":[{\"name\":\"alice\"},{\"X-Api-Key\":\"nestedarrkey777\"},{\"url\":\"https://alice:hunter2@corp.internal/v1?a=1&token=arrtok888\"}]}\n",
        "[[{\"password\":\"deepnestedpass999\"}]]\n",
        "[{\"name\":\"Authorization\",\"value\":\"Bearer pairvaljwt333\"}]\n",
        "--payload='{\"password\":\"flagjsonpass555\",\"url\":\"https://alice:hunter2@corp.internal/x\"}'"
    );

    let scrubbed = anon.anonymize_text(payload);
    for leaked in [
        "alice",
        "rawkey999",
        "compactpass101",
        "secretjwt123",
        "multijwt456",
        "cook111",
        "cook222",
        "nestedarrkey777",
        "hunter2",
        "corp.internal",
        "arrtok888",
        "deepnestedpass999",
        "pairvaljwt333",
        "flagjsonpass555",
    ] {
        assert!(
            !scrubbed.contains(leaked),
            "compact JSON array free text leaked `{leaked}`:\n{scrubbed}"
        );
    }

    assert!(scrubbed.contains("\"a\":1"));
    assert!(scrubbed.contains("\"next\":\"keepme\""));
    assert!(scrubbed.contains("secret_"));
    assert!(scrubbed.contains("https://url_"));
    assert!(scrubbed.contains("user_1"));
}

#[test]
fn error_redactor_scrubs_quoted_key_values_compact_json_secrets_and_embedded_urls() {
    let raw_diag = concat!(
        "spawn failed: --proxy=\"https://user:hunter2@proxy.internal:8080\" ",
        "--endpoint=\"https://user:hunter2@api.internal/v1?a=1&b=2\" ",
        "--url=\"https://user:hunter2@api.internal/v1?a=1&token=qtok99&b=2\" ",
        "--arg=\"ghp_1234567890abcdef1234567890abcdef\" ",
        "--alt='sk-ant-api03-secretvalue123456' ",
        "--payload='{\"password\":\"flagpass77\",\"url\":\"https://bob:pass42@svc.internal/x\"}' ",
        "--format=\"json\"\n",
        "{\"password\":\"rawpass99\",\"url\":\"https://alice:hunter2@api.internal/v1\"}\n",
        "[{\"a\":1},{\"password\":\"compactpass101\"},{\"url\":\"https://alice:hunter2@api.internal/v1?a=1&token=jsontok77\"}]\n",
        "{\"password\": \"spacedpass88\", \"input_tokens\": 120, \"next\": \"keepme\"}"
    );

    let direct = redact_diagnostic_text(raw_diag);
    let err = SessionOpsError::Network(raw_diag.to_owned());
    let display = format!("{err}");
    let debug = format!("{err:?}");

    for rendered in [&direct, &display, &debug] {
        for leaked in [
            "user:hunter2",
            "hunter2",
            "qtok99",
            "ghp_1234567890",
            "sk-ant-api03",
            "flagpass77",
            "bob:pass42",
            "pass42",
            "rawpass99",
            "alice:hunter2",
            "compactpass101",
            "jsontok77",
            "spacedpass88",
        ] {
            assert!(
                !rendered.contains(leaked),
                "diagnostic output leaked `{leaked}`:\n{rendered}"
            );
        }
        assert!(rendered.contains("proxy.internal:8080"));
        assert!(rendered.contains("api.internal/v1?a=1&b=2"));
        assert!(
            rendered.contains("--format=\\\"json\\\"") || rendered.contains("--format=\"json\"")
        );
        assert!(rendered.contains("120"));
        assert!(rendered.contains("keepme"));
        assert!(rendered.contains(REDACTED_SECRET_PLACEHOLDER));
    }
}

#[test]
fn archive_indexes_native_oms_sessions_and_rejects_oms_foreign_jsonl_tailing() {
    let mut archive = TranscriptArchive::open_in_memory().expect("open in-memory archive");
    let mut oms_session = build_sample_session(
        "oms-native-sess-1",
        "/workspace/oms-next",
        "Native OMS Archive Check",
        1_766_300_100_000,
        "Inspect native_oms_archive_sentinel token",
        "Confirmed native OMS indexing works cleanly.",
    );
    oms_session.source = ForeignSource::Oms;

    let report = archive
        .index_session(&oms_session)
        .expect("index native OMS session");
    assert_eq!(report.messages_indexed, 2);
    assert!(!report.skipped_unchanged);

    let hits = archive
        .search_archive(&ArchiveSearchQuery::new("native_oms_archive_sentinel"))
        .expect("search archived native OMS session");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].session_id.as_str(), "oms-native-sess-1");
    assert_eq!(hits[0].source, ForeignSource::Oms);

    let temp_dir = TempDir::new().expect("tempdir");
    let jsonl_path = temp_dir.path().join("native.jsonl");
    fs::write(&jsonl_path, "{}\n").expect("write dummy jsonl");
    let tail_err = archive
        .index_jsonl_file(ForeignSource::Oms, &jsonl_path, &ImportLimits::default())
        .expect_err("index_jsonl_file must reject ForeignSource::Oms");
    assert!(matches!(tail_err, SessionOpsError::InvalidInput(_)));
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
