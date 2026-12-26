//! Behavior tests for persistent PTY service host unit generation (`systemd`, `launchd`, `WinSW`)
//! and the SHA-256 verified GitHub Releases self-updater (`oms update`).

use std::{
    collections::{BTreeMap, HashMap},
    fs,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex},
};

use oms_contracts::{ContentDigest, RedirectPolicy};
use oms_session_ops::{
    InstallOwnership, OwnershipProbeContext, ReleaseCheckConfig, ReleaseEvaluation,
    ReleaseTransport, SelfUpdater, ServiceAction, ServiceId, ServiceManifest, SessionOpsError,
    TargetServicePlatform, TransportResponse, UpdateChannel, UpdateExecutionOutcome,
    WindowsServiceAccount, apply_verified_binary_update, delegation_plan, detect_install_ownership,
    fetch_with_redirect_policy, generate_service_unit, github_asset_redirect_policy,
    launchd_lifecycle_commands, parse_and_select_release_asset, parse_service_cli_args,
    parse_systemd_exec_start, quote_systemd_word, quote_windows_command_arg, render_launchd_plist,
    render_systemd_unit, render_winsw_xml, verify_downloaded_binary, verify_winsw_binary_sha256,
};
use semver::Version;
use serde_json::json;
use tempfile::TempDir;
use url::Url;

fn sample_service_manifest() -> ServiceManifest {
    let mut env = BTreeMap::new();
    env.insert("PATH".to_owned(), "/usr/local/bin:/usr/bin".to_owned());
    env.insert("OMS_CONFIG_DIR".to_owned(), "/home/alice/.oms".to_owned());
    env.insert(
        "OMS_API_TOKEN".to_owned(),
        "super-secret-value-must-redact".to_owned(),
    );
    ServiceManifest {
        service_id: ServiceId::new("oms-alice-work").expect("valid service id"),
        profile: Some("work".to_owned()),
        user: "alice".to_owned(),
        executable: PathBuf::from("/opt/my apps/oms/bin/oms"),
        arguments: vec![
            "--profile".to_owned(),
            "work".to_owned(),
            "service".to_owned(),
            "run".to_owned(),
        ],
        working_directory: PathBuf::from("/home/alice"),
        log_directory: PathBuf::from("/home/alice/.oms/service/logs"),
        endpoint: "/run/user/1000/oms-work.sock".to_owned(),
        environment: env,
        stop_grace_seconds: 15,
        restart_delay_seconds: 10,
        windows_account: Some(
            WindowsServiceAccount::new("WORKSTATION", "alice", "S-1-5-21-100-200-300-1001")
                .expect("valid user SID"),
        ),
    }
}

#[test]
fn service_cli_parser_handles_lifecycle_actions_profile_and_standalone_bypass() {
    let install = parse_service_cli_args(&["service", "install", "--profile", "work"])
        .expect("parse install");
    assert_eq!(install.action, Some(ServiceAction::Install));
    assert_eq!(install.profile.as_deref(), Some("work"));
    assert!(!install.standalone);

    let standalone = parse_service_cli_args(&["--standalone"]).expect("parse standalone");
    assert_eq!(standalone.action, None);
    assert!(standalone.standalone);

    let status = parse_service_cli_args(&["service", "status"]).expect("parse status");
    assert_eq!(status.action, Some(ServiceAction::Status));

    let uninstall = parse_service_cli_args(&["service", "uninstall"]).expect("parse uninstall");
    assert_eq!(uninstall.action, Some(ServiceAction::Uninstall));

    let conflict = parse_service_cli_args(&["service", "install", "--standalone"])
        .expect_err("combining install and --standalone must fail");
    assert!(matches!(conflict, SessionOpsError::InvalidInput(_)));
}

#[test]
fn systemd_unit_generation_quotes_specifiers_and_roundtrips_exec_start() {
    let mut manifest = sample_service_manifest();
    manifest
        .arguments
        .push("arg with %h \"quotes\" and \\slash".to_owned());

    // Debug representation must redact secret env variables.
    let debug_str = format!("{manifest:?}");
    assert!(!debug_str.contains("super-secret-value-must-redact"));
    assert!(debug_str.contains("[REDACTED]"));

    let unit = render_systemd_unit(&manifest).expect("render systemd unit");
    assert_eq!(unit.platform, TargetServicePlatform::SystemdUser);
    assert_eq!(unit.unit_filename, "oms-alice-work.service");
    assert!(unit.content.contains("[Unit]"));
    assert!(unit.content.contains("[Service]"));
    assert!(unit.content.contains("[Install]"));
    assert!(unit.content.contains("KillMode=mixed"));
    assert!(unit.content.contains("SuccessExitStatus=143 130"));
    assert!(unit.content.contains("%%h"));

    let parsed_cmd = parse_systemd_exec_start(&unit.content).expect("parse ExecStart");
    assert_eq!(parsed_cmd[0], "/opt/my apps/oms/bin/oms");
    assert_eq!(
        parsed_cmd.last().map(String::as_str),
        Some("arg with %h \"quotes\" and \\slash")
    );

    // Newline injection in unit word must fail closed.
    let err = quote_systemd_word("safe\nExecStartPre=/bin/evil")
        .expect_err("newline injection must be refused");
    assert!(matches!(err, SessionOpsError::SecurityPolicy(_)));
}

#[test]
fn launchd_plist_generation_escapes_xml_and_emits_required_keys() {
    let mut manifest = sample_service_manifest();
    manifest.executable = PathBuf::from("/Applications/OMS & Co <Beta>/oms");
    manifest
        .environment
        .insert("XML_SAFE".to_owned(), "a < b & c > \"d\"".to_owned());

    let unit = render_launchd_plist(&manifest).expect("render launchd plist");
    assert_eq!(unit.platform, TargetServicePlatform::LaunchdAgent);
    assert_eq!(unit.unit_filename, "io.ohmysoup.oms-alice-work.plist");
    assert!(unit.content.contains("<key>Label</key>"));
    assert!(unit.content.contains("<key>ProgramArguments</key>"));
    assert!(unit.content.contains("<key>EnvironmentVariables</key>"));
    assert!(unit.content.contains("<key>KeepAlive</key>"));
    assert!(
        unit.content
            .contains("/Applications/OMS &amp; Co &lt;Beta&gt;/oms")
    );
    assert!(unit.content.contains("a &lt; b &amp; c &gt; \"d\""));
    assert!(!unit.content.contains("<Beta>"));
}

#[test]
fn winsw_xml_generation_escapes_xml_enforces_user_sid_and_blocks_percent_expansion() {
    let mut manifest = sample_service_manifest();
    manifest.executable = PathBuf::from("C:\\Program Files\\OMS & Tools\\oms.exe");
    manifest.working_directory = PathBuf::from("C:\\Users\\alice");
    manifest.log_directory = PathBuf::from("C:\\Users\\alice\\.oms\\logs");
    manifest.environment.clear();
    manifest
        .environment
        .insert("OMS_LABEL".to_owned(), "a&b\"c<d>".to_owned());

    let unit = generate_service_unit(TargetServicePlatform::WinSwXml, &manifest)
        .expect("render WinSW XML");
    assert_eq!(unit.platform, TargetServicePlatform::WinSwXml);
    assert_eq!(unit.unit_filename, "oms-alice-work.xml");
    assert!(unit.content.contains("\r\n"));
    assert!(
        unit.content
            .contains("<executable>C:\\Program Files\\OMS &amp; Tools\\oms.exe</executable>")
    );
    assert!(unit.content.contains("value=\"a&amp;b&quot;c&lt;d&gt;\""));
    assert!(unit.content.contains("S-1-5-21-100-200-300-1001"));

    // LocalSystem SID must be rejected fail-closed.
    let bad_sid = WindowsServiceAccount::new("NT AUTHORITY", "SYSTEM", "S-1-5-18")
        .expect_err("LocalSystem SID must be rejected");
    assert!(matches!(bad_sid, SessionOpsError::SecurityPolicy(_)));

    // `%VAR%` expansion injection in paths or args must fail closed for WinSW.
    let percent_arg = quote_windows_command_arg("%APPDATA%\\evil")
        .expect_err("WinSW arg with % must fail closed");
    assert!(matches!(percent_arg, SessionOpsError::SecurityPolicy(_)));

    manifest.executable = PathBuf::from("C:\\Users\\%USERNAME%\\oms.exe");
    let percent_path = render_winsw_xml(&manifest).expect_err("WinSW path with % must fail");
    assert!(matches!(percent_path, SessionOpsError::SecurityPolicy(_)));

    // Tampered WinSW executable must fail pinned SHA-256 verification.
    let tamper_err =
        verify_winsw_binary_sha256(b"not-real-winsw").expect_err("tampered WinSW must fail");
    assert!(matches!(tamper_err, SessionOpsError::IntegrityMismatch(_)));
}

#[test]
fn updater_detects_brew_mise_nix_and_standalone_ownership_for_clean_delegation() {
    let mut brew_ctx = OwnershipProbeContext::standalone("/opt/homebrew/bin/oms");
    brew_ctx.homebrew_prefix = Some(PathBuf::from("/opt/homebrew"));
    let brew_owner = detect_install_ownership(&brew_ctx);
    assert!(matches!(brew_owner, InstallOwnership::Homebrew { .. }));
    let brew_plan = delegation_plan(&brew_owner).expect("brew delegation plan");
    assert_eq!(brew_plan.program.as_deref(), Some("brew"));
    assert_eq!(brew_plan.args.first().map(String::as_str), Some("upgrade"));

    let mut mise_ctx = OwnershipProbeContext::standalone("/home/alice/.local/share/mise/shims/oms");
    mise_ctx.mise_data_dir = Some(PathBuf::from("/home/alice/.local/share/mise"));
    let mise_owner = detect_install_ownership(&mise_ctx);
    assert!(matches!(mise_owner, InstallOwnership::Mise { .. }));
    let mise_plan = delegation_plan(&mise_owner).expect("mise delegation plan");
    assert_eq!(mise_plan.program.as_deref(), Some("mise"));

    let nix_ctx = OwnershipProbeContext::standalone("/nix/store/abc123-oms-0.1.0/bin/oms");
    let nix_owner = detect_install_ownership(&nix_ctx);
    assert_eq!(nix_owner, InstallOwnership::NixStore);
    let nix_plan = delegation_plan(&nix_owner).expect("nix guidance");
    assert_eq!(nix_plan.program, None);

    let standalone_ctx = OwnershipProbeContext::standalone("/home/alice/.local/bin/oms");
    let standalone_owner = detect_install_ownership(&standalone_ctx);
    assert!(matches!(
        standalone_owner,
        InstallOwnership::StandaloneBinary { .. }
    ));
    assert!(delegation_plan(&standalone_owner).is_none());
}

#[test]
fn updater_validates_manifest_and_rejects_draft_prerelease_spoofed_url_and_missing_digest() {
    let payload = b"verified-oms-binary-v0.2.0";
    let digest = ContentDigest::sha256_of(payload);
    let config = ReleaseCheckConfig::new(Version::new(0, 1, 0), "oms-linux-x64");

    let valid_manifest = json!({
        "tag_name": "v0.2.0",
        "draft": false,
        "prerelease": false,
        "assets": [{
            "name": "oms-linux-x64",
            "state": "uploaded",
            "size": payload.len(),
            "digest": format!("sha256:{}", digest.as_hex()),
            "browser_download_url": "https://github.com/Oh-My-Soup/oms-next/releases/download/v0.2.0/oms-linux-x64"
        }]
    });

    let eval = parse_and_select_release_asset(
        &serde_json::to_vec(&valid_manifest).expect("json"),
        &config,
    )
    .expect("valid manifest should evaluate");
    assert!(
        matches!(eval, ReleaseEvaluation::UpdateAvailable(asset) if asset.expected_digest == digest)
    );

    // Draft rejected.
    let mut draft = valid_manifest.clone();
    draft["draft"] = json!(true);
    let err = parse_and_select_release_asset(&serde_json::to_vec(&draft).unwrap(), &config)
        .expect_err("draft must be rejected");
    assert!(matches!(err, SessionOpsError::SecurityPolicy(_)));

    // Prerelease rejected on Stable, accepted on Canary.
    let mut pre = valid_manifest.clone();
    pre["tag_name"] = json!("v0.2.0-rc.1");
    pre["prerelease"] = json!(true);
    pre["assets"][0]["browser_download_url"] =
        json!("https://github.com/Oh-My-Soup/oms-next/releases/download/v0.2.0-rc.1/oms-linux-x64");
    assert!(parse_and_select_release_asset(&serde_json::to_vec(&pre).unwrap(), &config).is_err());

    let mut canary_cfg = config.clone();
    canary_cfg.channel = UpdateChannel::Canary;
    assert!(
        parse_and_select_release_asset(&serde_json::to_vec(&pre).unwrap(), &canary_cfg).is_ok()
    );

    // Spoofed external download URL rejected.
    let mut spoofed = valid_manifest.clone();
    spoofed["assets"][0]["browser_download_url"] = json!("https://evil.example/oms-linux-x64");
    assert!(
        parse_and_select_release_asset(&serde_json::to_vec(&spoofed).unwrap(), &config).is_err()
    );

    // Missing SHA-256 digest rejected.
    let mut unsigned = valid_manifest;
    unsigned["assets"][0]["digest"] = json!(null);
    assert!(
        parse_and_select_release_asset(&serde_json::to_vec(&unsigned).unwrap(), &config).is_err()
    );
}

type RecordedRequestHeaders = Vec<(String, Vec<(String, String)>)>;

#[derive(Clone, Default)]
struct MockTransport {
    routes: Arc<HashMap<String, TransportResponse>>,
    seen_headers: Arc<Mutex<RecordedRequestHeaders>>,
}

impl ReleaseTransport for MockTransport {
    fn get_once<'a>(
        &'a self,
        url: &'a Url,
        headers: &'a [(String, String)],
        _max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<TransportResponse, SessionOpsError>> + Send + 'a>> {
        let key = url.as_str().to_owned();
        let captured = headers.to_vec();
        Box::pin(async move {
            self.seen_headers
                .lock()
                .expect("lock headers")
                .push((key.clone(), captured));
            self.routes
                .get(&key)
                .cloned()
                .ok_or_else(|| SessionOpsError::NotFound(format!("mock route missing: {key}")))
        })
    }
}

#[tokio::test]
async fn updater_enforces_redirect_policy_strips_auth_verifies_sha256_and_rejects_tampering() {
    let temp_dir = TempDir::new().expect("tempdir");
    let target_bin = temp_dir.path().join("oms");
    fs::write(&target_bin, b"old-binary-v0.1.0").expect("seed existing binary");

    let new_binary = b"fresh-verified-binary-v0.2.0";
    let expected_digest = ContentDigest::sha256_of(new_binary);
    let manifest_bytes = serde_json::to_vec(&json!({
        "tag_name": "v0.2.0",
        "draft": false,
        "prerelease": false,
        "assets": [{
            "name": "oms-linux-x64",
            "state": "uploaded",
            "size": new_binary.len(),
            "digest": format!("sha256:{}", expected_digest.as_hex()),
            "browser_download_url": "https://github.com/Oh-My-Soup/oms-next/releases/download/v0.2.0/oms-linux-x64"
        }]
    }))
    .expect("manifest");

    let mut routes = HashMap::new();
    routes.insert(
        "https://api.github.com/repos/Oh-My-Soup/oms-next/releases/latest".to_owned(),
        TransportResponse {
            status: 200,
            location: None,
            body: manifest_bytes,
        },
    );
    routes.insert(
        "https://github.com/Oh-My-Soup/oms-next/releases/download/v0.2.0/oms-linux-x64".to_owned(),
        TransportResponse {
            status: 302,
            location: Some("https://objects.githubusercontent.com/assets/oms-linux-x64".to_owned()),
            body: Vec::new(),
        },
    );
    routes.insert(
        "https://objects.githubusercontent.com/assets/oms-linux-x64".to_owned(),
        TransportResponse {
            status: 200,
            location: None,
            body: new_binary.to_vec(),
        },
    );
    routes.insert(
        "https://github.com/redirect-to-evil".to_owned(),
        TransportResponse {
            status: 302,
            location: Some("https://attacker.example/malware".to_owned()),
            body: Vec::new(),
        },
    );

    let transport = MockTransport {
        routes: Arc::new(routes),
        seen_headers: Arc::new(Mutex::new(Vec::new())),
    };

    // 1. RedirectPolicy::DenyAll refuses any 302 redirect.
    let asset_url =
        Url::parse("https://github.com/Oh-My-Soup/oms-next/releases/download/v0.2.0/oms-linux-x64")
            .unwrap();
    let deny_err = fetch_with_redirect_policy(
        &transport,
        &asset_url,
        &[("Authorization".to_owned(), "Bearer secret-token".to_owned())],
        &RedirectPolicy::DenyAll,
        1024,
    )
    .await
    .expect_err("DenyAll must block redirect");
    assert!(matches!(deny_err, SessionOpsError::SecurityPolicy(_)));

    // 2. Allowlist policy rejects redirect to unauthorized host.
    let evil_url = Url::parse("https://github.com/redirect-to-evil").unwrap();
    let evil_err = fetch_with_redirect_policy(
        &transport,
        &evil_url,
        &[],
        &github_asset_redirect_policy(),
        1024,
    )
    .await
    .expect_err("evil redirect host must be rejected");
    assert!(matches!(evil_err, SessionOpsError::SecurityPolicy(_)));

    // 3. Cross-origin allowed redirect strips Authorization header (`RFC-0001 B5`).
    let allowed_body = fetch_with_redirect_policy(
        &transport,
        &asset_url,
        &[("Authorization".to_owned(), "Bearer secret-token".to_owned())],
        &github_asset_redirect_policy(),
        1024,
    )
    .await
    .expect("allowlisted GitHub CDN redirect should succeed");
    assert_eq!(allowed_body, new_binary);
    {
        let headers_log = transport.seen_headers.lock().expect("lock");
        let cdn_call = headers_log
            .iter()
            .rev()
            .find(|(url, _)| url.contains("objects.githubusercontent.com"))
            .expect("CDN call recorded");
        assert!(
            !cdn_call
                .1
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("authorization")),
            "Authorization header must be stripped on cross-origin redirect"
        );
    }

    // 4. Tampered bytes fail SHA-256 verification and leave existing binary untouched!
    let tampered = b"fresh-TAMPERED-binary-v0.2.0";
    let tamper_err = apply_verified_binary_update(
        &target_bin,
        tampered,
        u64::try_from(new_binary.len()).unwrap(),
        &expected_digest,
    )
    .expect_err("tampered download must be rejected");
    assert!(matches!(tamper_err, SessionOpsError::IntegrityMismatch(_)));
    assert_eq!(
        fs::read(&target_bin).expect("original binary untouched"),
        b"old-binary-v0.1.0"
    );

    // 5. Truncated download fails size verification cleanly.
    let trunc_err = verify_downloaded_binary(
        b"short",
        u64::try_from(new_binary.len()).unwrap(),
        &expected_digest,
    )
    .expect_err("truncated download must fail");
    assert!(matches!(trunc_err, SessionOpsError::IntegrityMismatch(_)));

    // 6. Check-only mode reports available update without touching disk.
    let mut cfg = ReleaseCheckConfig::new(Version::new(0, 1, 0), "oms-linux-x64");
    cfg.redirect_policy = github_asset_redirect_policy();
    let updater = SelfUpdater::new(transport, cfg);
    let probe = OwnershipProbeContext::standalone(&target_bin);

    let check_outcome = updater
        .run_update(&probe, true)
        .await
        .expect("check-only should succeed");
    assert!(matches!(
        check_outcome,
        UpdateExecutionOutcome::UpdateAvailableOnly(_)
    ));
    assert_eq!(
        fs::read(&target_bin).expect("check-only leaves binary untouched"),
        b"old-binary-v0.1.0"
    );

    // 7. Package-manager owned installation delegates cleanly without touching binary.
    let mut brew_probe = OwnershipProbeContext::standalone("/opt/homebrew/bin/oms");
    brew_probe.homebrew_prefix = Some(PathBuf::from("/opt/homebrew"));
    let delegated = updater
        .run_update(&brew_probe, false)
        .await
        .expect("brew delegation should succeed");
    assert!(matches!(
        delegated,
        UpdateExecutionOutcome::DelegatedToPackageManager { .. }
    ));

    // 8. Full verified SelfUpdater flow replaces target executable atomically.
    let outcome = updater
        .run_update(&probe, false)
        .await
        .expect("verified self-update should succeed");
    assert!(matches!(outcome, UpdateExecutionOutcome::Installed { .. }));
    assert_eq!(fs::read(&target_bin).expect("read new binary"), new_binary);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&target_bin).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "updated executable must be chmod 0755");
    }
}

#[test]
fn systemd_unit_emits_unquoted_working_directory_escapes_dollar_and_blocks_line_continuation() {
    let mut manifest = sample_service_manifest();
    manifest.executable = PathBuf::from("/bin/true");
    manifest.working_directory = PathBuf::from("/tmp/work dir %h");
    manifest.arguments = vec![
        "$HOME".to_owned(),
        "${PATH}".to_owned(),
        "$$literal".to_owned(),
        "%u".to_owned(),
    ];
    manifest.environment.clear();
    manifest
        .environment
        .insert("LITERAL_PRICE".to_owned(), "$10 %u".to_owned());

    let unit = render_systemd_unit(&manifest).expect("render systemd unit");
    assert!(
        unit.content
            .contains("WorkingDirectory=/tmp/work dir %%h\n"),
        "WorkingDirectory= must be unquoted with %% escaped: {}",
        unit.content
    );
    assert!(
        !unit.content.contains("WorkingDirectory=\""),
        "WorkingDirectory= must never be quoted"
    );
    assert!(
        unit.content
            .contains("\"$$HOME\" \"$${PATH}\" \"$$$$literal\" \"%%u\""),
        "ExecStart= must escape $ as $$ and % as %%: {}",
        unit.content
    );
    assert!(
        unit.content
            .contains("Environment=\"LITERAL_PRICE=$10 %%u\""),
        "Environment= must not double $ (systemd.exec(5)): {}",
        unit.content
    );

    let parsed = parse_systemd_exec_start(&unit.content).expect("roundtrip ExecStart");
    assert_eq!(
        parsed,
        vec![
            "/bin/true".to_owned(),
            "$HOME".to_owned(),
            "${PATH}".to_owned(),
            "$$literal".to_owned(),
            "%u".to_owned(),
        ]
    );

    assert_eq!(quote_systemd_word("$VAR").expect("quote"), "\"$$VAR\"");

    // Trailing backslash in WorkingDirectory= triggers systemd line continuation and must fail closed.
    let mut bad_wd = manifest.clone();
    bad_wd.working_directory = PathBuf::from("/tmp/continue\\");
    let wd_err = render_systemd_unit(&bad_wd).expect_err("trailing backslash must fail closed");
    assert!(matches!(wd_err, SessionOpsError::SecurityPolicy(_)));

    // Verify rendered unit passes `systemd-analyze verify` when available on Linux.
    #[cfg(target_os = "linux")]
    if Path::new("/usr/bin/systemd-analyze").is_file() {
        let mut verifiable = manifest;
        verifiable.working_directory = PathBuf::from("/tmp");
        let rendered = render_systemd_unit(&verifiable).expect("render verifiable unit");
        let temp_dir = TempDir::new().expect("tempdir");
        let unit_path = temp_dir.path().join(&rendered.unit_filename);
        fs::write(&unit_path, &rendered.content).expect("write unit");
        let output = std::process::Command::new("/usr/bin/systemd-analyze")
            .arg("verify")
            .arg(&unit_path)
            .output()
            .expect("run systemd-analyze");
        assert!(
            output.status.success(),
            "systemd-analyze verify failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn winsw_rejects_deserialized_local_system_sddl_injection_and_account_percent_expansion() {
    // Deserializing LocalSystem or SDDL-injected SIDs must fail immediately.
    let local_system_json = r#"{"domain":"NT AUTHORITY","user":"SYSTEM","sid":"S-1-5-18"}"#;
    assert!(serde_json::from_str::<WindowsServiceAccount>(local_system_json).is_err());

    let sddl_inject_json = r#"{"domain":"CORP","user":"alice","sid":"S-1-5-18)(A;;FA;;;WD"}"#;
    assert!(serde_json::from_str::<WindowsServiceAccount>(sddl_inject_json).is_err());

    let sddl_suffix_json =
        r#"{"domain":"CORP","user":"alice","sid":"S-1-5-21-100-200-300-1001)(A;;FA;;;WD"}"#;
    assert!(serde_json::from_str::<WindowsServiceAccount>(sddl_suffix_json).is_err());

    // Deserializing a ServiceManifest carrying a hostile windows_account must fail closed.
    let mut valid_manifest_json =
        serde_json::to_value(sample_service_manifest()).expect("serialize manifest");
    valid_manifest_json["windows_account"] = json!({
        "domain": "WORKSTATION",
        "user": "alice",
        "sid": "S-1-5-18)(A;;FA;;;WD"
    });
    assert!(serde_json::from_value::<ServiceManifest>(valid_manifest_json).is_err());

    // `%` expansion in domain or username must fail closed in both new() and Deserialize.
    let pct_domain =
        WindowsServiceAccount::new("%USERDOMAIN%", "alice", "S-1-5-21-100-200-300-1001")
            .expect_err("domain with % must fail");
    assert!(matches!(pct_domain, SessionOpsError::SecurityPolicy(_)));

    let pct_user =
        WindowsServiceAccount::new("WORKSTATION", "%USERNAME%", "S-1-5-21-100-200-300-1001")
            .expect_err("user with % must fail");
    assert!(matches!(pct_user, SessionOpsError::SecurityPolicy(_)));

    let pct_json =
        r#"{"domain":"WORKSTATION","user":"%USERNAME%","sid":"S-1-5-21-100-200-300-1001"}"#;
    assert!(serde_json::from_str::<WindowsServiceAccount>(pct_json).is_err());

    let valid = WindowsServiceAccount::new("WORKSTATION", "alice", "S-1-5-21-100-200-300-1001")
        .expect("valid account");
    assert_eq!(valid.domain(), "WORKSTATION");
    assert_eq!(valid.user(), "alice");
    assert_eq!(valid.sid(), "S-1-5-21-100-200-300-1001");
    assert!(valid.validate().is_ok());
}

#[test]
fn launchd_lifecycle_commands_emit_concrete_uid_and_absolute_plist_path() {
    let manifest = sample_service_manifest();
    let unit = render_launchd_plist(&manifest).expect("render launchd plist");
    let cmds = &unit.lifecycle_commands;
    for argv in [
        &cmds.install,
        &cmds.start,
        &cmds.stop,
        &cmds.status,
        &cmds.uninstall,
    ] {
        for token in argv {
            assert!(
                !token.contains("$UID"),
                "launchctl argv must not contain unexpanded $UID: {argv:?}"
            );
            assert!(
                !token.starts_with("~/"),
                "launchctl argv must not contain unexpanded ~/: {argv:?}"
            );
        }
    }
    assert!(cmds.install[2].starts_with("gui/"));
    assert!(
        cmds.install[2]
            .strip_prefix("gui/")
            .is_some_and(|uid| !uid.is_empty() && uid.bytes().all(|byte| byte.is_ascii_digit()))
    );
    assert!(cmds.install[3].starts_with('/'));
    assert!(cmds.install[3].ends_with("/Library/LaunchAgents/io.ohmysoup.oms-alice-work.plist"));

    let explicit = launchd_lifecycle_commands(&manifest.service_id, 501, Path::new("/Users/alice"))
        .expect("explicit launchd commands");
    assert_eq!(
        explicit.install,
        vec![
            "launchctl",
            "bootstrap",
            "gui/501",
            "/Users/alice/Library/LaunchAgents/io.ohmysoup.oms-alice-work.plist"
        ]
    );
    assert_eq!(
        explicit.status,
        vec!["launchctl", "print", "gui/501/io.ohmysoup.oms-alice-work"]
    );
}

#[tokio::test]
async fn updater_strips_all_sensitive_headers_on_cross_origin_redirect_and_supports_canary_channel()
{
    let canary_bin = b"canary-prerelease-binary-v0.2.0-rc.2";
    let canary_digest = ContentDigest::sha256_of(canary_bin);
    let releases_array = serde_json::to_vec(&json!([
        {
            "tag_name": "v0.3.0-draft.1",
            "draft": true,
            "prerelease": true,
            "assets": []
        },
        {
            "tag_name": "v0.2.0-rc.1",
            "draft": false,
            "prerelease": true,
            "assets": [{
                "name": "oms-linux-x64",
                "state": "uploaded",
                "size": canary_bin.len(),
                "digest": format!("sha256:{}", canary_digest.as_hex()),
                "browser_download_url": "https://github.com/Oh-My-Soup/oms-next/releases/download/v0.2.0-rc.1/oms-linux-x64"
            }]
        },
        {
            "tag_name": "v0.2.0-rc.2",
            "draft": false,
            "prerelease": true,
            "assets": [{
                "name": "oms-linux-x64",
                "state": "uploaded",
                "size": canary_bin.len(),
                "digest": format!("sha256:{}", canary_digest.as_hex()),
                "browser_download_url": "https://github.com/Oh-My-Soup/oms-next/releases/download/v0.2.0-rc.2/oms-linux-x64"
            }]
        }
    ]))
    .expect("releases array");

    let mut routes = HashMap::new();
    routes.insert(
        "https://api.github.com/repos/Oh-My-Soup/oms-next/releases?per_page=20".to_owned(),
        TransportResponse {
            status: 200,
            location: None,
            body: releases_array,
        },
    );
    routes.insert(
        "https://github.com/Oh-My-Soup/oms-next/releases/download/v0.2.0-rc.2/oms-linux-x64"
            .to_owned(),
        TransportResponse {
            status: 302,
            location: Some(
                "https://objects.githubusercontent.com/assets/oms-linux-x64-canary".to_owned(),
            ),
            body: Vec::new(),
        },
    );
    routes.insert(
        "https://objects.githubusercontent.com/assets/oms-linux-x64-canary".to_owned(),
        TransportResponse {
            status: 200,
            location: None,
            body: canary_bin.to_vec(),
        },
    );

    let transport = MockTransport {
        routes: Arc::new(routes),
        seen_headers: Arc::new(Mutex::new(Vec::new())),
    };

    // 1. Cross-origin redirect strips Authorization, Proxy-Authorization, Cookie, and X-Api-Key.
    let initial_url = Url::parse(
        "https://github.com/Oh-My-Soup/oms-next/releases/download/v0.2.0-rc.2/oms-linux-x64",
    )
    .unwrap();
    let sent_headers = vec![
        ("Authorization".to_owned(), "Bearer top-secret".to_owned()),
        (
            "Proxy-Authorization".to_owned(),
            "Basic cHJveHk6c2VjcmV0".to_owned(),
        ),
        ("Cookie".to_owned(), "session=abc123; csrf=xyz".to_owned()),
        ("X-Api-Key".to_owned(), "api-key-secret".to_owned()),
        ("Accept".to_owned(), "application/octet-stream".to_owned()),
    ];
    let body = fetch_with_redirect_policy(
        &transport,
        &initial_url,
        &sent_headers,
        &github_asset_redirect_policy(),
        4096,
    )
    .await
    .expect("cross-origin allowed redirect");
    assert_eq!(body, canary_bin);

    {
        let headers_log = transport.seen_headers.lock().expect("lock");
        let (_, cdn_headers) = headers_log
            .iter()
            .rev()
            .find(|(url, _)| url.contains("objects.githubusercontent.com"))
            .expect("CDN hop recorded");
        for forbidden in [
            "authorization",
            "proxy-authorization",
            "cookie",
            "x-api-key",
        ] {
            assert!(
                !cdn_headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case(forbidden)),
                "header `{forbidden}` must be stripped on cross-origin redirect: {cdn_headers:?}"
            );
        }
        assert!(
            cdn_headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("accept"))
        );
    }

    // 2. UpdateChannel::Canary queries `/releases?per_page=20` and selects highest prerelease.
    let mut canary_cfg = ReleaseCheckConfig::new(Version::new(0, 1, 0), "oms-linux-x64");
    canary_cfg.channel = UpdateChannel::Canary;
    canary_cfg.redirect_policy = github_asset_redirect_policy();
    let updater = SelfUpdater::new(transport, canary_cfg);
    let eval = updater.check_for_update().await.expect("canary check");
    assert!(matches!(
        eval,
        ReleaseEvaluation::UpdateAvailable(asset) if asset.tag == "v0.2.0-rc.2"
    ));
}

#[test]
fn updater_ownership_preserves_path_roots_handles_windows_case_and_resolves_relative_symlinks() {
    // Relative path must never match absolute `/nix/store`.
    let rel_ctx = OwnershipProbeContext::standalone("nix/store/abc-oms/bin/oms");
    assert!(matches!(
        detect_install_ownership(&rel_ctx),
        InstallOwnership::StandaloneBinary { .. }
    ));

    // Windows drive paths match case-insensitively across `C:\` and `c:\` (and `\\?\C:\`).
    let mut win_npm =
        OwnershipProbeContext::standalone(r"\\?\C:\Users\Alice\AppData\Roaming\npm\oms.cmd");
    win_npm.npm_bin_dir = Some(PathBuf::from(r"c:\users\alice\appdata\roaming\npm"));
    win_npm.npm_node_modules_dir = Some(PathBuf::from(
        r"c:\users\alice\appdata\roaming\npm\node_modules",
    ));
    assert_eq!(
        detect_install_ownership(&win_npm),
        InstallOwnership::NpmGlobal
    );

    // Relative symlink inside npm global bin resolves against executable parent directory.
    let mut rel_npm = OwnershipProbeContext::standalone("/usr/local/bin/oms");
    rel_npm.is_regular_file = false;
    rel_npm.symlink_target = Some(PathBuf::from(
        "../lib/node_modules/@oh-my-soup/oms/bin/oms.js",
    ));
    rel_npm.npm_bin_dir = Some(PathBuf::from("/usr/local/bin"));
    rel_npm.npm_node_modules_dir = Some(PathBuf::from("/usr/local/lib/node_modules"));
    assert_eq!(
        detect_install_ownership(&rel_npm),
        InstallOwnership::NpmGlobal
    );

    // Relative symlink pointing outside `node_modules` stays StandaloneBinary.
    let mut outside_npm = rel_npm.clone();
    outside_npm.symlink_target = Some(PathBuf::from("../../opt/custom/oms"));
    assert!(matches!(
        detect_install_ownership(&outside_npm),
        InstallOwnership::StandaloneBinary { .. }
    ));

    // Relative symlink into Homebrew Cellar resolves cleanly to Homebrew.
    let mut rel_brew = OwnershipProbeContext::standalone("/opt/homebrew/bin/oms");
    rel_brew.is_regular_file = false;
    rel_brew.symlink_target = Some(PathBuf::from("../Cellar/oms/0.2.0/bin/oms"));
    rel_brew.homebrew_prefix = Some(PathBuf::from("/opt/homebrew"));
    assert!(matches!(
        detect_install_ownership(&rel_brew),
        InstallOwnership::Homebrew { .. }
    ));
}

#[test]
fn updater_applies_verified_binary_update_to_bare_relative_target_filename() {
    const CHILD_ENV: &str = "OMS_TEST_BARE_RELATIVE_UPDATE_CHILD";
    const FRESH_PAYLOAD: &[u8] = b"new-bare-binary-payload";

    if std::env::var_os(CHILD_ENV).is_some() {
        let bare_target = Path::new("oms-bare");
        fs::write(bare_target, b"old-bare").expect("seed bare binary");
        let digest = ContentDigest::sha256_of(FRESH_PAYLOAD);
        let report = apply_verified_binary_update(
            bare_target,
            FRESH_PAYLOAD,
            u64::try_from(FRESH_PAYLOAD.len()).unwrap(),
            &digest,
        )
        .expect("bare relative target update must sync `.` instead of failing on empty parent");
        assert_eq!(
            report.bytes_written,
            u64::try_from(FRESH_PAYLOAD.len()).unwrap()
        );
        assert_eq!(fs::read(bare_target).expect("read updated"), FRESH_PAYLOAD);
        return;
    }

    let temp_dir = TempDir::new().expect("tempdir");
    let test_exe = std::env::current_exe().expect("current test executable");
    let output = std::process::Command::new(test_exe)
        .current_dir(temp_dir.path())
        .env(CHILD_ENV, "1")
        .args([
            "--exact",
            "updater_applies_verified_binary_update_to_bare_relative_target_filename",
            "--nocapture",
        ])
        .output()
        .expect("spawn isolated bare-relative update subprocess");
    assert!(
        output.status.success(),
        "isolated bare-relative update child failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read(temp_dir.path().join("oms-bare")).expect("read updated bare file"),
        FRESH_PAYLOAD
    );
}

#[test]
fn updater_refuses_symlinked_grandparent_and_ancestor_directories() {
    #[cfg(unix)]
    {
        let temp_dir = TempDir::new().expect("tempdir");
        let real_root = temp_dir.path().join("real-root");
        let nested_bin = real_root.join("level-one").join("bin");
        fs::create_dir_all(&nested_bin).expect("create nested bin dir");
        let real_binary = nested_bin.join("oms");
        fs::write(&real_binary, b"original-untouched-binary").expect("seed original binary");

        let sym_grandparent = temp_dir.path().join("sym-grandparent");
        std::os::unix::fs::symlink(&real_root, &sym_grandparent)
            .expect("create symlinked grandparent");

        let fresh = b"verified-new-binary-payload";
        let digest = ContentDigest::sha256_of(fresh);
        let via_grandparent = sym_grandparent.join("level-one").join("bin").join("oms");
        let err = apply_verified_binary_update(
            &via_grandparent,
            fresh,
            u64::try_from(fresh.len()).unwrap(),
            &digest,
        )
        .expect_err("atomic binary update through symlinked grandparent must fail closed");
        assert!(matches!(err, SessionOpsError::SecurityPolicy(_)));
        assert_eq!(
            fs::read(&real_binary).expect("read original binary"),
            b"original-untouched-binary",
            "rejected update must leave original binary untouched"
        );
        let remaining_entries: Vec<_> = fs::read_dir(&nested_bin)
            .expect("read bin dir")
            .collect::<Result<Vec<_>, _>>()
            .expect("dir entries");
        assert_eq!(
            remaining_entries.len(),
            1,
            "rejected update must not leave temporary files behind"
        );
    }
}

#[test]
fn service_manifest_debug_redacts_all_sensitive_env_keys_urls_and_inline_tokens() {
    let mut manifest = sample_service_manifest();
    manifest.environment.insert(
        "OMS_PRIVATE_KEY".to_owned(),
        "raw-private-key-material".to_owned(),
    );
    manifest.environment.insert(
        "AWS_ACCESS_KEY_ID".to_owned(),
        "raw-access-key-value".to_owned(),
    );
    manifest
        .environment
        .insert("SERVICE_APIKEY".to_owned(), "raw-apikey-value".to_owned());
    manifest.environment.insert(
        "DB_CREDENTIAL".to_owned(),
        "raw-credential-value".to_owned(),
    );
    manifest.environment.insert(
        "SESSION_COOKIE".to_owned(),
        "sid=raw-cookie-value".to_owned(),
    );
    manifest.environment.insert(
        "HTTPS_PROXY".to_owned(),
        "https://proxyuser:proxypass99@proxy.internal:8080".to_owned(),
    );
    manifest.environment.insert(
        "DATABASE_URL".to_owned(),
        "postgres://dbadmin:dbpass88@db.internal:5432/oms?token=dbtok77".to_owned(),
    );
    manifest.environment.insert(
        "CUSTOM_GITHUB".to_owned(),
        "ghp_1234567890abcdef1234567890abcdef".to_owned(),
    );
    manifest.environment.insert(
        "CUSTOM_OPENAI".to_owned(),
        "sk-livevalue9876543210".to_owned(),
    );
    manifest
        .environment
        .insert("OMS_LOG_LEVEL".to_owned(), "info".to_owned());

    let debug_str = format!("{manifest:?}");
    for leaked in [
        "raw-private-key-material",
        "raw-access-key-value",
        "raw-apikey-value",
        "raw-credential-value",
        "raw-cookie-value",
        "proxyuser",
        "proxypass99",
        "dbadmin",
        "dbpass88",
        "dbtok77",
        "ghp_1234567890",
        "sk-livevalue9876543210",
    ] {
        assert!(
            !debug_str.contains(leaked),
            "ServiceManifest Debug leaked `{leaked}`:\n{debug_str}"
        );
    }

    assert!(debug_str.contains("[REDACTED]"));
    assert!(debug_str.contains("\"OMS_LOG_LEVEL\": \"info\""));
    assert!(debug_str.contains("proxy.internal:8080"));
}

#[test]
fn service_manifest_debug_redacts_endpoint_quoted_argument_secrets_and_compact_json() {
    let mut manifest = sample_service_manifest();
    manifest.endpoint =
        "https://epuser:eppass99@daemon.internal:8443/rpc?a=1&token=eptok88".to_owned();
    manifest.arguments = vec![
        "service".to_owned(),
        "run".to_owned(),
        "--proxy=\"https://user:hunter2@proxy.internal:8080\"".to_owned(),
        "--endpoint=\"https://user:hunter2@api.internal/v1?a=1&b=2\"".to_owned(),
        "--arg=\"ghp_1234567890abcdef1234567890abcdef\"".to_owned(),
        "{\"password\":\"rawpass99\",\"url\":\"https://alice:hunter2@api.internal/v1\"}".to_owned(),
    ];

    let debug_str = format!("{manifest:?}");
    for leaked in [
        "epuser",
        "eppass99",
        "eptok88",
        "user:hunter2",
        "hunter2",
        "ghp_1234567890",
        "rawpass99",
        "alice:hunter2",
    ] {
        assert!(
            !debug_str.contains(leaked),
            "ServiceManifest Debug leaked `{leaked}`:\n{debug_str}"
        );
    }

    assert!(debug_str.contains("daemon.internal:8443/rpc?a=1&token=[REDACTED]"));
    assert!(debug_str.contains("proxy.internal:8080"));
    assert!(debug_str.contains("api.internal/v1?a=1&b=2"));
    assert!(debug_str.contains("[REDACTED]"));

    // Standard non-secret Unix socket endpoint stays intact in Debug output.
    let clean_manifest = sample_service_manifest();
    let clean_debug = format!("{clean_manifest:?}");
    assert!(clean_debug.contains("/run/user/1000/oms-work.sock"));
}

#[test]
fn updater_handles_preexisting_temp_collision_and_replaces_running_executable_in_place() {
    const CHILD_ENV: &str = "OMS_TEST_LIVE_SELF_REPLACE_CHILD";
    const FRESH_PAYLOAD: &[u8] = b"verified-replacement-executable-bytes";

    if std::env::var_os(CHILD_ENV).is_some() {
        let running_exe = std::env::current_exe().expect("resolve copied child executable");
        let parent = running_exe.parent().expect("child exe parent");
        let file_name = running_exe
            .file_name()
            .expect("child exe file name")
            .to_string_lossy()
            .into_owned();
        let colliding_temp = parent.join(format!(
            ".oms-update-{file_name}-{}-1.tmp",
            std::process::id()
        ));
        fs::write(&colliding_temp, b"keep-preexisting-temp-file")
            .expect("seed colliding temp file for first sequence number");

        let digest = ContentDigest::sha256_of(FRESH_PAYLOAD);
        let report = apply_verified_binary_update(
            &running_exe,
            FRESH_PAYLOAD,
            u64::try_from(FRESH_PAYLOAD.len()).unwrap(),
            &digest,
        )
        .expect("updating running executable with colliding seq-1 temp must succeed");

        assert_eq!(
            report.bytes_written,
            u64::try_from(FRESH_PAYLOAD.len()).unwrap()
        );
        assert_eq!(
            fs::read(&colliding_temp).expect("read preexisting temp file"),
            b"keep-preexisting-temp-file",
            "pre-existing colliding temp file must remain untouched"
        );
        return;
    }

    let temp_dir = TempDir::new().expect("tempdir");
    let current_test_exe = std::env::current_exe().expect("current test executable");
    let copied_name = if cfg!(windows) {
        "oms-live-copy.exe"
    } else {
        "oms-live-copy"
    };
    let copied_exe = temp_dir.path().join(copied_name);
    fs::copy(&current_test_exe, &copied_exe).expect("copy test executable into temp dir");

    let output = std::process::Command::new(&copied_exe)
        .env(CHILD_ENV, "1")
        .args([
            "--exact",
            "updater_handles_preexisting_temp_collision_and_replaces_running_executable_in_place",
            "--nocapture",
        ])
        .output()
        .expect("spawn copied executable for live self-update test");
    assert!(
        output.status.success(),
        "live self-update child failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read(&copied_exe).expect("read replaced executable"),
        FRESH_PAYLOAD
    );
}
