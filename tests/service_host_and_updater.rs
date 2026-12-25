//! Behavior tests for persistent PTY service host unit generation (`systemd`, `launchd`, `WinSW`)
//! and the SHA-256 verified GitHub Releases self-updater (`oms update`).

use std::{
    collections::{BTreeMap, HashMap},
    fs,
    future::Future,
    path::PathBuf,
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
    parse_and_select_release_asset, parse_service_cli_args, parse_systemd_exec_start,
    quote_systemd_word, quote_windows_command_arg, render_launchd_plist, render_systemd_unit,
    render_winsw_xml, verify_downloaded_binary, verify_winsw_binary_sha256,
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
