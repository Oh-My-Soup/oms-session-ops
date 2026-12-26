//! macOS `launchd` user `LaunchAgent` XML property list generator with strict XML escaping.

use std::path::{Path, PathBuf};

use oms_contracts::ContentDigest;

use crate::{
    error::SessionOpsError,
    service_host::{
        GeneratedServiceUnit, ServiceLifecycleCommands, ServiceManifest, TargetServicePlatform,
        escape_xml_text, path_to_utf8_strict,
    },
    types::ServiceId,
};

/// Build concrete, shell-free `launchctl` argv vectors for `service_id` targeting `uid` and
/// `home_dir` (never emitting unexpanded `$UID` or `~/` tokens).
pub fn launchd_lifecycle_commands(
    service_id: &ServiceId,
    uid: u32,
    home_dir: &Path,
) -> Result<ServiceLifecycleCommands, SessionOpsError> {
    let home_str = path_to_utf8_strict("home_dir", home_dir)?;
    if !home_str.starts_with('/') {
        return Err(SessionOpsError::InvalidInput(
            "launchd home_dir must be an absolute Unix path starting with `/`".to_owned(),
        ));
    }
    let label = format!("io.ohmysoup.{}", service_id.as_str());
    let unit_filename = format!("{label}.plist");
    let trimmed_home = home_str.trim_end_matches('/');
    let plist_path = format!("{trimmed_home}/Library/LaunchAgents/{unit_filename}");
    let domain = format!("gui/{uid}");
    let service_target = format!("{domain}/{label}");

    Ok(ServiceLifecycleCommands {
        install: vec![
            "launchctl".to_owned(),
            "bootstrap".to_owned(),
            domain,
            plist_path,
        ],
        start: vec![
            "launchctl".to_owned(),
            "kickstart".to_owned(),
            service_target.clone(),
        ],
        stop: vec![
            "launchctl".to_owned(),
            "kill".to_owned(),
            "SIGTERM".to_owned(),
            service_target.clone(),
        ],
        status: vec![
            "launchctl".to_owned(),
            "print".to_owned(),
            service_target.clone(),
        ],
        uninstall: vec!["launchctl".to_owned(), "bootout".to_owned(), service_target],
    })
}

/// Render a macOS `launchd` `LaunchAgent` XML `.plist` from `manifest`.
pub fn render_launchd_plist(
    manifest: &ServiceManifest,
) -> Result<GeneratedServiceUnit, SessionOpsError> {
    manifest.validate()?;

    let exec_str = path_to_utf8_strict("executable", &manifest.executable)?;
    let workdir_str = path_to_utf8_strict("working_directory", &manifest.working_directory)?;
    let log_dir_str = path_to_utf8_strict("log_directory", &manifest.log_directory)?;
    let label = format!("io.ohmysoup.{}", manifest.service_id.as_str());
    let log_dir_clean = log_dir_str.trim_end_matches('/');
    let stdout_log = format!("{log_dir_clean}/{}.out.log", manifest.service_id.as_str());
    let stderr_log = format!("{log_dir_clean}/{}.err.log", manifest.service_id.as_str());

    let mut lines = vec![
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>".to_owned(),
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">".to_owned(),
        "<plist version=\"1.0\">".to_owned(),
        "<dict>".to_owned(),
        "  <key>Label</key>".to_owned(),
        format!("  <string>{}</string>", escape_xml_text(&label)),
        "  <key>ProgramArguments</key>".to_owned(),
        "  <array>".to_owned(),
        format!("    <string>{}</string>", escape_xml_text(exec_str)),
    ];

    for arg in &manifest.arguments {
        lines.push(format!("    <string>{}</string>", escape_xml_text(arg)));
    }
    lines.push("  </array>".to_owned());

    lines.push("  <key>WorkingDirectory</key>".to_owned());
    lines.push(format!(
        "  <string>{}</string>",
        escape_xml_text(workdir_str)
    ));

    if !manifest.environment.is_empty() {
        lines.push("  <key>EnvironmentVariables</key>".to_owned());
        lines.push("  <dict>".to_owned());
        for (key, val) in &manifest.environment {
            lines.push(format!("    <key>{}</key>", escape_xml_text(key)));
            lines.push(format!("    <string>{}</string>", escape_xml_text(val)));
        }
        lines.push("  </dict>".to_owned());
    }

    lines.extend([
        "  <key>RunAtLoad</key>".to_owned(),
        "  <true/>".to_owned(),
        "  <key>KeepAlive</key>".to_owned(),
        "  <dict>".to_owned(),
        "    <key>SuccessfulExit</key>".to_owned(),
        "    <false/>".to_owned(),
        "  </dict>".to_owned(),
        "  <key>ProcessType</key>".to_owned(),
        "  <string>Interactive</string>".to_owned(),
        "  <key>ExitTimeOut</key>".to_owned(),
        format!("  <integer>{}</integer>", manifest.stop_grace_seconds),
        "  <key>ThrottleInterval</key>".to_owned(),
        format!("  <integer>{}</integer>", manifest.restart_delay_seconds),
        "  <key>StandardOutPath</key>".to_owned(),
        format!("  <string>{}</string>", escape_xml_text(&stdout_log)),
        "  <key>StandardErrorPath</key>".to_owned(),
        format!("  <string>{}</string>", escape_xml_text(&stderr_log)),
        "</dict>".to_owned(),
        "</plist>".to_owned(),
        String::new(),
    ]);

    let content = lines.join("\n");
    let content_digest = ContentDigest::sha256_of(content.as_bytes());
    let unit_filename = format!("{label}.plist");
    let relative_install_path = format!("Library/LaunchAgents/{unit_filename}");
    let uid = resolve_launchd_uid(manifest);
    let home_dir = resolve_launchd_home_dir(manifest);
    let lifecycle_commands = launchd_lifecycle_commands(&manifest.service_id, uid, &home_dir)?;

    Ok(GeneratedServiceUnit {
        platform: TargetServicePlatform::LaunchdAgent,
        unit_filename,
        relative_install_path,
        content,
        content_digest,
        lifecycle_commands,
    })
}

fn resolve_launchd_uid(manifest: &ServiceManifest) -> u32 {
    if let Some(uid_val) = manifest.environment.get("UID") {
        if let Ok(parsed) = uid_val.parse::<u32>() {
            return parsed;
        }
    }
    #[cfg(unix)]
    {
        oms_platform_user::unix::effective_user_id()
    }
    #[cfg(not(unix))]
    {
        501
    }
}

fn resolve_launchd_home_dir(manifest: &ServiceManifest) -> PathBuf {
    if let Some(env_home) = manifest.environment.get("HOME") {
        if env_home.starts_with('/') {
            return PathBuf::from(env_home);
        }
    }
    if let Some(user_home) = oms_platform_user::home_dir() {
        if user_home.to_str().is_some_and(|val| val.starts_with('/')) {
            return user_home;
        }
    }
    if !manifest.user.is_empty()
        && !manifest.user.contains('/')
        && !manifest.user.contains('\\')
        && !manifest.user.contains("..")
        && manifest.user != "."
    {
        return PathBuf::from(format!("/Users/{}", manifest.user));
    }
    if manifest
        .working_directory
        .to_str()
        .is_some_and(|val| val.starts_with('/'))
    {
        return manifest.working_directory.clone();
    }
    PathBuf::from("/Users/oms")
}
