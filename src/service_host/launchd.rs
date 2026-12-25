//! macOS `launchd` user `LaunchAgent` XML property list generator with strict XML escaping.

use oms_contracts::ContentDigest;

use crate::{
    error::SessionOpsError,
    service_host::{
        GeneratedServiceUnit, ServiceLifecycleCommands, ServiceManifest, TargetServicePlatform,
        escape_xml_text, path_to_utf8_strict,
    },
};

/// Render a macOS `launchd` `LaunchAgent` XML `.plist` from `manifest`.
pub fn render_launchd_plist(
    manifest: &ServiceManifest,
) -> Result<GeneratedServiceUnit, SessionOpsError> {
    manifest.validate()?;

    let exec_str = path_to_utf8_strict("executable", &manifest.executable)?;
    let workdir_str = path_to_utf8_strict("working_directory", &manifest.working_directory)?;
    let log_dir_str = path_to_utf8_strict("log_directory", &manifest.log_directory)?;
    let label = format!("io.ohmysoup.{}", manifest.service_id.as_str());
    let stdout_log = format!("{log_dir_str}/{}.out.log", manifest.service_id.as_str());
    let stderr_log = format!("{log_dir_str}/{}.err.log", manifest.service_id.as_str());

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

    Ok(GeneratedServiceUnit {
        platform: TargetServicePlatform::LaunchdAgent,
        unit_filename,
        relative_install_path: relative_install_path.clone(),
        content,
        content_digest,
        lifecycle_commands: ServiceLifecycleCommands {
            install: vec![
                "launchctl".to_owned(),
                "bootstrap".to_owned(),
                "gui/$UID".to_owned(),
                format!("~/{relative_install_path}"),
            ],
            start: vec![
                "launchctl".to_owned(),
                "kickstart".to_owned(),
                format!("gui/$UID/{label}"),
            ],
            stop: vec![
                "launchctl".to_owned(),
                "kill".to_owned(),
                "SIGTERM".to_owned(),
                format!("gui/$UID/{label}"),
            ],
            status: vec![
                "launchctl".to_owned(),
                "print".to_owned(),
                format!("gui/$UID/{label}"),
            ],
            uninstall: vec![
                "launchctl".to_owned(),
                "bootout".to_owned(),
                format!("gui/$UID/{label}"),
            ],
        },
    })
}
