//! Linux `systemd --user` unit generator with strict specifier and word quoting.

use oms_contracts::ContentDigest;

use crate::{
    error::SessionOpsError,
    service_host::{
        GeneratedServiceUnit, ServiceLifecycleCommands, ServiceManifest, TargetServicePlatform,
        path_to_utf8_strict, validate_no_control_chars,
    },
};

/// Quote one `systemd` unit-file word (`ExecStart=` argument or `Environment=KEY=VALUE` pair).
///
/// Rejects NUL, CR, and LF bytes (`CS-34`); escapes `\` as `\\`, `"` as `\"`, and `%` as `%%` so
/// systemd specifier expansion can never alter paths or environment values.
pub fn quote_systemd_word(value: &str) -> Result<String, SessionOpsError> {
    validate_no_control_chars("systemd_word", value)?;
    let mut out = String::with_capacity(value.len().saturating_add(2));
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    out.push('"');
    Ok(out)
}

/// Render a Linux `systemd --user` service unit file from `manifest`.
pub fn render_systemd_unit(
    manifest: &ServiceManifest,
) -> Result<GeneratedServiceUnit, SessionOpsError> {
    manifest.validate()?;

    let exec_str = path_to_utf8_strict("executable", &manifest.executable)?;
    let workdir_str = path_to_utf8_strict("working_directory", &manifest.working_directory)?;

    let mut command_words = Vec::with_capacity(manifest.arguments.len().saturating_add(1));
    command_words.push(quote_systemd_word(exec_str)?);
    for arg in &manifest.arguments {
        command_words.push(quote_systemd_word(arg)?);
    }

    let profile_note = manifest
        .profile
        .as_deref()
        .map_or_default(|prof| format!(", profile {prof}"));
    let description = format!(
        "Oh My Soup persistent terminal ({}{profile_note})",
        manifest.user
    )
    .replace('%', "%%");

    let mut lines = vec![
        "[Unit]".to_owned(),
        format!("Description={description}"),
        "Documentation=https://github.com/Oh-My-Soup/oms-next".to_owned(),
        "# Keeps interactive OMS sessions alive for attach and reconnect. Managed by `oms service`."
            .to_owned(),
        "StartLimitIntervalSec=1h".to_owned(),
        "StartLimitBurst=3".to_owned(),
        String::new(),
        "[Service]".to_owned(),
        "Type=simple".to_owned(),
        format!("ExecStart={}", command_words.join(" ")),
        format!("WorkingDirectory={}", quote_systemd_word(workdir_str)?),
    ];

    for (key, val) in &manifest.environment {
        let assignment = format!("{key}={val}");
        lines.push(format!("Environment={}", quote_systemd_word(&assignment)?));
    }

    lines.extend([
        "SuccessExitStatus=143 130".to_owned(),
        "Restart=on-failure".to_owned(),
        format!("RestartSec={}", manifest.restart_delay_seconds),
        "KillMode=mixed".to_owned(),
        format!("TimeoutStopSec={}", manifest.stop_grace_seconds),
        String::new(),
        "[Install]".to_owned(),
        "WantedBy=default.target".to_owned(),
        String::new(),
    ]);

    let content = lines.join("\n");
    let content_digest = ContentDigest::sha256_of(content.as_bytes());
    let unit_filename = format!("{}.service", manifest.service_id.as_str());
    let relative_install_path = format!(".config/systemd/user/{unit_filename}");

    Ok(GeneratedServiceUnit {
        platform: TargetServicePlatform::SystemdUser,
        unit_filename: unit_filename.clone(),
        relative_install_path,
        content,
        content_digest,
        lifecycle_commands: ServiceLifecycleCommands {
            install: vec![
                "systemctl".to_owned(),
                "--user".to_owned(),
                "enable".to_owned(),
                "--now".to_owned(),
                unit_filename.clone(),
            ],
            start: vec![
                "systemctl".to_owned(),
                "--user".to_owned(),
                "start".to_owned(),
                unit_filename.clone(),
            ],
            stop: vec![
                "systemctl".to_owned(),
                "--user".to_owned(),
                "stop".to_owned(),
                unit_filename.clone(),
            ],
            status: vec![
                "systemctl".to_owned(),
                "--user".to_owned(),
                "status".to_owned(),
                unit_filename.clone(),
            ],
            uninstall: vec![
                "systemctl".to_owned(),
                "--user".to_owned(),
                "disable".to_owned(),
                "--now".to_owned(),
                unit_filename,
            ],
        },
    })
}

/// Parse the quoted `ExecStart=` words back out of a generated systemd unit file for inspection.
pub fn parse_systemd_exec_start(unit_content: &str) -> Option<Vec<String>> {
    let exec_line = unit_content
        .lines()
        .find_map(|line| line.strip_prefix("ExecStart="))?;
    let mut words = Vec::new();
    let mut chars = exec_line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch.is_whitespace() {
            continue;
        }
        if ch != '"' {
            let mut bare = String::from(ch);
            while let Some(&next) = chars.peek() {
                if next.is_whitespace() {
                    break;
                }
                bare.push(next);
                chars.next();
            }
            words.push(bare.replace("%%", "%"));
            continue;
        }
        let mut word = String::new();
        while let Some(inner) = chars.next() {
            if inner == '"' {
                break;
            }
            if inner == '\\' {
                if let Some(escaped) = chars.next() {
                    word.push(escaped);
                }
            } else {
                word.push(inner);
            }
        }
        words.push(word.replace("%%", "%"));
    }
    if words.is_empty() { None } else { Some(words) }
}
