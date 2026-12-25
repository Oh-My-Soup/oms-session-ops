//! Windows `WinSW` v2 XML service configuration generator with strict escaping, `%`-expansion
//! refusal, least-privilege SDDL generation, and pinned `WinSW` SHA-256 verification.

use oms_contracts::ContentDigest;

use crate::{
    error::SessionOpsError,
    service_host::{
        GeneratedServiceUnit, ServiceLifecycleCommands, ServiceManifest, TargetServicePlatform,
        escape_xml_attr, escape_xml_text, path_to_utf8_strict, validate_no_control_chars,
    },
};

/// Pinned trusted `WinSW` release version (`WinSW-x64.exe`).
pub const WINSW_PINNED_VERSION: &str = "2.12.0";

/// Pinned SHA-256 digest of official `WinSW` v2.12.0 `WinSW-x64.exe`.
pub const WINSW_PINNED_SHA256: &str =
    "05b82d46ad331cc16bdc00de5c6332c1ef818df8ceefcd49c726553209b3a0da";

/// Verify a user-supplied `WinSW` binary payload against [`WINSW_PINNED_SHA256`] before registration.
pub fn verify_winsw_binary_sha256(bytes: &[u8]) -> Result<ContentDigest, SessionOpsError> {
    let actual = ContentDigest::sha256_of(bytes);
    if actual.as_hex() != WINSW_PINNED_SHA256 {
        return Err(SessionOpsError::IntegrityMismatch(format!(
            "WinSW v{WINSW_PINNED_VERSION} SHA-256 mismatch: expected {WINSW_PINNED_SHA256}, got {}",
            actual.as_hex()
        )));
    }
    Ok(actual)
}

/// Quote a single argument for the Windows command line `WinSW` passes to `CreateProcess`.
///
/// Rejects control characters, `%` (which `WinSW` expands with no escape syntax), embedded `"`,
/// and trailing `\` (which would escape a closing quote in Windows argv parsing).
pub fn quote_windows_command_arg(value: &str) -> Result<String, SessionOpsError> {
    validate_no_control_chars("winsw_argument", value)?;
    if value.contains('%') {
        return Err(SessionOpsError::SecurityPolicy(
            "WinSW refuses values containing `%` because WinSW expands environment references without an escape mechanism"
                .to_owned(),
        ));
    }
    if value.contains('"') || value.ends_with('\\') {
        return Err(SessionOpsError::SecurityPolicy(
            "WinSW command argument contains embedded quotes or trailing backslash".to_owned(),
        ));
    }
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        Ok(format!("\"{value}\""))
    } else {
        Ok(value.to_owned())
    }
}

/// Render a Windows `WinSW` v2 XML service descriptor from `manifest`.
pub fn render_winsw_xml(
    manifest: &ServiceManifest,
) -> Result<GeneratedServiceUnit, SessionOpsError> {
    manifest.validate()?;

    let Some(ref account) = manifest.windows_account else {
        return Err(SessionOpsError::InvalidInput(
            "WinSW XML generation requires a validated WindowsServiceAccount (never LocalSystem)"
                .to_owned(),
        ));
    };
    account.validate()?;

    let exec_str = path_to_utf8_strict("executable", &manifest.executable)?;
    let workdir_str = path_to_utf8_strict("working_directory", &manifest.working_directory)?;
    let log_dir_str = path_to_utf8_strict("log_directory", &manifest.log_directory)?;

    for (field, value) in [
        ("executable", exec_str),
        ("working_directory", workdir_str),
        ("log_directory", log_dir_str),
        ("windows_domain", account.domain()),
        ("windows_user", account.user()),
        ("windows_sid", account.sid()),
    ] {
        if value.contains('%') {
            return Err(SessionOpsError::SecurityPolicy(format!(
                "WinSW refuses `{field}` containing `%` due to unescaped environment expansion"
            )));
        }
    }

    let mut quoted_args = Vec::with_capacity(manifest.arguments.len());
    for arg in &manifest.arguments {
        quoted_args.push(quote_windows_command_arg(arg)?);
    }

    let sddl = format!(
        "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)(A;;CCLCSWRPWPDTLOCRRC;;;{})",
        account.sid()
    );
    let account_display = format!("{}\\{}", account.domain(), account.user());
    let profile_label = manifest
        .profile
        .as_deref()
        .map_or_default(|prof| format!(", profile {prof}"));
    let service_name = format!("Oh My Soup terminal ({account_display}{profile_label})");
    let description = format!(
        "Keeps interactive OMS sessions alive for attach and reconnect. Runs as {account_display}. Managed by `oms service`."
    );

    let mut lines = vec![
        "<service>".to_owned(),
        format!(
            "  <id>{}</id>",
            escape_xml_text(manifest.service_id.as_str())
        ),
        format!("  <name>{}</name>", escape_xml_text(&service_name)),
        format!(
            "  <description>{}</description>",
            escape_xml_text(&description)
        ),
        format!("  <executable>{}</executable>", escape_xml_text(exec_str)),
        format!(
            "  <arguments>{}</arguments>",
            escape_xml_text(&quoted_args.join(" "))
        ),
        format!(
            "  <workingdirectory>{}</workingdirectory>",
            escape_xml_text(workdir_str)
        ),
        "  <startmode>Automatic</startmode>".to_owned(),
        "  <stopparentprocessfirst>true</stopparentprocessfirst>".to_owned(),
        format!(
            "  <stoptimeout>{} sec</stoptimeout>",
            manifest.stop_grace_seconds
        ),
        format!(
            "  <onfailure action=\"restart\" delay=\"{} sec\"/>",
            manifest.restart_delay_seconds
        ),
        "  <onfailure action=\"restart\" delay=\"60 sec\"/>".to_owned(),
        "  <onfailure action=\"none\"/>".to_owned(),
        "  <resetfailure>1 hour</resetfailure>".to_owned(),
        format!("  <logpath>{}</logpath>", escape_xml_text(log_dir_str)),
        "  <log mode=\"roll-by-size\">".to_owned(),
        "    <sizeThreshold>10240</sizeThreshold>".to_owned(),
        "    <keepFiles>4</keepFiles>".to_owned(),
        "  </log>".to_owned(),
        "  <serviceaccount>".to_owned(),
        format!("    <domain>{}</domain>", escape_xml_text(account.domain())),
        format!("    <user>{}</user>", escape_xml_text(account.user())),
        "  </serviceaccount>".to_owned(),
        format!(
            "  <securityDescriptor>{}</securityDescriptor>",
            escape_xml_text(&sddl)
        ),
    ];

    for (key, val) in &manifest.environment {
        if val.contains('%') {
            return Err(SessionOpsError::SecurityPolicy(format!(
                "WinSW refuses environment value for `{key}` containing `%`"
            )));
        }
        lines.push(format!(
            "  <env name=\"{}\" value=\"{}\"/>",
            escape_xml_attr(key),
            escape_xml_attr(val)
        ));
    }

    lines.push("</service>".to_owned());
    lines.push(String::new());

    let content = lines.join("\r\n");
    let content_digest = ContentDigest::sha256_of(content.as_bytes());
    let id_str = manifest.service_id.as_str();
    let unit_filename = format!("{id_str}.xml");
    let relative_install_path = format!("winsw/{unit_filename}");

    Ok(GeneratedServiceUnit {
        platform: TargetServicePlatform::WinSwXml,
        unit_filename,
        relative_install_path,
        content,
        content_digest,
        lifecycle_commands: ServiceLifecycleCommands {
            install: vec![
                format!("{id_str}.exe"),
                "install".to_owned(),
                "/p".to_owned(),
            ],
            start: vec!["sc.exe".to_owned(), "start".to_owned(), id_str.to_owned()],
            stop: vec!["sc.exe".to_owned(), "stop".to_owned(), id_str.to_owned()],
            status: vec!["sc.exe".to_owned(), "queryex".to_owned(), id_str.to_owned()],
            uninstall: vec!["sc.exe".to_owned(), "delete".to_owned(), id_str.to_owned()],
        },
    })
}
