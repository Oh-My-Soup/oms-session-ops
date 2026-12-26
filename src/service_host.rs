//! Persistent PTY terminal service manifest and platform unit generator (`systemd --user`,
//! `launchd` plist, and `WinSW` XML).
//!
//! Supports `oms service install|start|stop|status|uninstall|run` plus `--standalone` bypass parsing,
//! strictly validates paths, arguments, environment keys, and Windows user SIDs, and applies
//! platform-specific escaping to prevent unit/XML/command injection (`CS-27`, `CS-34`, `CS-54`).

mod launchd;
mod systemd;
mod winsw;

use std::{
    collections::BTreeMap,
    fmt,
    path::{Path, PathBuf},
};

use oms_contracts::ContentDigest;
use serde::{Deserialize, Deserializer, Serialize};

pub use crate::service_host::{
    launchd::{launchd_lifecycle_commands, render_launchd_plist},
    systemd::{parse_systemd_exec_start, quote_systemd_word, render_systemd_unit},
    winsw::{
        WINSW_PINNED_SHA256, WINSW_PINNED_VERSION, quote_windows_command_arg, render_winsw_xml,
        verify_winsw_binary_sha256,
    },
};
use crate::{
    error::{REDACTED_SECRET_PLACEHOLDER, SessionOpsError, redact_diagnostic_text},
    types::ServiceId,
};

/// Default graceful shutdown window granted to the persistent PTY host before forced termination.
pub const DEFAULT_STOP_GRACE_SECONDS: u32 = 15;
/// Maximum graceful shutdown window allowed in a service manifest (`CS-37`).
pub const MAX_STOP_GRACE_SECONDS: u32 = 300;
/// Default restart backoff delay in seconds.
pub const DEFAULT_RESTART_DELAY_SECONDS: u32 = 10;
/// Maximum command argument count allowed in a service manifest (`CS-37`).
pub const MAX_SERVICE_ARGUMENTS: usize = 64;
/// Maximum environment variable entries allowed in a service manifest (`CS-37`).
pub const MAX_SERVICE_ENV_VARS: usize = 64;

/// Platform service manager targeted by unit generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetServicePlatform {
    /// Linux `systemd --user` unit file (`~/.config/systemd/user/<id>.service`).
    SystemdUser,
    /// macOS `launchd` user `LaunchAgent` plist (`~/Library/LaunchAgents/<id>.plist`).
    LaunchdAgent,
    /// Windows `WinSW` v2 XML configuration (`<dir>/winsw/<id>.xml`).
    WinSwXml,
}

impl TargetServicePlatform {
    /// Detect the native service manager platform for the current compilation target.
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::LaunchdAgent
        }
        #[cfg(target_os = "windows")]
        {
            Self::WinSwXml
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Self::SystemdUser
        }
    }
}

/// Lifecycle action supported by `oms service <action>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    /// Install and enable the persistent terminal service unit.
    Install,
    /// Start an already-installed service unit.
    Start,
    /// Stop a running service unit.
    Stop,
    /// Inspect unit installation, runtime state, and endpoint reachability.
    Status,
    /// Stop, disable, and remove an installed service unit.
    Uninstall,
    /// Run the persistent PTY host foreground loop under the service supervisor.
    Run,
}

/// Parsed CLI options for `oms service ...` and `oms --standalone`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceCliOptions {
    /// Requested `oms service <action>`, or `None` when launching interactive `oms --standalone`.
    pub action: Option<ServiceAction>,
    /// Whether `--standalone` was passed to bypass attaching to the persistent service host.
    pub standalone: bool,
    /// Optional OMS profile name (`--profile <name>`).
    pub profile: Option<String>,
    /// Optional explicit path to a verified `WinSW` executable (`--winsw <path>`, Windows install).
    pub winsw_path: Option<PathBuf>,
}

/// Parse `oms service install|start|stop|status|uninstall|run` and `--standalone` flags.
pub fn parse_service_cli_args(args: &[&str]) -> Result<ServiceCliOptions, SessionOpsError> {
    let mut action: Option<ServiceAction> = None;
    let mut standalone = false;
    let mut profile: Option<String> = None;
    let mut winsw_path: Option<PathBuf> = None;

    let mut idx: usize = 0;
    while let Some(&token) = args.get(idx) {
        match token {
            "service" => {}
            "install" => assign_action(&mut action, ServiceAction::Install)?,
            "start" => assign_action(&mut action, ServiceAction::Start)?,
            "stop" => assign_action(&mut action, ServiceAction::Stop)?,
            "status" => assign_action(&mut action, ServiceAction::Status)?,
            "uninstall" => assign_action(&mut action, ServiceAction::Uninstall)?,
            "run" => assign_action(&mut action, ServiceAction::Run)?,
            "--standalone" => standalone = true,
            "--profile" => {
                idx = idx.saturating_add(1);
                let Some(&val) = args.get(idx) else {
                    return Err(SessionOpsError::InvalidInput(
                        "--profile requires a profile name".to_owned(),
                    ));
                };
                validate_profile_name(val)?;
                profile = Some(val.to_owned());
            }
            "--winsw" => {
                idx = idx.saturating_add(1);
                let Some(&val) = args.get(idx) else {
                    return Err(SessionOpsError::InvalidInput(
                        "--winsw requires a file path".to_owned(),
                    ));
                };
                if val.is_empty() || val.starts_with('-') || val.contains('\0') {
                    return Err(SessionOpsError::InvalidInput(
                        "invalid --winsw path".to_owned(),
                    ));
                }
                winsw_path = Some(PathBuf::from(val));
            }
            other => {
                return Err(SessionOpsError::InvalidInput(format!(
                    "unrecognized service argument `{other}`"
                )));
            }
        }
        idx = idx.saturating_add(1);
    }

    if standalone
        && matches!(
            action,
            Some(ServiceAction::Install | ServiceAction::Uninstall)
        )
    {
        return Err(SessionOpsError::InvalidInput(
            "--standalone cannot be combined with `service install` or `service uninstall`"
                .to_owned(),
        ));
    }

    Ok(ServiceCliOptions {
        action,
        standalone,
        profile,
        winsw_path,
    })
}

fn assign_action(
    slot: &mut Option<ServiceAction>,
    next: ServiceAction,
) -> Result<(), SessionOpsError> {
    if slot.is_some() {
        return Err(SessionOpsError::InvalidInput(
            "only one service action may be specified".to_owned(),
        ));
    }
    *slot = Some(next);
    Ok(())
}

fn validate_profile_name(name: &str) -> Result<(), SessionOpsError> {
    if name.is_empty()
        || name.len() > 64
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(SessionOpsError::InvalidIdentifier {
            field: "profile",
            reason: "profile name must be 1..=64 ASCII alphanumerics, `-`, or `_` and not start with `-`"
                .to_owned(),
        });
    }
    Ok(())
}

/// Validated non-built-in Windows user account metadata for `WinSW` service registration.
///
/// Fields are encapsulated so neither mutation nor deserialization can bypass SID and
/// `%`-expansion validation (`CS-26`, `CS-27`, `CS-34`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WindowsServiceAccount {
    /// Windows domain or local computer name (e.g. `WORKSTATION`).
    domain: String,
    /// Windows username (e.g. `alice`).
    user: String,
    /// Windows Security Identifier (`S-1-5-21-...`), refusing `LocalSystem` and built-in SIDs.
    sid: String,
}

#[derive(Deserialize)]
struct RawWindowsServiceAccount {
    domain: String,
    user: String,
    sid: String,
}

impl<'de> Deserialize<'de> for WindowsServiceAccount {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawWindowsServiceAccount::deserialize(deserializer)?;
        Self::new(raw.domain, raw.user, raw.sid).map_err(serde::de::Error::custom)
    }
}

impl WindowsServiceAccount {
    /// Validate and construct a [`WindowsServiceAccount`].
    pub fn new(
        domain: impl Into<String>,
        user: impl Into<String>,
        sid: impl Into<String>,
    ) -> Result<Self, SessionOpsError> {
        let account = Self {
            domain: domain.into(),
            user: user.into(),
            sid: sid.into(),
        };
        account.validate()?;
        Ok(account)
    }

    /// Borrow the validated Windows domain or local computer name.
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Borrow the validated Windows account username.
    pub fn user(&self) -> &str {
        &self.user
    }

    /// Borrow the validated non-built-in Windows user SID (`S-1-5-21-...`).
    pub fn sid(&self) -> &str {
        &self.sid
    }

    /// Re-validate all account fields against control bytes, `%` expansion, and SID policy.
    pub fn validate(&self) -> Result<(), SessionOpsError> {
        validate_no_control_chars("windows_domain", &self.domain)?;
        validate_no_control_chars("windows_user", &self.user)?;
        validate_no_control_chars("windows_sid", &self.sid)?;
        if self.domain.trim().is_empty() || self.user.trim().is_empty() {
            return Err(SessionOpsError::InvalidInput(
                "Windows service domain and username must not be empty".to_owned(),
            ));
        }
        if self.domain.len() > 256 || self.user.len() > 256 {
            return Err(SessionOpsError::InvalidInput(
                "Windows service domain and username must be at most 256 bytes".to_owned(),
            ));
        }
        if self.domain.contains('%') || self.user.contains('%') {
            return Err(SessionOpsError::SecurityPolicy(
                "WinSW refuses Windows service domain or username containing `%` due to unescaped environment expansion"
                    .to_owned(),
            ));
        }
        if self.domain.contains('\\') || self.user.contains('\\') {
            return Err(SessionOpsError::SecurityPolicy(
                "Windows service domain and username must not contain `\\`".to_owned(),
            ));
        }
        if !is_valid_windows_user_sid(&self.sid) {
            return Err(SessionOpsError::SecurityPolicy(
                "refusing non-user Windows SID (only real user SIDs matching S-1-5-21-a-b-c-rid are permitted; LocalSystem is forbidden)"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// Complete platform-neutral specification of a persistent OMS PTY terminal host service.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceManifest {
    /// Typed service identifier (`oms-alice-default`, `io.ohmysoup.oms.alice`, etc.).
    pub service_id: ServiceId,
    /// Optional OMS profile bound to this service host.
    pub profile: Option<String>,
    /// OS username owning the service.
    pub user: String,
    /// Absolute path to the `oms` executable.
    pub executable: PathBuf,
    /// Arguments passed to `executable` (typically `["service", "run"]`).
    pub arguments: Vec<String>,
    /// Absolute working directory for the service process.
    pub working_directory: PathBuf,
    /// Absolute directory for service stdout/stderr logs.
    pub log_directory: PathBuf,
    /// Endpoint string (Unix socket path or Windows named pipe).
    pub endpoint: String,
    /// Environment variables explicitly forwarded to the service process.
    pub environment: BTreeMap<String, String>,
    /// Graceful stop timeout in seconds.
    pub stop_grace_seconds: u32,
    /// Restart delay in seconds after unexpected failure.
    pub restart_delay_seconds: u32,
    /// Optional Windows account specification (required when generating `WinSW` XML).
    pub windows_account: Option<WindowsServiceAccount>,
}

impl fmt::Debug for ServiceManifest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_env: BTreeMap<&str, String> = self
            .environment
            .iter()
            .map(|(key, val)| {
                let display = if is_sensitive_env_key(key) {
                    REDACTED_SECRET_PLACEHOLDER.to_owned()
                } else {
                    redact_diagnostic_text(val)
                };
                (key.as_str(), display)
            })
            .collect();
        let safe_args: Vec<String> = self
            .arguments
            .iter()
            .map(|arg| redact_diagnostic_text(arg))
            .collect();
        let safe_endpoint = redact_diagnostic_text(&self.endpoint);
        formatter
            .debug_struct("ServiceManifest")
            .field("service_id", &self.service_id)
            .field("profile", &self.profile)
            .field("user", &self.user)
            .field("executable", &self.executable)
            .field("arguments", &safe_args)
            .field("working_directory", &self.working_directory)
            .field("log_directory", &self.log_directory)
            .field("endpoint", &safe_endpoint)
            .field("environment", &safe_env)
            .field("stop_grace_seconds", &self.stop_grace_seconds)
            .field("restart_delay_seconds", &self.restart_delay_seconds)
            .field("windows_account", &self.windows_account)
            .finish()
    }
}

impl ServiceManifest {
    /// Validate every field in the service manifest against RFC-0002 bounds and safety rules.
    pub fn validate(&self) -> Result<(), SessionOpsError> {
        if let Some(ref prof) = self.profile {
            validate_profile_name(prof)?;
        }
        validate_no_control_chars("user", &self.user)?;
        if self.user.trim().is_empty() {
            return Err(SessionOpsError::InvalidInput(
                "service user must not be empty".to_owned(),
            ));
        }
        validate_absolute_path_field("executable", &self.executable)?;
        validate_absolute_path_field("working_directory", &self.working_directory)?;
        validate_absolute_path_field("log_directory", &self.log_directory)?;
        validate_no_control_chars("endpoint", &self.endpoint)?;
        if self.endpoint.trim().is_empty() {
            return Err(SessionOpsError::InvalidInput(
                "service endpoint must not be empty".to_owned(),
            ));
        }
        if self.arguments.len() > MAX_SERVICE_ARGUMENTS {
            return Err(SessionOpsError::LimitExceeded {
                resource: "service_arguments",
                observed: u64::try_from(self.arguments.len()).unwrap_or(u64::MAX),
                max: u64::try_from(MAX_SERVICE_ARGUMENTS).unwrap_or(u64::MAX),
            });
        }
        for arg in &self.arguments {
            validate_no_control_chars("argument", arg)?;
        }
        if self.environment.len() > MAX_SERVICE_ENV_VARS {
            return Err(SessionOpsError::LimitExceeded {
                resource: "service_env_vars",
                observed: u64::try_from(self.environment.len()).unwrap_or(u64::MAX),
                max: u64::try_from(MAX_SERVICE_ENV_VARS).unwrap_or(u64::MAX),
            });
        }
        for (key, val) in &self.environment {
            validate_env_key(key)?;
            validate_no_control_chars("environment_value", val)?;
        }
        if self.stop_grace_seconds == 0 || self.stop_grace_seconds > MAX_STOP_GRACE_SECONDS {
            return Err(SessionOpsError::InvalidInput(format!(
                "stop_grace_seconds must be in 1..={MAX_STOP_GRACE_SECONDS}"
            )));
        }
        if self.restart_delay_seconds == 0 || self.restart_delay_seconds > 3_600 {
            return Err(SessionOpsError::InvalidInput(
                "restart_delay_seconds must be in 1..=3600".to_owned(),
            ));
        }
        if let Some(ref account) = self.windows_account {
            account.validate()?;
        }
        Ok(())
    }
}

/// Platform management commands corresponding to a generated service unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceLifecycleCommands {
    /// Command tokens to register / enable the service.
    pub install: Vec<String>,
    /// Command tokens to start the service.
    pub start: Vec<String>,
    /// Command tokens to stop the service.
    pub stop: Vec<String>,
    /// Command tokens to inspect service status.
    pub status: Vec<String>,
    /// Command tokens to remove / unregister the service.
    pub uninstall: Vec<String>,
}

/// Rendered service unit/manifest artifact ready for inspection or installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedServiceUnit {
    /// Service manager platform targeted by this artifact.
    pub platform: TargetServicePlatform,
    /// Unit file basename (e.g. `oms-alice.service`, `io.ohmysoup.oms.alice.plist`, `oms-alice.xml`).
    pub unit_filename: String,
    /// Canonical relative install location under the user home or service root.
    pub relative_install_path: String,
    /// Complete rendered unit file contents.
    pub content: String,
    /// SHA-256 digest of `content`.
    pub content_digest: ContentDigest,
    /// Platform supervisor commands for install/start/stop/status/uninstall.
    pub lifecycle_commands: ServiceLifecycleCommands,
}

/// Lifecycle state of a managed persistent PTY terminal service host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRuntimeState {
    /// Unit file is not registered with the platform supervisor.
    NotInstalled,
    /// Unit file is installed but the process is not running.
    Stopped,
    /// Process is running under the supervisor but its endpoint is not yet accepting connections.
    Running,
    /// Process is running and actively listening on its socket or named pipe endpoint.
    Listening,
}

/// Runtime status summary of a persistent PTY terminal service host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceHostStatus {
    /// Service identifier.
    pub service_id: ServiceId,
    /// Target platform supervisor.
    pub platform: TargetServicePlatform,
    /// Current runtime lifecycle state of the service.
    pub state: ServiceRuntimeState,
    /// Whether the current invocation bypassed the service host via `--standalone`.
    pub standalone_bypass: bool,
    /// Unit installation path on disk.
    pub unit_path: PathBuf,
}

/// Generate a platform-specific service unit file from `manifest`.
pub fn generate_service_unit(
    platform: TargetServicePlatform,
    manifest: &ServiceManifest,
) -> Result<GeneratedServiceUnit, SessionOpsError> {
    match platform {
        TargetServicePlatform::SystemdUser => render_systemd_unit(manifest),
        TargetServicePlatform::LaunchdAgent => render_launchd_plist(manifest),
        TargetServicePlatform::WinSwXml => render_winsw_xml(manifest),
    }
}

pub(crate) fn validate_no_control_chars(
    field: &'static str,
    value: &str,
) -> Result<(), SessionOpsError> {
    if value.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(SessionOpsError::SecurityPolicy(format!(
            "service field `{field}` contains forbidden NUL, newline, or ASCII control bytes"
        )));
    }
    Ok(())
}

pub(crate) fn path_to_utf8_strict<'a>(
    field: &'static str,
    path: &'a Path,
) -> Result<&'a str, SessionOpsError> {
    let text = path.to_str().ok_or_else(|| {
        SessionOpsError::InvalidInput(format!("service field `{field}` is not valid UTF-8"))
    })?;
    validate_no_control_chars(field, text)?;
    Ok(text)
}

fn validate_absolute_path_field(field: &'static str, path: &Path) -> Result<(), SessionOpsError> {
    let text = path_to_utf8_strict(field, path)?;
    if text.is_empty() {
        return Err(SessionOpsError::InvalidInput(format!(
            "service field `{field}` must not be empty"
        )));
    }
    let is_unix_abs = text.starts_with('/');
    let is_windows_abs = text.len() >= 3
        && text.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && text.as_bytes().get(1) == Some(&b':')
        && matches!(text.as_bytes().get(2), Some(b'\\' | b'/'));
    if !is_unix_abs && !is_windows_abs {
        return Err(SessionOpsError::InvalidInput(format!(
            "service field `{field}` must be an absolute path"
        )));
    }
    Ok(())
}

fn validate_env_key(key: &str) -> Result<(), SessionOpsError> {
    if key.is_empty() || key.len() > 128 {
        return Err(SessionOpsError::InvalidIdentifier {
            field: "environment_key",
            reason: "environment key must be 1..=128 bytes".to_owned(),
        });
    }
    let first_ok = key
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_');
    let rest_ok = key
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    if !first_ok || !rest_ok {
        return Err(SessionOpsError::InvalidIdentifier {
            field: "environment_key",
            reason: "environment key must match [A-Za-z_][A-Za-z0-9_]*".to_owned(),
        });
    }
    Ok(())
}

fn is_valid_windows_user_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-5-21-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && part.parse::<u32>().is_ok()
        })
}

fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.contains("TOKEN")
        || upper.contains("SECRET")
        || upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("PASSPHRASE")
        || upper.contains("API_KEY")
        || upper.contains("APIKEY")
        || upper.contains("PRIVATE_KEY")
        || upper.contains("ACCESS_KEY")
        || upper.contains("SIGNING_KEY")
        || upper.contains("ENCRYPTION_KEY")
        || upper.contains("CREDENTIAL")
        || upper.contains("COOKIE")
        || upper.contains("AUTH")
        || upper.contains("SIGNATURE")
        || upper.contains("BEARER")
        || matches!(upper.as_str(), "KEY" | "JWT" | "SIG")
}

/// Escape text strictly for XML 1.0 element body text.
pub(crate) fn escape_xml_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

/// Escape text strictly for double-quoted XML 1.0 attribute values.
pub(crate) fn escape_xml_attr(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}
