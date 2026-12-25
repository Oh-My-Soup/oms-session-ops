//! SHA-256 verified GitHub Releases self-updater (`oms update`).
//!
//! Validates GitHub release manifests, enforces [`oms_contracts::RedirectPolicy`] (`DenyAll` or
//! explicit GitHub asset host allowlist), verifies exact size and SHA-256 digest before atomic
//! executable replacement, and detects `brew`/`mise`/`nix`/`bun`/`npm` ownership to delegate
//! cleanly (`CS-34`, `CS-37`, `RFC-0001 B5`).

mod http;
mod ownership;

use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use oms_contracts::{ContentDigest, RedirectPolicy};
use oms_platform_user::{rename, sync_directory};
use semver::Version;
use serde::{Deserialize, Serialize};
use url::Url;

pub use crate::updater::{
    http::{
        GITHUB_ASSET_ALLOWED_ORIGINS, MAX_REDIRECT_HOPS, ReleaseTransport, ReqwestReleaseTransport,
        TransportResponse, canonical_https_origin, fetch_with_redirect_policy,
        github_asset_redirect_policy, validate_redirect_hop,
    },
    ownership::{
        DEFAULT_HOMEBREW_FORMULA, DEFAULT_MISE_TOOL, DEFAULT_NIX_STORE_DIR, DelegatedUpdateCommand,
        InstallOwnership, OwnershipProbeContext, delegation_plan, detect_install_ownership,
    },
};
use crate::{error::SessionOpsError, importers::reject_symlink_ancestors};

/// Default maximum GitHub release manifest JSON size (2 MiB, `CS-37`).
pub const DEFAULT_MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024;
/// Default maximum downloadable release binary size (256 MiB, `CS-37`).
pub const DEFAULT_MAX_BINARY_BYTES: usize = 256 * 1024 * 1024;
/// Default GitHub repository slug (`owner/repo`).
pub const DEFAULT_GITHUB_REPO: &str = "Oh-My-Soup/oms-next";

static TEMP_BINARY_SEQ: AtomicU64 = AtomicU64::new(1);

const MAX_STAGING_ATTEMPTS: usize = 1_024;

/// Release channel targeted by `oms update`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    /// Published stable releases only (rejects prereleases and drafts).
    #[default]
    Stable,
    /// Includes published GitHub prereleases (still rejects drafts and untrusted digests).
    Canary,
}

/// Configuration for checking and verifying a GitHub release update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseCheckConfig {
    /// GitHub repository in `owner/repo` form.
    pub repo: String,
    /// Currently running semantic version.
    pub current_version: Version,
    /// Target release channel (`Stable` or `Canary`).
    pub channel: UpdateChannel,
    /// Exact release asset filename expected for this platform (e.g. `oms-linux-x64`).
    pub expected_asset_name: String,
    /// Redirect policy enforced during metadata fetch and asset download.
    pub redirect_policy: RedirectPolicy,
    /// Maximum accepted manifest response bytes (`CS-37`).
    pub max_manifest_bytes: usize,
    /// Maximum accepted binary asset bytes (`CS-37`).
    pub max_binary_bytes: usize,
}

impl ReleaseCheckConfig {
    /// Construct a fail-closed default configuration (`RedirectPolicy::DenyAll`).
    pub fn new(current_version: Version, expected_asset_name: impl Into<String>) -> Self {
        Self {
            repo: DEFAULT_GITHUB_REPO.to_owned(),
            current_version,
            channel: UpdateChannel::Stable,
            expected_asset_name: expected_asset_name.into(),
            redirect_policy: RedirectPolicy::DenyAll,
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            max_binary_bytes: DEFAULT_MAX_BINARY_BYTES,
        }
    }

    /// Validate repository slug and asset filename before performing network calls.
    pub fn validate(&self) -> Result<(), SessionOpsError> {
        validate_github_repo(&self.repo)?;
        validate_asset_filename(&self.expected_asset_name)?;
        Ok(())
    }
}

/// A validated GitHub Release binary asset ready for download and SHA-256 verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedReleaseAsset {
    /// Release tag name (e.g. `v0.2.0`).
    pub tag: String,
    /// Parsed semantic version of the release.
    pub version: Version,
    /// Asset filename matching `expected_asset_name`.
    pub asset_name: String,
    /// Canonical HTTPS download URL pinned to `https://github.com/<repo>/releases/download/<tag>/<asset>`.
    pub download_url: String,
    /// Exact expected byte size reported by GitHub Releases.
    pub expected_size: u64,
    /// Mandatory SHA-256 digest reported by GitHub Releases.
    pub expected_digest: ContentDigest,
}

/// Outcome of comparing a parsed GitHub release manifest against the running version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseEvaluation {
    /// Running version is already up to date (or newer than the release).
    UpToDate {
        /// Running version.
        current_version: Version,
        /// Latest evaluated release version.
        latest_version: Version,
    },
    /// A newer verified release asset is available for download.
    UpdateAvailable(VerifiedReleaseAsset),
}

/// Report returned after atomically installing a SHA-256 verified binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateApplyReport {
    /// Path of the replaced executable.
    pub target_path: PathBuf,
    /// Exact byte size installed.
    pub bytes_written: u64,
    /// Verified SHA-256 digest of the installed executable.
    pub verified_digest: ContentDigest,
}

/// High-level outcome of [`SelfUpdater::run_update`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateExecutionOutcome {
    /// Package manager owns the installation; caller should delegate cleanly.
    DelegatedToPackageManager {
        /// Detected installation ownership.
        ownership: InstallOwnership,
        /// Concrete delegation command / guidance.
        plan: DelegatedUpdateCommand,
    },
    /// Standalone installation is already up to date.
    AlreadyUpToDate {
        /// Current running version.
        current_version: Version,
        /// Latest release version checked.
        latest_version: Version,
    },
    /// Check-only mode found a newer verified release asset without modifying disk.
    UpdateAvailableOnly(VerifiedReleaseAsset),
    /// Standalone binary was downloaded, SHA-256 verified, and atomically replaced.
    Installed {
        /// Installed release asset metadata.
        asset: VerifiedReleaseAsset,
        /// Atomic replacement report.
        report: UpdateApplyReport,
    },
}

#[derive(Debug, Deserialize)]
struct RawGitHubRelease {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<RawGitHubAsset>,
}

#[derive(Debug, Deserialize)]
struct RawGitHubAsset {
    name: String,
    state: String,
    size: u64,
    digest: Option<String>,
    browser_download_url: String,
}

/// Parse a GitHub Releases API JSON payload (single release object from `/releases/latest` or
/// release array from `/releases`) and validate the matching platform binary asset.
pub fn parse_and_select_release_asset(
    manifest_json: &[u8],
    config: &ReleaseCheckConfig,
) -> Result<ReleaseEvaluation, SessionOpsError> {
    const MAX_RELEASE_LIST_ITEMS: usize = 100;

    config.validate()?;
    if manifest_json.len() > config.max_manifest_bytes {
        return Err(SessionOpsError::LimitExceeded {
            resource: "updater_manifest_bytes",
            observed: u64::try_from(manifest_json.len()).unwrap_or(u64::MAX),
            max: u64::try_from(config.max_manifest_bytes).unwrap_or(u64::MAX),
        });
    }

    let first_non_ws = manifest_json
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace());
    if first_non_ws == Some(b'[') {
        let releases: Vec<RawGitHubRelease> =
            serde_json::from_slice(manifest_json).map_err(|err| {
                SessionOpsError::Parse(format!("invalid GitHub releases list JSON: {err}"))
            })?;
        if releases.len() > MAX_RELEASE_LIST_ITEMS {
            return Err(SessionOpsError::LimitExceeded {
                resource: "updater_release_list",
                observed: u64::try_from(releases.len()).unwrap_or(u64::MAX),
                max: u64::try_from(MAX_RELEASE_LIST_ITEMS).unwrap_or(u64::MAX),
            });
        }
        let mut best: Option<(Version, RawGitHubRelease)> = None;
        for release in releases {
            if release.draft {
                continue;
            }
            if release.prerelease && config.channel != UpdateChannel::Canary {
                continue;
            }
            let version_str = release
                .tag_name
                .strip_prefix('v')
                .unwrap_or(release.tag_name.as_str());
            let Ok(parsed_version) = Version::parse(version_str) else {
                continue;
            };
            let is_newer = best
                .as_ref()
                .is_none_or(|(best_ver, _)| parsed_version > *best_ver);
            if is_newer {
                best = Some((parsed_version, release));
            }
        }
        let Some((_, selected)) = best else {
            return Err(SessionOpsError::NotFound(
                "no eligible published GitHub release found for the configured channel".to_owned(),
            ));
        };
        return evaluate_single_release(selected, config);
    }

    let release: RawGitHubRelease = serde_json::from_slice(manifest_json).map_err(|err| {
        SessionOpsError::Parse(format!("invalid GitHub release manifest JSON: {err}"))
    })?;
    evaluate_single_release(release, config)
}

fn evaluate_single_release(
    release: RawGitHubRelease,
    config: &ReleaseCheckConfig,
) -> Result<ReleaseEvaluation, SessionOpsError> {
    if release.draft {
        return Err(SessionOpsError::SecurityPolicy(format!(
            "GitHub release `{}` is a draft and cannot be installed",
            release.tag_name
        )));
    }
    if release.prerelease && config.channel != UpdateChannel::Canary {
        return Err(SessionOpsError::SecurityPolicy(format!(
            "GitHub release `{}` is a prerelease; switch to the canary channel to install it",
            release.tag_name
        )));
    }

    let version_str = release
        .tag_name
        .strip_prefix('v')
        .unwrap_or(release.tag_name.as_str());
    let release_version = Version::parse(version_str).map_err(|err| {
        SessionOpsError::Parse(format!(
            "GitHub release tag `{}` is not valid semver: {err}",
            release.tag_name
        ))
    })?;

    if release_version <= config.current_version {
        return Ok(ReleaseEvaluation::UpToDate {
            current_version: config.current_version.clone(),
            latest_version: release_version,
        });
    }

    let matching: Vec<&RawGitHubAsset> = release
        .assets
        .iter()
        .filter(|asset| asset.name == config.expected_asset_name)
        .collect();
    let [asset] = matching.as_slice() else {
        return Err(SessionOpsError::NotFound(format!(
            "GitHub release `{}` has {} assets named `{}` (expected exactly 1)",
            release.tag_name,
            matching.len(),
            config.expected_asset_name
        )));
    };

    if asset.state != "uploaded" {
        return Err(SessionOpsError::SecurityPolicy(format!(
            "release asset `{}` is not in uploaded state (`{}`)",
            asset.name, asset.state
        )));
    }
    let max_bin_u64 = u64::try_from(config.max_binary_bytes).unwrap_or(u64::MAX);
    if asset.size == 0 || asset.size > max_bin_u64 {
        return Err(SessionOpsError::LimitExceeded {
            resource: "updater_binary_bytes",
            observed: asset.size,
            max: max_bin_u64,
        });
    }

    let raw_digest = asset.digest.as_deref().ok_or_else(|| {
        SessionOpsError::SecurityPolicy(format!(
            "release asset `{}` has no SHA-256 digest; refusing unverified binary",
            asset.name
        ))
    })?;
    let hex_part = raw_digest.strip_prefix("sha256:").ok_or_else(|| {
        SessionOpsError::SecurityPolicy(format!(
            "release asset `{}` digest must use `sha256:` algorithm",
            asset.name
        ))
    })?;
    let expected_digest =
        ContentDigest::from_hex(hex_part.to_ascii_lowercase()).map_err(|err| {
            SessionOpsError::IntegrityMismatch(format!(
                "invalid release asset SHA-256 digest: {err}"
            ))
        })?;

    let expected_url = format!(
        "https://github.com/{}/releases/download/{}/{}",
        config.repo, release.tag_name, config.expected_asset_name
    );
    if asset.browser_download_url != expected_url {
        return Err(SessionOpsError::SecurityPolicy(format!(
            "release asset `{}` download URL does not match pinned GitHub release path",
            asset.name
        )));
    }
    let parsed_url = Url::parse(&asset.browser_download_url)
        .map_err(|err| SessionOpsError::SecurityPolicy(format!("invalid asset URL: {err}")))?;
    let _origin = canonical_https_origin(&parsed_url)?;

    Ok(ReleaseEvaluation::UpdateAvailable(VerifiedReleaseAsset {
        tag: release.tag_name,
        version: release_version,
        asset_name: asset.name.clone(),
        download_url: expected_url,
        expected_size: asset.size,
        expected_digest,
    }))
}

/// Verify downloaded binary bytes against exact expected size and SHA-256 digest using
/// constant-time digest comparison (`CS-34`).
pub fn verify_downloaded_binary(
    bytes: &[u8],
    expected_size: u64,
    expected_digest: &ContentDigest,
) -> Result<ContentDigest, SessionOpsError> {
    let observed_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if observed_size != expected_size {
        return Err(SessionOpsError::IntegrityMismatch(format!(
            "downloaded binary size mismatch: expected {expected_size} bytes, got {observed_size} bytes"
        )));
    }
    let actual_digest = ContentDigest::sha256_of(bytes);
    if !constant_time_eq(
        actual_digest.as_hex().as_bytes(),
        expected_digest.as_hex().as_bytes(),
    ) {
        return Err(SessionOpsError::IntegrityMismatch(format!(
            "downloaded binary SHA-256 mismatch: expected {}, got {}",
            expected_digest.as_hex(),
            actual_digest.as_hex()
        )));
    }
    Ok(actual_digest)
}

/// Verify `binary_bytes` and atomically replace `target_path` without following symlinks.
///
/// Any size mismatch, SHA-256 mismatch, symlink at `target_path` or any ancestor directory above
/// it, or write failure leaves the original executable completely untouched.
pub fn apply_verified_binary_update(
    target_path: &Path,
    binary_bytes: &[u8],
    expected_size: u64,
    expected_digest: &ContentDigest,
) -> Result<UpdateApplyReport, SessionOpsError> {
    let verified_digest = verify_downloaded_binary(binary_bytes, expected_size, expected_digest)?;

    let raw_parent = target_path.parent().ok_or_else(|| {
        SessionOpsError::InvalidInput("target executable path has no parent directory".to_owned())
    })?;
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    let file_name = target_path.file_name().ok_or_else(|| {
        SessionOpsError::InvalidInput("target executable path has no file name".to_owned())
    })?;

    reject_symlink_ancestors(parent, false, "update binary")?;
    reject_unsafe_update_target(target_path)?;

    let (temp_file, temp_path) =
        create_unique_temp_executable_with_seq(parent, file_name, &TEMP_BINARY_SEQ)?;
    if let Err(err) = write_and_sync_executable(temp_file, binary_bytes) {
        drop(fs::remove_file(&temp_path));
        return Err(err);
    }

    if let Err(err) = reject_symlink_ancestors(parent, false, "update binary")
        .and_then(|()| reject_unsafe_update_target(target_path))
    {
        drop(fs::remove_file(&temp_path));
        return Err(err);
    }

    #[cfg(windows)]
    let replace_outcome = replace_executable_with_move_aside(
        MoveAsideContext {
            temp_path: &temp_path,
            target_path,
            parent,
            file_name,
            counter: &TEMP_BINARY_SEQ,
        },
        |from, to| fs::rename(from, to),
        rename,
        |path| fs::remove_file(path),
    );
    #[cfg(not(windows))]
    let replace_outcome = rename(&temp_path, target_path).map_err(SessionOpsError::from);

    if let Err(err) = replace_outcome {
        drop(fs::remove_file(&temp_path));
        return Err(err);
    }
    sync_directory(parent)?;

    Ok(UpdateApplyReport {
        target_path: target_path.to_path_buf(),
        bytes_written: expected_size,
        verified_digest,
    })
}

fn create_unique_temp_executable_with_seq(
    parent: &Path,
    file_name: &OsStr,
    counter: &AtomicU64,
) -> Result<(File, PathBuf), SessionOpsError> {
    for _attempt in 0..MAX_STAGING_ATTEMPTS {
        let seq = counter.fetch_add(1, Ordering::Relaxed);
        let mut temp_name = OsString::from(".oms-update-");
        temp_name.push(file_name);
        temp_name.push(format!("-{}-{seq}.tmp", std::process::id()));
        let temp_path = parent.join(temp_name);
        match File::options()
            .write(true)
            .create_new(true)
            .open(&temp_path)
        {
            Ok(file) => return Ok((file, temp_path)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(SessionOpsError::from(err)),
        }
    }
    Err(SessionOpsError::from(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "exhausted staging filename attempts while preparing binary update",
    )))
}

#[cfg(any(windows, test))]
fn is_live_executable_replace_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied || matches!(err.raw_os_error(), Some(5 | 32 | 33))
}

#[cfg(any(windows, test))]
fn allocate_unique_backup_path_with_seq(
    parent: &Path,
    file_name: &OsStr,
    counter: &AtomicU64,
) -> Result<PathBuf, SessionOpsError> {
    for _attempt in 0..MAX_STAGING_ATTEMPTS {
        let seq = counter.fetch_add(1, Ordering::Relaxed);
        let mut backup_name = OsString::from(".oms-backup-");
        backup_name.push(file_name);
        backup_name.push(format!("-{}-{seq}.old", std::process::id()));
        let backup_path = parent.join(backup_name);
        match fs::symlink_metadata(&backup_path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(backup_path),
            Ok(_) => {}
            Err(err) => return Err(SessionOpsError::from(err)),
        }
    }
    Err(SessionOpsError::from(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "exhausted backup filename attempts while replacing executable",
    )))
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy)]
struct MoveAsideContext<'a> {
    temp_path: &'a Path,
    target_path: &'a Path,
    parent: &'a Path,
    file_name: &'a OsStr,
    counter: &'a AtomicU64,
}

#[cfg(any(windows, test))]
fn replace_executable_with_move_aside<FDirect, FRename, FRemove>(
    ctx: MoveAsideContext<'_>,
    mut direct_rename: FDirect,
    mut durable_rename: FRename,
    mut remove_backup: FRemove,
) -> Result<(), SessionOpsError>
where
    FDirect: FnMut(&Path, &Path) -> io::Result<()>,
    FRename: FnMut(&Path, &Path) -> io::Result<()>,
    FRemove: FnMut(&Path) -> io::Result<()>,
{
    match direct_rename(ctx.temp_path, ctx.target_path) {
        Ok(()) => return Ok(()),
        Err(first_err) if is_live_executable_replace_error(&first_err) => {
            match fs::symlink_metadata(ctx.target_path) {
                Ok(meta) if meta.file_type().is_file() => {}
                Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound => {
                    return durable_rename(ctx.temp_path, ctx.target_path)
                        .map_err(SessionOpsError::from);
                }
                Ok(_) | Err(_) => return Err(SessionOpsError::from(first_err)),
            }
        }
        Err(_) => {
            return durable_rename(ctx.temp_path, ctx.target_path).map_err(SessionOpsError::from);
        }
    }

    let backup_path = allocate_unique_backup_path_with_seq(ctx.parent, ctx.file_name, ctx.counter)?;
    durable_rename(ctx.target_path, &backup_path).map_err(SessionOpsError::from)?;

    let promote_result = reject_symlink_ancestors(ctx.parent, false, "update binary")
        .and_then(|()| reject_unsafe_update_target(ctx.target_path))
        .and_then(|()| {
            durable_rename(ctx.temp_path, ctx.target_path).map_err(SessionOpsError::from)
        });

    if let Err(promote_err) = promote_result {
        drop(durable_rename(&backup_path, ctx.target_path));
        return Err(promote_err);
    }

    drop(remove_backup(&backup_path));
    Ok(())
}

fn reject_unsafe_update_target(target_path: &Path) -> Result<(), SessionOpsError> {
    match fs::symlink_metadata(target_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SessionOpsError::SecurityPolicy(
                    "refusing to replace a symlinked target executable".to_owned(),
                ));
            }
            if meta.file_type().is_dir() {
                return Err(SessionOpsError::SecurityPolicy(
                    "refusing to replace a directory as target executable".to_owned(),
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(SessionOpsError::from(err)),
    }
}

/// Orchestrator combining ownership detection, redirect-enforced GitHub Release checks, SHA-256
/// verification, and atomic executable replacement.
pub struct SelfUpdater<T: ReleaseTransport> {
    transport: T,
    config: ReleaseCheckConfig,
}

impl<T: ReleaseTransport> SelfUpdater<T> {
    /// Construct a new [`SelfUpdater`] backed by `transport` and `config`.
    pub fn new(transport: T, config: ReleaseCheckConfig) -> Self {
        Self { transport, config }
    }

    /// Fetch and evaluate the latest GitHub release manifest under [`ReleaseCheckConfig::redirect_policy`].
    pub async fn check_for_update(&self) -> Result<ReleaseEvaluation, SessionOpsError> {
        self.config.validate()?;
        let url_str = match self.config.channel {
            UpdateChannel::Stable => format!(
                "https://api.github.com/repos/{}/releases/latest",
                self.config.repo
            ),
            UpdateChannel::Canary => format!(
                "https://api.github.com/repos/{}/releases?per_page=20",
                self.config.repo
            ),
        };
        let url = Url::parse(&url_str).map_err(|err| {
            SessionOpsError::InvalidInput(format!("invalid release API URL: {err}"))
        })?;
        let headers = vec![
            (
                "Accept".to_owned(),
                "application/vnd.github+json".to_owned(),
            ),
            ("X-GitHub-Api-Version".to_owned(), "2022-11-28".to_owned()),
        ];
        let body = fetch_with_redirect_policy(
            &self.transport,
            &url,
            &headers,
            &self.config.redirect_policy,
            self.config.max_manifest_bytes,
        )
        .await?;
        parse_and_select_release_asset(&body, &self.config)
    }

    /// Execute a full `oms update` cycle (delegating if package-manager owned, else downloading,
    /// SHA-256 verifying, and atomically replacing the standalone binary unless `check_only` is true).
    pub async fn run_update(
        &self,
        probe: &OwnershipProbeContext,
        check_only: bool,
    ) -> Result<UpdateExecutionOutcome, SessionOpsError> {
        let ownership = detect_install_ownership(probe);
        if let Some(plan) = delegation_plan(&ownership) {
            return Ok(UpdateExecutionOutcome::DelegatedToPackageManager { ownership, plan });
        }
        let target_path = match ownership {
            InstallOwnership::StandaloneBinary { binary_path } => binary_path,
            _ => probe.executable_path.clone(),
        };

        let evaluation = self.check_for_update().await?;
        match evaluation {
            ReleaseEvaluation::UpToDate {
                current_version,
                latest_version,
            } => Ok(UpdateExecutionOutcome::AlreadyUpToDate {
                current_version,
                latest_version,
            }),
            ReleaseEvaluation::UpdateAvailable(asset) => {
                if check_only {
                    return Ok(UpdateExecutionOutcome::UpdateAvailableOnly(asset));
                }
                let download_url = Url::parse(&asset.download_url).map_err(|err| {
                    SessionOpsError::SecurityPolicy(format!("invalid asset URL: {err}"))
                })?;
                let bytes = fetch_with_redirect_policy(
                    &self.transport,
                    &download_url,
                    &[],
                    &self.config.redirect_policy,
                    self.config.max_binary_bytes,
                )
                .await?;
                let report = apply_verified_binary_update(
                    &target_path,
                    &bytes,
                    asset.expected_size,
                    &asset.expected_digest,
                )?;
                Ok(UpdateExecutionOutcome::Installed { asset, report })
            }
        }
    }
}

fn write_and_sync_executable(mut file: File, bytes: &[u8]) -> Result<(), SessionOpsError> {
    file.write_all(bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    file.sync_all()?;
    Ok(())
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&lhs, &rhs) in left.iter().zip(right.iter()) {
        diff |= lhs ^ rhs;
    }
    diff == 0
}

fn validate_github_repo(repo: &str) -> Result<(), SessionOpsError> {
    let Some((owner, name)) = repo.split_once('/') else {
        return Err(SessionOpsError::InvalidIdentifier {
            field: "github_repo",
            reason: "must have `owner/repo` format".to_owned(),
        });
    };
    if owner.is_empty() || name.is_empty() || name.contains('/') {
        return Err(SessionOpsError::InvalidIdentifier {
            field: "github_repo",
            reason: "must contain exactly one `/` separating non-empty owner and repo".to_owned(),
        });
    }
    let valid_part = |part: &str| {
        part.len() <= 100
            && !part.contains("..")
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    };
    if !valid_part(owner) || !valid_part(name) {
        return Err(SessionOpsError::InvalidIdentifier {
            field: "github_repo",
            reason: "contains disallowed characters".to_owned(),
        });
    }
    Ok(())
}

fn validate_asset_filename(name: &str) -> Result<(), SessionOpsError> {
    if name.is_empty()
        || name.len() > 128
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(SessionOpsError::InvalidIdentifier {
            field: "expected_asset_name",
            reason: "asset filename must be a clean basename without path separators".to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn move_aside_replaces_locked_executable_and_tolerates_locked_backup_cleanup() {
        let temp_dir = TempDir::new().unwrap();
        let parent = temp_dir.path();
        let target = parent.join("oms.exe");
        let staged = parent.join("staged.tmp");
        fs::write(&target, b"old-running-exe").unwrap();
        fs::write(&staged, b"new-verified-exe").unwrap();

        let local_seq = AtomicU64::new(1);
        let mut recorded_backup: Option<PathBuf> = None;
        replace_executable_with_move_aside(
            MoveAsideContext {
                temp_path: &staged,
                target_path: &target,
                parent,
                file_name: OsStr::new("oms.exe"),
                counter: &local_seq,
            },
            |_from, _to| {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Access is denied (running SEC_IMAGE)",
                ))
            },
            |from, to| fs::rename(from, to),
            |backup| {
                recorded_backup = Some(backup.to_path_buf());
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "running backup cannot be unlinked until process exit",
                ))
            },
        )
        .unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"new-verified-exe");
        assert!(!staged.exists());
        let backup = recorded_backup.unwrap();
        assert_eq!(fs::read(&backup).unwrap(), b"old-running-exe");
    }

    #[test]
    fn move_aside_rolls_back_original_executable_when_promotion_fails() {
        let temp_dir = TempDir::new().unwrap();
        let parent = temp_dir.path();
        let target = parent.join("oms.exe");
        let staged = parent.join("staged.tmp");
        fs::write(&target, b"original-binary").unwrap();
        fs::write(&staged, b"replacement-binary").unwrap();

        let local_seq = AtomicU64::new(1);
        let mut rename_calls = 0usize;
        let err = replace_executable_with_move_aside(
            MoveAsideContext {
                temp_path: &staged,
                target_path: &target,
                parent,
                file_name: OsStr::new("oms.exe"),
                counter: &local_seq,
            },
            |_from, _to| Err(io::Error::new(io::ErrorKind::PermissionDenied, "locked")),
            |from, to| {
                rename_calls = rename_calls.saturating_add(1);
                if rename_calls == 2 {
                    return Err(io::Error::other("simulated promotion failure"));
                }
                fs::rename(from, to)
            },
            |path| fs::remove_file(path),
        )
        .unwrap_err();

        assert!(matches!(err, SessionOpsError::Io(_)));
        assert_eq!(fs::read(&target).unwrap(), b"original-binary");
        assert_eq!(fs::read(&staged).unwrap(), b"replacement-binary");
    }

    #[test]
    fn move_aside_skips_preexisting_backup_collision_without_overwriting_it() {
        let temp_dir = TempDir::new().unwrap();
        let parent = temp_dir.path();
        let target = parent.join("oms.exe");
        let staged = parent.join("staged.tmp");
        fs::write(&target, b"old-binary").unwrap();
        fs::write(&staged, b"new-binary").unwrap();

        let local_seq = AtomicU64::new(1);
        let preexisting = parent.join(format!(".oms-backup-oms.exe-{}-1.old", std::process::id()));
        fs::write(&preexisting, b"keep-preexisting-backup").unwrap();

        replace_executable_with_move_aside(
            MoveAsideContext {
                temp_path: &staged,
                target_path: &target,
                parent,
                file_name: OsStr::new("oms.exe"),
                counter: &local_seq,
            },
            |_from, _to| Err(io::Error::new(io::ErrorKind::PermissionDenied, "locked")),
            |from, to| fs::rename(from, to),
            |path| fs::remove_file(path),
        )
        .unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"new-binary");
        assert_eq!(fs::read(&preexisting).unwrap(), b"keep-preexisting-backup");
    }

    #[test]
    fn unique_temp_executable_skips_existing_staging_collisions_without_unlinking_them() {
        let temp_dir = TempDir::new().unwrap();
        let parent = temp_dir.path();
        let local_seq = AtomicU64::new(1);

        let colliding_one = parent.join(format!(".oms-update-oms-{}-1.tmp", std::process::id()));
        let colliding_two = parent.join(format!(".oms-update-oms-{}-2.tmp", std::process::id()));
        fs::write(&colliding_one, b"preexisting-file-one").unwrap();
        fs::write(&colliding_two, b"preexisting-file-two").unwrap();

        let (file, chosen_path) =
            create_unique_temp_executable_with_seq(parent, OsStr::new("oms"), &local_seq).unwrap();
        drop(file);

        assert_ne!(chosen_path, colliding_one);
        assert_ne!(chosen_path, colliding_two);
        assert!(chosen_path.exists());
        assert_eq!(fs::read(&colliding_one).unwrap(), b"preexisting-file-one");
        assert_eq!(fs::read(&colliding_two).unwrap(), b"preexisting-file-two");
    }
}
