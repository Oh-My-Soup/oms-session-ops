//! Confined local and verified skill registry manager (`oms skill list|inspect|enable|disable|install|remove`).
//!
//! Manages skill bundles strictly below a confined skills root (typically `~/.oms/skills/`) via
//! `oms-platform-fs-safe` and `oms-platform-user::private`, enforcing frontmatter validation,
//! script-install approval gates, path-traversal/symlink refusal, and canonical SHA-256 bundle
//! integrity verification (`CS-27`, `CS-34`, `CS-37`).

mod frontmatter;
mod scripts;

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use oms_contracts::ContentDigest;
use oms_platform_fs_safe::{
    CaseCollisionTracker, ConfinedRoot, EntryKind, FsSafeError, WalkConfig, WalkLimitReason,
    WorkspaceBoundary, is_reserved_metadata_component,
    names::{may_be_same_name, name_key},
    walk_confined,
};
use oms_platform_user::private;
use semver::Version;
use serde::{Deserialize, Serialize};

pub use crate::skills::frontmatter::{
    MAX_FRONTMATTER_BYTES, MAX_FRONTMATTER_LIST_ITEMS, MAX_SKILL_DESCRIPTION_BYTES,
    ParsedSkillDocument, SkillFrontmatter, compute_skill_bundle_digest, parse_skill_markdown,
};
use crate::{
    error::SessionOpsError,
    skills::scripts::is_script_or_executable_file,
    types::{SkillName, is_windows_reserved_stem},
};

/// Required entrypoint filename inside every skill bundle.
pub const SKILL_ENTRYPOINT_FILENAME: &str = "SKILL.md";
/// Registry state manifest persisted atomically inside the skills root.
pub const SKILL_REGISTRY_FILENAME: &str = "registry.json";
/// Maximum number of files permitted inside a single skill bundle (`CS-37`).
pub const MAX_SKILL_BUNDLE_FILES: usize = 128;
/// Maximum directory/file path component depth permitted inside a skill bundle (`CS-37`).
pub const MAX_SKILL_BUNDLE_DEPTH: usize = 8;
/// Maximum byte size permitted for any single file inside a skill bundle (1 MiB, `CS-37`).
pub const MAX_SKILL_FILE_BYTES: usize = 1_024 * 1024;
/// Maximum total unpacked bytes across all files in a single skill bundle (8 MiB, `CS-37`).
pub const MAX_SKILL_BUNDLE_TOTAL_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of installed skills allowed in a single registry (`CS-37`).
pub const MAX_INSTALLED_SKILLS: usize = 512;

/// Maximum filesystem entries (files plus intermediate directories) walked during install or
/// integrity verification for a bundle bounded by [`MAX_SKILL_BUNDLE_FILES`] and
/// [`MAX_SKILL_BUNDLE_DEPTH`].
const MAX_SKILL_BUNDLE_WALK_ENTRIES: usize = MAX_SKILL_BUNDLE_FILES * MAX_SKILL_BUNDLE_DEPTH;

const REGISTRY_SCHEMA_VERSION: u32 = 1;

/// Provenance recorded for an installed skill bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SkillSource {
    /// Installed from a local directory or inline bundle.
    Local,
    /// Installed from a verified package origin (e.g. a Skillshare registry or signed archive).
    VerifiedBundle {
        /// Registry or bundle origin descriptor.
        origin: String,
    },
}

/// An in-memory skill bundle ready to be validated and installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillBundle {
    /// Map of relative slash-separated paths (must include `SKILL.md`) to raw file bytes.
    pub files: BTreeMap<String, Vec<u8>>,
    /// Optional expected canonical SHA-256 digest verified prior to installation.
    pub expected_digest: Option<ContentDigest>,
    /// Provenance of the bundle.
    pub source: SkillSource,
}

impl SkillBundle {
    /// Create a single-file local skill bundle containing only `SKILL.md`.
    pub fn from_markdown(skill_markdown: impl Into<Vec<u8>>) -> Self {
        let mut files = BTreeMap::new();
        files.insert(SKILL_ENTRYPOINT_FILENAME.to_owned(), skill_markdown.into());
        Self {
            files,
            expected_digest: None,
            source: SkillSource::Local,
        }
    }

    /// Compute the canonical SHA-256 digest of all files currently in this bundle.
    pub fn compute_digest(&self) -> ContentDigest {
        compute_skill_bundle_digest(&self.files)
    }
}

/// Options governing [`SkillRegistryManager::install`] and [`SkillRegistryManager::install_from_dir`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InstallSkillOptions {
    /// Replace an existing installed skill of the same name when `true`.
    pub overwrite: bool,
    /// Permit installing bundles that ship files under `scripts/` or shell/script extensions.
    pub allow_scripts: bool,
}

/// Persisted metadata record for an installed skill inside `registry.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledSkillRecord {
    /// Validated skill identifier.
    pub name: SkillName,
    /// Semantic version from `SKILL.md` frontmatter.
    pub version: Version,
    /// Description from `SKILL.md` frontmatter.
    pub description: String,
    /// Optional SPDX license from frontmatter.
    pub license: Option<String>,
    /// Whether the skill is currently enabled for sessions.
    pub enabled: bool,
    /// Whether the skill is hidden from default model listings.
    pub hide: bool,
    /// Allowed tools declared in frontmatter.
    pub allowed_tools: Vec<String>,
    /// Discovery tags declared in frontmatter.
    pub tags: Vec<String>,
    /// Whether the installed bundle ships scripts.
    pub has_scripts: bool,
    /// Canonical SHA-256 integrity digest computed over all bundle files at install time.
    pub integrity: ContentDigest,
    /// Sorted list of relative files stored inside the skill directory.
    pub files: Vec<String>,
    /// Provenance recorded at install time.
    pub source: SkillSource,
    /// Unix epoch timestamp in milliseconds when the skill was installed.
    pub installed_at_ms: i64,
}

/// Summary row returned by [`SkillRegistryManager::list`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledSkillSummary {
    /// Skill name.
    pub name: SkillName,
    /// Installed version.
    pub version: Version,
    /// Skill description.
    pub description: String,
    /// Whether the skill is enabled.
    pub enabled: bool,
    /// Whether live on-disk files still match the recorded SHA-256 digest.
    pub integrity_verified: bool,
    /// Whether the skill ships scripts.
    pub has_scripts: bool,
}

/// Live integrity verification outcome returned by [`SkillRegistryManager::verify_integrity`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SkillIntegrityStatus {
    /// On-disk bundle matches the recorded SHA-256 digest byte-for-byte.
    Verified {
        /// Confirmed canonical digest.
        digest: ContentDigest,
    },
    /// On-disk bundle differs from the recorded SHA-256 digest (modified, added, or removed file).
    Tampered {
        /// Digest recorded at install time.
        expected: ContentDigest,
        /// Digest computed from current on-disk files.
        actual: ContentDigest,
    },
    /// Skill directory or `SKILL.md` is missing from disk.
    MissingFiles,
}

/// Detailed view returned by [`SkillRegistryManager::inspect`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillInspection {
    /// Persisted registry record.
    pub record: InstalledSkillRecord,
    /// Parsed `SKILL.md` frontmatter from disk.
    pub frontmatter: SkillFrontmatter,
    /// Markdown instruction body from `SKILL.md`.
    pub body: String,
    /// Live integrity verification status.
    pub integrity_status: SkillIntegrityStatus,
}

/// Parsed CLI invocation for `oms skill list|inspect|enable|disable|install|remove`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkillCliAction {
    /// `oms skill list`
    List,
    /// `oms skill inspect <name>`
    Inspect {
        /// Skill identifier.
        name: SkillName,
    },
    /// `oms skill enable <name>`
    Enable {
        /// Skill identifier.
        name: SkillName,
    },
    /// `oms skill disable <name>`
    Disable {
        /// Skill identifier.
        name: SkillName,
    },
    /// `oms skill install <source_dir> [--overwrite] [--allow-scripts]`
    Install {
        /// Local directory path containing `SKILL.md`.
        source_dir: PathBuf,
        /// Installation options.
        options: InstallSkillOptions,
    },
    /// `oms skill remove <name>`
    Remove {
        /// Skill identifier.
        name: SkillName,
    },
}

/// Parse `oms skill list|inspect|enable|disable|install|remove` arguments.
pub fn parse_skill_cli_args(args: &[&str]) -> Result<SkillCliAction, SessionOpsError> {
    let start = usize::from(args.first() == Some(&"skill"));
    let Some(&subcmd) = args.get(start) else {
        return Err(SessionOpsError::InvalidInput(
            "missing skill action (expected list, inspect, enable, disable, install, or remove)"
                .to_owned(),
        ));
    };
    let rest = args.get(start.saturating_add(1)..).unwrap_or(&[]);
    match subcmd {
        "list" => {
            if !rest.is_empty() {
                return Err(SessionOpsError::InvalidInput(
                    "`skill list` takes no positional arguments".to_owned(),
                ));
            }
            Ok(SkillCliAction::List)
        }
        "inspect" => Ok(SkillCliAction::Inspect {
            name: require_single_skill_name(rest, "inspect")?,
        }),
        "enable" => Ok(SkillCliAction::Enable {
            name: require_single_skill_name(rest, "enable")?,
        }),
        "disable" => Ok(SkillCliAction::Disable {
            name: require_single_skill_name(rest, "disable")?,
        }),
        "remove" | "uninstall" => Ok(SkillCliAction::Remove {
            name: require_single_skill_name(rest, "remove")?,
        }),
        "install" => parse_install_args(rest),
        other => Err(SessionOpsError::InvalidInput(format!(
            "unsupported skill action `{other}`"
        ))),
    }
}

fn require_single_skill_name(rest: &[&str], action: &str) -> Result<SkillName, SessionOpsError> {
    let [raw] = rest else {
        return Err(SessionOpsError::InvalidInput(format!(
            "`skill {action}` requires exactly one skill name"
        )));
    };
    SkillName::new(*raw)
}

fn parse_install_args(rest: &[&str]) -> Result<SkillCliAction, SessionOpsError> {
    let mut source_dir: Option<PathBuf> = None;
    let mut options = InstallSkillOptions::default();
    for &arg in rest {
        match arg {
            "--overwrite" | "--force" => options.overwrite = true,
            "--allow-scripts" | "--yes" => options.allow_scripts = true,
            other if other.starts_with('-') => {
                return Err(SessionOpsError::InvalidInput(format!(
                    "unrecognized `skill install` flag `{other}`"
                )));
            }
            path_arg => {
                if source_dir.is_some() {
                    return Err(SessionOpsError::InvalidInput(
                        "`skill install` accepts only one source path".to_owned(),
                    ));
                }
                source_dir = Some(PathBuf::from(path_arg));
            }
        }
    }
    let Some(dir) = source_dir else {
        return Err(SessionOpsError::InvalidInput(
            "`skill install` requires a source directory path".to_owned(),
        ));
    };
    Ok(SkillCliAction::Install {
        source_dir: dir,
        options,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RegistryFileState {
    schema_version: u32,
    skills: BTreeMap<SkillName, InstalledSkillRecord>,
}

impl Default for RegistryFileState {
    fn default() -> Self {
        Self {
            schema_version: REGISTRY_SCHEMA_VERSION,
            skills: BTreeMap::new(),
        }
    }
}

/// Confined skill registry manager rooted at a dedicated skills directory (e.g. `~/.oms/skills/`).
pub struct SkillRegistryManager {
    root_path: PathBuf,
    boundary: WorkspaceBoundary,
}

impl std::fmt::Debug for SkillRegistryManager {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SkillRegistryManager")
            .field("root_path", &self.root_path)
            .finish_non_exhaustive()
    }
}

impl SkillRegistryManager {
    /// Open or initialize a confined skill registry under `skills_root`.
    ///
    /// Creates `skills_root` privately via `oms-platform-user::private::create_trusted_dir` and
    /// refuses symlinks.
    pub fn open(skills_root: &Path) -> Result<Self, SessionOpsError> {
        private::create_trusted_dir(skills_root)?;
        let boundary = WorkspaceBoundary::new(skills_root)?;
        Ok(Self {
            root_path: boundary.as_path().to_path_buf(),
            boundary,
        })
    }

    /// Borrow the canonical confined root path managed by this registry.
    pub fn root(&self) -> &Path {
        &self.root_path
    }

    /// Validate and install a [`SkillBundle`] under the confined skills root.
    pub fn install(
        &self,
        bundle: &SkillBundle,
        options: &InstallSkillOptions,
    ) -> Result<InstalledSkillRecord, SessionOpsError> {
        validate_bundle_bounds_and_paths(&bundle.files)?;

        let Some(skill_md_bytes) = bundle.files.get(SKILL_ENTRYPOINT_FILENAME) else {
            return Err(SessionOpsError::InvalidInput(format!(
                "skill bundle is missing required `{SKILL_ENTRYPOINT_FILENAME}`"
            )));
        };
        let skill_md_text = std::str::from_utf8(skill_md_bytes).map_err(|err| {
            SessionOpsError::Parse(format!("{SKILL_ENTRYPOINT_FILENAME} is not UTF-8: {err}"))
        })?;
        let parsed = parse_skill_markdown(skill_md_text)?;

        let has_scripts = bundle
            .files
            .iter()
            .any(|(rel, bytes)| is_script_or_executable_file(rel, bytes));
        if has_scripts && !options.allow_scripts {
            return Err(SessionOpsError::SecurityPolicy(format!(
                "skill `{}` ships scripts; pass `allow_scripts: true` to install it",
                parsed.frontmatter.name
            )));
        }

        let computed_digest = compute_skill_bundle_digest(&bundle.files);
        if let Some(ref expected) = bundle.expected_digest {
            if computed_digest != *expected {
                return Err(SessionOpsError::IntegrityMismatch(format!(
                    "skill `{}` digest mismatch: expected {}, got {}",
                    parsed.frontmatter.name,
                    expected.as_hex(),
                    computed_digest.as_hex()
                )));
            }
        }

        let mut state = self.load_state()?;
        let name = parsed.frontmatter.name.clone();
        if state.skills.contains_key(&name) && !options.overwrite {
            return Err(SessionOpsError::AlreadyExists(format!(
                "skill `{name}` is already installed; enable overwrite to replace it"
            )));
        }
        if !state.skills.contains_key(&name) && state.skills.len() >= MAX_INSTALLED_SKILLS {
            return Err(SessionOpsError::LimitExceeded {
                resource: "installed_skills",
                observed: u64::try_from(state.skills.len().saturating_add(1)).unwrap_or(u64::MAX),
                max: u64::try_from(MAX_INSTALLED_SKILLS).unwrap_or(u64::MAX),
            });
        }

        let skill_dir = self.confined_skill_dir(&name)?;
        if path_entry_exists_nofollow(&skill_dir)? {
            remove_confined_tree(&self.boundary, &skill_dir)?;
        }
        create_confined_dir_all(&self.boundary, &skill_dir)?;

        let write_result = write_bundle_files(&self.boundary, &skill_dir, &bundle.files);
        if let Err(err) = write_result {
            drop(remove_confined_tree(&self.boundary, &skill_dir));
            return Err(err);
        }

        let preserved_enabled = state
            .skills
            .get(&name)
            .is_none_or(|existing| existing.enabled);

        let record = InstalledSkillRecord {
            name: name.clone(),
            version: parsed.frontmatter.version,
            description: parsed.frontmatter.description,
            license: parsed.frontmatter.license,
            enabled: preserved_enabled,
            hide: parsed.frontmatter.hide,
            allowed_tools: parsed.frontmatter.allowed_tools,
            tags: parsed.frontmatter.tags,
            has_scripts,
            integrity: computed_digest,
            files: bundle.files.keys().cloned().collect(),
            source: bundle.source.clone(),
            installed_at_ms: current_epoch_ms(),
        };

        state.skills.insert(name, record.clone());
        self.save_state(&state)?;
        Ok(record)
    }

    /// Read a local skill directory through [`ConfinedRoot`] + [`walk_confined`] (refusing
    /// symlinks and traversal) and install it into this registry.
    pub fn install_from_dir(
        &self,
        source_dir: &Path,
        expected_digest: Option<&ContentDigest>,
        options: &InstallSkillOptions,
    ) -> Result<InstalledSkillRecord, SessionOpsError> {
        let confined = ConfinedRoot::open(source_dir)?;
        let walk_config = WalkConfig {
            max_depth: MAX_SKILL_BUNDLE_DEPTH,
            max_entries: MAX_SKILL_BUNDLE_WALK_ENTRIES,
            follow_symlinks: false,
            include_hidden: true,
            exclude_patterns: vec![".git".to_owned(), ".git/**".to_owned()],
            respect_gitignore_names: false,
        };
        let report = walk_confined(&confined, &walk_config)?;
        if report.truncated || report.limit_reason.is_some() {
            if report.limit_reason == Some(WalkLimitReason::MaxDepth) {
                return Err(SessionOpsError::LimitExceeded {
                    resource: "skill_bundle_depth",
                    observed: u64::try_from(MAX_SKILL_BUNDLE_DEPTH.saturating_add(1))
                        .unwrap_or(u64::MAX),
                    max: u64::try_from(MAX_SKILL_BUNDLE_DEPTH).unwrap_or(u64::MAX),
                });
            }
            return Err(SessionOpsError::LimitExceeded {
                resource: "skill_bundle_files",
                observed: u64::try_from(report.entries.len()).unwrap_or(u64::MAX),
                max: u64::try_from(MAX_SKILL_BUNDLE_FILES).unwrap_or(u64::MAX),
            });
        }

        let mut files = BTreeMap::new();
        let mut total_bytes: usize = 0;
        for entry in report.entries {
            if entry.file_type == EntryKind::Symlink {
                return Err(SessionOpsError::SecurityPolicy(format!(
                    "skill source directory contains forbidden symlink `{}`",
                    entry.rel_path
                )));
            }
            if entry.file_type == EntryKind::Other {
                return Err(SessionOpsError::SecurityPolicy(format!(
                    "skill source directory contains unsupported special file `{}`",
                    entry.rel_path
                )));
            }
            if entry.file_type != EntryKind::File {
                continue;
            }
            let read = confined.read_file_bounded(&entry.rel_path, MAX_SKILL_FILE_BYTES)?;
            if read.truncated {
                return Err(SessionOpsError::LimitExceeded {
                    resource: "skill_file_bytes",
                    observed: u64::try_from(MAX_SKILL_FILE_BYTES)
                        .unwrap_or(u64::MAX)
                        .saturating_add(1),
                    max: u64::try_from(MAX_SKILL_FILE_BYTES).unwrap_or(u64::MAX),
                });
            }
            total_bytes = total_bytes.checked_add(read.bytes.len()).ok_or(
                SessionOpsError::ArithmeticOverflow("skill_bundle_total_bytes"),
            )?;
            if total_bytes > MAX_SKILL_BUNDLE_TOTAL_BYTES {
                return Err(SessionOpsError::LimitExceeded {
                    resource: "skill_bundle_total_bytes",
                    observed: u64::try_from(total_bytes).unwrap_or(u64::MAX),
                    max: u64::try_from(MAX_SKILL_BUNDLE_TOTAL_BYTES).unwrap_or(u64::MAX),
                });
            }
            files.insert(entry.rel_path, read.bytes);
        }

        let bundle = SkillBundle {
            files,
            expected_digest: expected_digest.cloned(),
            source: SkillSource::Local,
        };
        self.install(&bundle, options)
    }

    /// List all installed skills sorted by name along with live integrity verification status.
    pub fn list(&self) -> Result<Vec<InstalledSkillSummary>, SessionOpsError> {
        let state = self.load_state()?;
        let mut summaries = Vec::with_capacity(state.skills.len());
        for record in state.skills.values() {
            let status = self.verify_record_integrity(record)?;
            summaries.push(InstalledSkillSummary {
                name: record.name.clone(),
                version: record.version.clone(),
                description: record.description.clone(),
                enabled: record.enabled,
                integrity_verified: matches!(status, SkillIntegrityStatus::Verified { .. }),
                has_scripts: record.has_scripts,
            });
        }
        Ok(summaries)
    }

    /// Inspect an installed skill, parsing its live `SKILL.md` and verifying its bundle digest.
    pub fn inspect(&self, name: &SkillName) -> Result<SkillInspection, SessionOpsError> {
        let state = self.load_state()?;
        let Some(record) = state.skills.get(name).cloned() else {
            return Err(SessionOpsError::NotFound(format!(
                "skill `{name}` is not installed"
            )));
        };
        let integrity_status = self.verify_record_integrity(&record)?;
        let Some(confined) = self.open_installed_skill_root(name)? else {
            return Err(SessionOpsError::NotFound(format!(
                "installed skill `{name}` files are missing from disk"
            )));
        };
        let read = confined.read_file_bounded(SKILL_ENTRYPOINT_FILENAME, MAX_SKILL_FILE_BYTES)?;
        if read.truncated {
            return Err(SessionOpsError::LimitExceeded {
                resource: "skill_file_bytes",
                observed: u64::try_from(MAX_SKILL_FILE_BYTES)
                    .unwrap_or(u64::MAX)
                    .saturating_add(1),
                max: u64::try_from(MAX_SKILL_FILE_BYTES).unwrap_or(u64::MAX),
            });
        }
        let text = std::str::from_utf8(&read.bytes).map_err(|err| {
            SessionOpsError::Parse(format!("{SKILL_ENTRYPOINT_FILENAME} is not UTF-8: {err}"))
        })?;
        let parsed = parse_skill_markdown(text)?;
        Ok(SkillInspection {
            record,
            frontmatter: parsed.frontmatter,
            body: parsed.body,
            integrity_status,
        })
    }

    /// Mark an installed skill as enabled (`oms skill enable <name>`).
    pub fn enable(&self, name: &SkillName) -> Result<InstalledSkillRecord, SessionOpsError> {
        self.set_enabled(name, true)
    }

    /// Mark an installed skill as disabled (`oms skill disable <name>`).
    pub fn disable(&self, name: &SkillName) -> Result<InstalledSkillRecord, SessionOpsError> {
        self.set_enabled(name, false)
    }

    /// Remove an installed skill bundle from the confined skills directory and update `registry.json`.
    pub fn remove(&self, name: &SkillName) -> Result<bool, SessionOpsError> {
        let mut state = self.load_state()?;
        let existed = state.skills.remove(name).is_some();
        let skill_dir = self.confined_skill_dir(name)?;
        if path_entry_exists_nofollow(&skill_dir)? {
            remove_confined_tree(&self.boundary, &skill_dir)?;
            // Prune now-empty `@scope` parent dir for scoped skills.
            if name.as_str().starts_with('@') {
                if let Some(scope_dir) = skill_dir.parent() {
                    if scope_dir != self.root_path {
                        drop(fs::remove_dir(scope_dir));
                    }
                }
            }
        }
        if existed {
            self.save_state(&state)?;
        }
        Ok(existed)
    }

    /// Verify live on-disk integrity of an installed skill against its recorded SHA-256 digest.
    pub fn verify_integrity(
        &self,
        name: &SkillName,
    ) -> Result<SkillIntegrityStatus, SessionOpsError> {
        let state = self.load_state()?;
        let Some(record) = state.skills.get(name) else {
            return Err(SessionOpsError::NotFound(format!(
                "skill `{name}` is not installed"
            )));
        };
        self.verify_record_integrity(record)
    }

    fn set_enabled(
        &self,
        name: &SkillName,
        enabled: bool,
    ) -> Result<InstalledSkillRecord, SessionOpsError> {
        let mut state = self.load_state()?;
        let Some(record) = state.skills.get_mut(name) else {
            return Err(SessionOpsError::NotFound(format!(
                "skill `{name}` is not installed"
            )));
        };
        record.enabled = enabled;
        let updated = record.clone();
        self.save_state(&state)?;
        Ok(updated)
    }

    fn verify_record_integrity(
        &self,
        record: &InstalledSkillRecord,
    ) -> Result<SkillIntegrityStatus, SessionOpsError> {
        let Some(confined) = self.open_installed_skill_root(&record.name)? else {
            return Ok(SkillIntegrityStatus::MissingFiles);
        };
        let walk_config = WalkConfig {
            max_depth: MAX_SKILL_BUNDLE_DEPTH,
            max_entries: MAX_SKILL_BUNDLE_WALK_ENTRIES,
            follow_symlinks: false,
            include_hidden: true,
            exclude_patterns: Vec::new(),
            respect_gitignore_names: false,
        };
        let report = walk_confined(&confined, &walk_config)?;
        if report.truncated || report.limit_reason.is_some() {
            return Err(SessionOpsError::SecurityPolicy(format!(
                "installed skill `{}` exceeded integrity walk bounds ({:?}); refusing to mark verified",
                record.name, report.limit_reason
            )));
        }
        let mut live_files = BTreeMap::new();
        let mut total_bytes: usize = 0;
        for entry in report.entries {
            if entry.file_type == EntryKind::Symlink {
                return Err(SessionOpsError::SecurityPolicy(format!(
                    "unexpected symlink `{}` inside installed skill `{}`",
                    entry.rel_path, record.name
                )));
            }
            if entry.file_type == EntryKind::Other {
                return Err(SessionOpsError::SecurityPolicy(format!(
                    "unexpected special file `{}` inside installed skill `{}`",
                    entry.rel_path, record.name
                )));
            }
            if entry.file_type != EntryKind::File {
                continue;
            }
            let read = confined.read_file_bounded(&entry.rel_path, MAX_SKILL_FILE_BYTES)?;
            if read.truncated {
                return Err(SessionOpsError::LimitExceeded {
                    resource: "skill_file_bytes",
                    observed: u64::try_from(MAX_SKILL_FILE_BYTES)
                        .unwrap_or(u64::MAX)
                        .saturating_add(1),
                    max: u64::try_from(MAX_SKILL_FILE_BYTES).unwrap_or(u64::MAX),
                });
            }
            total_bytes = total_bytes.checked_add(read.bytes.len()).ok_or(
                SessionOpsError::ArithmeticOverflow("skill_bundle_total_bytes"),
            )?;
            if total_bytes > MAX_SKILL_BUNDLE_TOTAL_BYTES {
                return Err(SessionOpsError::LimitExceeded {
                    resource: "skill_bundle_total_bytes",
                    observed: u64::try_from(total_bytes).unwrap_or(u64::MAX),
                    max: u64::try_from(MAX_SKILL_BUNDLE_TOTAL_BYTES).unwrap_or(u64::MAX),
                });
            }
            live_files.insert(entry.rel_path, read.bytes);
            if live_files.len() > MAX_SKILL_BUNDLE_FILES {
                return Err(SessionOpsError::SecurityPolicy(format!(
                    "installed skill `{}` contains more than {MAX_SKILL_BUNDLE_FILES} files",
                    record.name
                )));
            }
        }
        if !live_files.contains_key(SKILL_ENTRYPOINT_FILENAME) {
            return Ok(SkillIntegrityStatus::MissingFiles);
        }
        let actual = compute_skill_bundle_digest(&live_files);
        if actual == record.integrity {
            Ok(SkillIntegrityStatus::Verified { digest: actual })
        } else {
            Ok(SkillIntegrityStatus::Tampered {
                expected: record.integrity.clone(),
                actual,
            })
        }
    }

    fn open_installed_skill_root(
        &self,
        name: &SkillName,
    ) -> Result<Option<ConfinedRoot>, SessionOpsError> {
        let mut cursor = self.root_path.clone();
        for component in name.relative_storage_dir().split('/') {
            cursor.push(component);
            match fs::symlink_metadata(&cursor) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(SessionOpsError::SecurityPolicy(format!(
                            "installed skill `{name}` directory path contains forbidden symlink"
                        )));
                    }
                    if !meta.file_type().is_dir() {
                        return Err(SessionOpsError::SecurityPolicy(format!(
                            "installed skill `{name}` path is not a directory"
                        )));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(SessionOpsError::from(err)),
            }
        }

        let skill_dir = self.confined_skill_dir(name)?;
        match ConfinedRoot::open(&skill_dir) {
            Ok(confined) => Ok(Some(confined)),
            Err(FsSafeError::NotFound { .. }) => Ok(None),
            Err(FsSafeError::SymlinkBlocked { .. }) => Err(SessionOpsError::SecurityPolicy(
                format!("installed skill `{name}` directory is a forbidden symlink"),
            )),
            Err(FsSafeError::NotADirectory { .. }) => Err(SessionOpsError::SecurityPolicy(
                format!("installed skill `{name}` path is not a directory"),
            )),
            Err(other) => Err(SessionOpsError::from(other)),
        }
    }

    fn confined_skill_dir(&self, name: &SkillName) -> Result<PathBuf, SessionOpsError> {
        let contained = self
            .boundary
            .resolve(Path::new(name.relative_storage_dir()))?;
        Ok(contained.absolute)
    }

    fn registry_file_path(&self) -> Result<PathBuf, SessionOpsError> {
        let contained = self.boundary.resolve(Path::new(SKILL_REGISTRY_FILENAME))?;
        Ok(contained.absolute)
    }

    fn load_state(&self) -> Result<RegistryFileState, SessionOpsError> {
        let path = self.registry_file_path()?;
        if !path.exists() {
            return Ok(RegistryFileState::default());
        }
        let confined = ConfinedRoot::open(&self.root_path)?;
        let read = confined.read_file_bounded(SKILL_REGISTRY_FILENAME, 4 * 1024 * 1024)?;
        if read.truncated {
            return Err(SessionOpsError::LimitExceeded {
                resource: "skill_registry_bytes",
                observed: 4 * 1024 * 1024 + 1,
                max: 4 * 1024 * 1024,
            });
        }
        serde_json::from_slice(&read.bytes).map_err(|err| {
            SessionOpsError::Parse(format!("invalid {SKILL_REGISTRY_FILENAME}: {err}"))
        })
    }

    fn save_state(&self, state: &RegistryFileState) -> Result<(), SessionOpsError> {
        let path = self.registry_file_path()?;
        let serialized = serde_json::to_vec_pretty(state).map_err(|err| {
            SessionOpsError::Parse(format!(
                "failed to serialize {SKILL_REGISTRY_FILENAME}: {err}"
            ))
        })?;
        private::replace_file(&path, &serialized)?;
        Ok(())
    }
}

fn validate_bundle_bounds_and_paths(
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<(), SessionOpsError> {
    if files.len() > MAX_SKILL_BUNDLE_FILES {
        return Err(SessionOpsError::LimitExceeded {
            resource: "skill_bundle_files",
            observed: u64::try_from(files.len()).unwrap_or(u64::MAX),
            max: u64::try_from(MAX_SKILL_BUNDLE_FILES).unwrap_or(u64::MAX),
        });
    }
    let registry_key = name_key(SKILL_REGISTRY_FILENAME);
    let mut collision_tracker = CaseCollisionTracker::new();
    let mut total_bytes: usize = 0;
    for (rel_path, content) in files {
        let components = collision_tracker.insert_path(rel_path)?;
        if components.is_empty() {
            return Err(SessionOpsError::InvalidInput(
                "skill bundle contains empty relative path".to_owned(),
            ));
        }
        if components.len() > MAX_SKILL_BUNDLE_DEPTH {
            return Err(SessionOpsError::LimitExceeded {
                resource: "skill_bundle_depth",
                observed: u64::try_from(components.len()).unwrap_or(u64::MAX),
                max: u64::try_from(MAX_SKILL_BUNDLE_DEPTH).unwrap_or(u64::MAX),
            });
        }
        for comp in &components {
            if is_windows_reserved_stem(comp)
                || is_reserved_metadata_component(comp)
                || may_be_same_name(comp, SKILL_REGISTRY_FILENAME)
                || name_key(comp) == registry_key
            {
                return Err(SessionOpsError::SecurityPolicy(format!(
                    "skill bundle path `{rel_path}` contains reserved component `{comp}`"
                )));
            }
        }
        if content.len() > MAX_SKILL_FILE_BYTES {
            return Err(SessionOpsError::LimitExceeded {
                resource: "skill_file_bytes",
                observed: u64::try_from(content.len()).unwrap_or(u64::MAX),
                max: u64::try_from(MAX_SKILL_FILE_BYTES).unwrap_or(u64::MAX),
            });
        }
        total_bytes =
            total_bytes
                .checked_add(content.len())
                .ok_or(SessionOpsError::ArithmeticOverflow(
                    "skill_bundle_total_bytes",
                ))?;
        if total_bytes > MAX_SKILL_BUNDLE_TOTAL_BYTES {
            return Err(SessionOpsError::LimitExceeded {
                resource: "skill_bundle_total_bytes",
                observed: u64::try_from(total_bytes).unwrap_or(u64::MAX),
                max: u64::try_from(MAX_SKILL_BUNDLE_TOTAL_BYTES).unwrap_or(u64::MAX),
            });
        }
    }
    Ok(())
}

fn write_bundle_files(
    boundary: &WorkspaceBoundary,
    skill_dir: &Path,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<(), SessionOpsError> {
    for (rel_path, content) in files {
        let target = skill_dir.join(rel_path);
        let contained = boundary.resolve(&target)?;
        if let Some(parent) = contained.absolute.parent() {
            create_confined_dir_all(boundary, parent)?;
        }
        private::replace_file(&contained.absolute, content)?;
    }
    Ok(())
}

fn create_confined_dir_all(
    boundary: &WorkspaceBoundary,
    dir: &Path,
) -> Result<(), SessionOpsError> {
    let contained = boundary.resolve(dir)?;
    private::create_dir_all(&contained.absolute)?;
    Ok(())
}

fn remove_confined_tree(
    boundary: &WorkspaceBoundary,
    target: &Path,
) -> Result<(), SessionOpsError> {
    let contained = boundary.resolve(target)?;
    if contained.absolute == boundary.as_path() {
        return Err(SessionOpsError::SecurityPolicy(
            "refusing to delete the skills root directory itself".to_owned(),
        ));
    }
    let meta = fs::symlink_metadata(&contained.absolute)?;
    if meta.file_type().is_symlink() {
        return Err(SessionOpsError::SecurityPolicy(
            "refusing to remove symlinked skill directory".to_owned(),
        ));
    }
    if meta.file_type().is_dir() {
        fs::remove_dir_all(&contained.absolute)?;
    } else {
        fs::remove_file(&contained.absolute)?;
    }
    Ok(())
}

fn path_entry_exists_nofollow(path: &Path) -> Result<bool, SessionOpsError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(SessionOpsError::from(err)),
    }
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| i64::try_from(dur.as_millis()).unwrap_or(i64::MAX))
}
