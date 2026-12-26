//! Package-manager ownership detection for `oms update` (`brew`, `mise`, `nix`, `bun`, `npm`, or
//! standalone binary replacement).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Default Homebrew tap formula name for OMS.
pub const DEFAULT_HOMEBREW_FORMULA: &str = "Oh-My-Soup/tap/oms";
/// Default `mise` tool identifier for OMS.
pub const DEFAULT_MISE_TOOL: &str = "github:Oh-My-Soup/oms-next";
/// Default Nix store root prefix.
pub const DEFAULT_NIX_STORE_DIR: &str = "/nix/store";

/// Detected package manager or installation method owning the running `oms` executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InstallOwnership {
    /// Installed via Homebrew (`brew upgrade`).
    Homebrew {
        /// Formula name to upgrade.
        formula: String,
    },
    /// Installed via `mise` (`mise upgrade`).
    Mise {
        /// Tool spec to upgrade.
        tool: String,
    },
    /// Installed inside an immutable Nix store (`/nix/store/...`).
    NixStore,
    /// Installed globally via Bun (`bun install -g`).
    BunGlobal,
    /// Installed globally via npm (`npm install -g`).
    NpmGlobal,
    /// Standalone release binary eligible for SHA-256 verified atomic self-replacement.
    StandaloneBinary {
        /// Concrete target executable path to replace atomically.
        binary_path: PathBuf,
    },
}

/// Concrete command or manual instruction to delegate updates to an owning package manager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegatedUpdateCommand {
    /// Manager display name (`brew`, `mise`, `nix`, `bun`, `npm`).
    pub manager: String,
    /// Executable program to invoke, if automatic delegation is supported.
    pub program: Option<String>,
    /// Arguments passed to `program`.
    pub args: Vec<String>,
    /// Human-readable guidance displayed to the user.
    pub guidance: String,
}

/// Deterministic probe inputs describing the current executable location and package-manager roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnershipProbeContext {
    /// Active executable path resolved via `PATH` or `current_exe`.
    pub executable_path: PathBuf,
    /// Optional canonicalized path after resolving symlinks.
    pub canonical_executable_path: Option<PathBuf>,
    /// Optional first-hop symlink target if `executable_path` is a symlink.
    pub symlink_target: Option<PathBuf>,
    /// Whether `executable_path` is a regular file (not a symlink).
    pub is_regular_file: bool,
    /// Optional Homebrew installation prefix (e.g. `/opt/homebrew` or `/home/linuxbrew/.linuxbrew`).
    pub homebrew_prefix: Option<PathBuf>,
    /// Homebrew formula name to delegate to when owned by Homebrew.
    pub homebrew_formula: String,
    /// Optional `mise` binary install directories.
    pub mise_bin_dirs: Vec<PathBuf>,
    /// Optional `mise` data directory (checked for `<data>/shims`).
    pub mise_data_dir: Option<PathBuf>,
    /// `mise` tool spec to delegate to.
    pub mise_tool: String,
    /// Nix store directory prefix (default `/nix/store`).
    pub nix_store_dir: PathBuf,
    /// Optional Bun global bin directory.
    pub bun_bin_dir: Option<PathBuf>,
    /// Optional Bun global `node_modules` directory.
    pub bun_node_modules_dir: Option<PathBuf>,
    /// Whether a Windows `.bunx` shim marker sits beside `executable_path`.
    pub has_bun_shim_marker: bool,
    /// Optional npm global bin directory.
    pub npm_bin_dir: Option<PathBuf>,
    /// Optional npm global `node_modules` directory.
    pub npm_node_modules_dir: Option<PathBuf>,
    /// Whether `bun`/`npm` delegation is allowed for the target release.
    pub allow_js_package_managers: bool,
}

impl OwnershipProbeContext {
    /// Construct a minimal probe context for a standalone executable path.
    pub fn standalone(executable_path: impl Into<PathBuf>) -> Self {
        Self {
            executable_path: executable_path.into(),
            canonical_executable_path: None,
            symlink_target: None,
            is_regular_file: true,
            homebrew_prefix: None,
            homebrew_formula: DEFAULT_HOMEBREW_FORMULA.to_owned(),
            mise_bin_dirs: Vec::new(),
            mise_data_dir: None,
            mise_tool: DEFAULT_MISE_TOOL.to_owned(),
            nix_store_dir: PathBuf::from(DEFAULT_NIX_STORE_DIR),
            bun_bin_dir: None,
            bun_node_modules_dir: None,
            has_bun_shim_marker: false,
            npm_bin_dir: None,
            npm_node_modules_dir: None,
            allow_js_package_managers: true,
        }
    }
}

/// Determine which package manager (if any) owns the executable described by `context`.
pub fn detect_install_ownership(context: &OwnershipProbeContext) -> InstallOwnership {
    if path_matches_dir(context, &context.nix_store_dir) {
        return InstallOwnership::NixStore;
    }

    if let Some(ref brew_prefix) = context.homebrew_prefix {
        let brew_bin = brew_prefix.join("bin");
        let brew_cellar = brew_prefix.join("Cellar");
        if path_matches_dir(context, &brew_bin) || path_matches_dir(context, &brew_cellar) {
            return InstallOwnership::Homebrew {
                formula: context.homebrew_formula.clone(),
            };
        }
    }

    for mise_dir in &context.mise_bin_dirs {
        if path_matches_dir(context, mise_dir) {
            return InstallOwnership::Mise {
                tool: context.mise_tool.clone(),
            };
        }
    }
    if let Some(ref mise_data) = context.mise_data_dir {
        let shims = mise_data.join("shims");
        let installs = mise_data.join("installs");
        if path_matches_dir(context, &shims) || path_matches_dir(context, &installs) {
            return InstallOwnership::Mise {
                tool: context.mise_tool.clone(),
            };
        }
    }

    let is_windows_script = has_windows_script_extension(&context.executable_path);
    let is_standalone_regular =
        context.is_regular_file && !is_windows_script && !context.has_bun_shim_marker;

    if context.allow_js_package_managers {
        if let Some(ref bun_bin) = context.bun_bin_dir {
            if path_matches_dir(context, bun_bin)
                && !is_standalone_regular
                && symlink_owned_by_modules(context, context.bun_node_modules_dir.as_deref())
            {
                return InstallOwnership::BunGlobal;
            }
        }
        if let Some(ref npm_bin) = context.npm_bin_dir {
            if path_matches_dir(context, npm_bin)
                && !is_standalone_regular
                && symlink_owned_by_modules(context, context.npm_node_modules_dir.as_deref())
            {
                return InstallOwnership::NpmGlobal;
            }
        }
        if is_windows_script {
            return InstallOwnership::NpmGlobal;
        }
    }

    InstallOwnership::StandaloneBinary {
        binary_path: context.executable_path.clone(),
    }
}

/// Produce a clean package-manager delegation plan when `ownership` is not a standalone binary.
pub fn delegation_plan(ownership: &InstallOwnership) -> Option<DelegatedUpdateCommand> {
    match ownership {
        InstallOwnership::Homebrew { formula } => Some(DelegatedUpdateCommand {
            manager: "brew".to_owned(),
            program: Some("brew".to_owned()),
            args: vec!["upgrade".to_owned(), formula.clone()],
            guidance: format!(
                "OMS is managed by Homebrew; upgrade with: brew upgrade {formula}"
            ),
        }),
        InstallOwnership::Mise { tool } => Some(DelegatedUpdateCommand {
            manager: "mise".to_owned(),
            program: Some("mise".to_owned()),
            args: vec!["upgrade".to_owned(), tool.clone()],
            guidance: format!("OMS is managed by mise; upgrade with: mise upgrade {tool}"),
        }),
        InstallOwnership::NixStore => Some(DelegatedUpdateCommand {
            manager: "nix".to_owned(),
            program: None,
            args: Vec::new(),
            guidance: "OMS is installed in the immutable Nix store; update it through your Nix flake or `nix profile upgrade`."
                .to_owned(),
        }),
        InstallOwnership::BunGlobal => Some(DelegatedUpdateCommand {
            manager: "bun".to_owned(),
            program: Some("bun".to_owned()),
            args: vec!["update".to_owned(), "-g".to_owned(), "@oh-my-soup/oms".to_owned()],
            guidance: "OMS is managed by Bun; upgrade with: bun update -g @oh-my-soup/oms"
                .to_owned(),
        }),
        InstallOwnership::NpmGlobal => Some(DelegatedUpdateCommand {
            manager: "npm".to_owned(),
            program: Some("npm".to_owned()),
            args: vec![
                "install".to_owned(),
                "-g".to_owned(),
                "@oh-my-soup/oms@latest".to_owned(),
            ],
            guidance: "OMS is managed by npm; upgrade with: npm install -g @oh-my-soup/oms@latest"
                .to_owned(),
        }),
        InstallOwnership::StandaloneBinary { .. } => None,
    }
}

fn path_matches_dir(context: &OwnershipProbeContext, dir: &Path) -> bool {
    if is_path_within(&context.executable_path, dir) {
        return true;
    }
    if let Some(ref canonical) = context.canonical_executable_path {
        if is_path_within(canonical, dir) {
            return true;
        }
    }
    if let Some(ref target) = context.symlink_target {
        let resolved = resolve_symlink_target(&context.executable_path, target);
        if is_path_within(&resolved, dir) {
            return true;
        }
    }
    false
}

fn symlink_owned_by_modules(context: &OwnershipProbeContext, modules_dir: Option<&Path>) -> bool {
    match context.symlink_target.as_deref() {
        None => true,
        Some(target) => {
            let Some(dir) = modules_dir else {
                return false;
            };
            let resolved = resolve_symlink_target(&context.executable_path, target);
            is_path_within(&resolved, dir)
                || context
                    .canonical_executable_path
                    .as_deref()
                    .is_some_and(|canon| is_path_within(canon, dir))
        }
    }
}

fn resolve_symlink_target(executable_path: &Path, target: &Path) -> PathBuf {
    let parsed_target = normalize_path_with_root(target);
    if !matches!(parsed_target.root, PathRoot::Relative) {
        return target.to_path_buf();
    }
    if let Some(parent) = executable_path.parent() {
        if !parent.as_os_str().is_empty() {
            return parent.join(target);
        }
    }
    target.to_path_buf()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathRoot {
    UnixAbsolute,
    WindowsDrive(char),
    WindowsUnc { server: String, share: String },
    Relative,
}

#[derive(Debug, Clone)]
struct NormalizedPath {
    root: PathRoot,
    components: Vec<String>,
}

fn is_path_within(candidate: &Path, root: &Path) -> bool {
    let cand_norm = normalize_path_with_root(candidate);
    let root_norm = normalize_path_with_root(root);
    if cand_norm.root != root_norm.root {
        return false;
    }
    if root_norm.components.is_empty() || cand_norm.components.len() < root_norm.components.len() {
        return false;
    }
    let case_insensitive = cfg!(windows)
        || matches!(
            root_norm.root,
            PathRoot::WindowsDrive(_) | PathRoot::WindowsUnc { .. }
        );
    root_norm
        .components
        .iter()
        .zip(cand_norm.components.iter())
        .all(|(lhs, rhs)| {
            if case_insensitive {
                lhs.eq_ignore_ascii_case(rhs)
            } else {
                lhs == rhs
            }
        })
}

fn normalize_path_with_root(path: &Path) -> NormalizedPath {
    let raw = path.to_string_lossy().replace('\\', "/");
    let stripped = if let Some(unc_tail) = raw.strip_prefix("//?/UNC/") {
        format!("//{unc_tail}")
    } else if let Some(drive_tail) = raw.strip_prefix("//?/") {
        drive_tail.to_owned()
    } else {
        raw
    };

    let (root, remainder) = if let Some(unc_rest) = stripped.strip_prefix("//") {
        let mut iter = unc_rest.splitn(3, '/');
        let server = iter.next().unwrap_or_default();
        let share = iter.next().unwrap_or_default();
        let tail = iter.next().unwrap_or_default();
        if !server.is_empty() && !share.is_empty() {
            (
                PathRoot::WindowsUnc {
                    server: server.to_ascii_lowercase(),
                    share: share.to_ascii_lowercase(),
                },
                tail,
            )
        } else {
            (PathRoot::UnixAbsolute, unc_rest)
        }
    } else if let Some((drive, tail)) = split_windows_drive_root(&stripped) {
        (PathRoot::WindowsDrive(drive), tail)
    } else if let Some(after_slash) = stripped.strip_prefix('/') {
        (PathRoot::UnixAbsolute, after_slash)
    } else {
        (PathRoot::Relative, stripped.as_str())
    };

    let is_relative = matches!(root, PathRoot::Relative);
    let mut components: Vec<String> = Vec::new();
    for segment in remainder.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            if is_relative
                && (components.is_empty() || components.last().map(String::as_str) == Some(".."))
            {
                components.push("..".to_owned());
            } else {
                components.pop();
            }
            continue;
        }
        components.push(segment.to_owned());
    }

    NormalizedPath { root, components }
}

fn split_windows_drive_root(text: &str) -> Option<(char, &str)> {
    let bytes = text.as_bytes();
    if bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && (bytes.len() == 2 || bytes.get(2) == Some(&b'/'))
    {
        let drive = char::from(*bytes.first()?).to_ascii_uppercase();
        let rest = text.get(2..).unwrap_or_default();
        return Some((drive, rest));
    }
    None
}

fn has_windows_script_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            let lower = ext.to_ascii_lowercase();
            matches!(lower.as_str(), "cmd" | "bat" | "ps1")
        })
}
