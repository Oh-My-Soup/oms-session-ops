//! Confined filesystem storage helpers for [`crate::skills`] (`CS-27`, `CS-34`, `CS-37`, `R13`).
//!
//! Enforces strict no-symlink component traversal beneath the skills root for every read, write,
//! directory creation, and removal so internal symlinks (for example a symlinked `@scope`
//! directory pointing to a sibling skill) can never redirect mutations across skills.

use std::{
    collections::BTreeMap,
    fs,
    io::ErrorKind,
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use oms_platform_fs_safe::{
    CaseCollisionTracker, WorkspaceBoundary, is_reserved_metadata_component,
    names::{may_be_same_name, name_key},
};
use oms_platform_user::private;

use crate::{
    error::SessionOpsError,
    skills::{
        MAX_SKILL_BUNDLE_DEPTH, MAX_SKILL_BUNDLE_FILES, MAX_SKILL_BUNDLE_TOTAL_BYTES,
        MAX_SKILL_FILE_BYTES, SKILL_REGISTRY_FILENAME,
    },
    types::is_windows_reserved_stem,
};

pub(super) fn validate_bundle_bounds_and_paths(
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

/// Verify that every existing component of `relative_slash_path` beneath `root_path` is NOT a
/// symlink (and that every existing intermediate directory, plus the leaf when `leaf_must_be_dir`
/// is `true`, is a real directory).
///
/// Stops inspecting the filesystem once a not-yet-created suffix component is encountered, while
/// still rejecting `.` or `..` traversal components across the entire relative path.
pub(super) fn reject_symlink_components_under_root(
    root_path: &Path,
    relative_slash_path: &str,
    leaf_must_be_dir: bool,
    context_label: &str,
) -> Result<PathBuf, SessionOpsError> {
    let components: Vec<&str> = relative_slash_path
        .split('/')
        .filter(|seg| !seg.is_empty())
        .collect();
    if components.is_empty() {
        return Err(SessionOpsError::SecurityPolicy(format!(
            "refusing to {context_label} at skills root directory itself"
        )));
    }
    let last_idx = components.len().saturating_sub(1);
    let mut cursor = root_path.to_path_buf();
    for (idx, component) in components.iter().enumerate() {
        if *component == "." || *component == ".." {
            return Err(SessionOpsError::SecurityPolicy(format!(
                "refusing to {context_label} with traversal component `{component}`"
            )));
        }
        cursor.push(component);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SessionOpsError::SecurityPolicy(format!(
                        "refusing to {context_label}: path component `{component}` is a forbidden symlink"
                    )));
                }
                let is_leaf = idx == last_idx;
                if (!is_leaf || leaf_must_be_dir) && !meta.file_type().is_dir() {
                    return Err(SessionOpsError::SecurityPolicy(format!(
                        "refusing to {context_label}: path component `{component}` is not a directory"
                    )));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                for remaining in components.get(idx.saturating_add(1)..).unwrap_or(&[]) {
                    if *remaining == "." || *remaining == ".." {
                        return Err(SessionOpsError::SecurityPolicy(format!(
                            "refusing to {context_label} with traversal component `{remaining}`"
                        )));
                    }
                    cursor.push(remaining);
                }
                return Ok(cursor);
            }
            Err(err) => return Err(SessionOpsError::from(err)),
        }
    }
    Ok(cursor)
}

/// Verify that every existing component of `target` beneath `boundary` is not a symlink before
/// calling `WorkspaceBoundary::resolve` or mutating the filesystem.
pub(super) fn reject_symlink_components_for_path(
    boundary: &WorkspaceBoundary,
    target: &Path,
    leaf_must_be_dir: bool,
    context_label: &str,
) -> Result<PathBuf, SessionOpsError> {
    let relative = boundary.relative_without_io(target)?;
    let mut segments = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(seg) => {
                let text = seg.to_str().ok_or_else(|| {
                    SessionOpsError::SecurityPolicy(format!(
                        "refusing to {context_label} with non-UTF-8 path component"
                    ))
                })?;
                segments.push(text);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SessionOpsError::SecurityPolicy(format!(
                    "refusing to {context_label} outside confined skills root"
                )));
            }
        }
    }
    if segments.is_empty() {
        return Err(SessionOpsError::SecurityPolicy(format!(
            "refusing to {context_label} at skills root directory itself"
        )));
    }
    let slash_path = segments.join("/");
    reject_symlink_components_under_root(
        boundary.as_path(),
        &slash_path,
        leaf_must_be_dir,
        context_label,
    )
}

pub(super) fn write_bundle_files(
    boundary: &WorkspaceBoundary,
    skill_dir: &Path,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<(), SessionOpsError> {
    reject_symlink_components_for_path(boundary, skill_dir, true, "write skill bundle")?;
    for (rel_path, content) in files {
        let target = skill_dir.join(rel_path);
        reject_symlink_components_for_path(boundary, &target, false, "write skill bundle file")?;
        let contained = boundary.resolve(&target)?;
        if let Some(parent) = contained.absolute.parent() {
            create_confined_dir_all(boundary, parent)?;
        }
        private::replace_file(&contained.absolute, content).map_err(|err| {
            if fs::symlink_metadata(&contained.absolute)
                .is_ok_and(|meta| meta.file_type().is_symlink())
                || err.to_string().contains("is a symlink")
            {
                SessionOpsError::SecurityPolicy(format!(
                    "refusing to write skill bundle file `{rel_path}` through a symlink"
                ))
            } else {
                SessionOpsError::from(err)
            }
        })?;
    }
    Ok(())
}

pub(super) fn create_confined_dir_all(
    boundary: &WorkspaceBoundary,
    dir: &Path,
) -> Result<(), SessionOpsError> {
    let relative = boundary.relative_without_io(dir)?;
    let mut cursor = boundary.as_path().to_path_buf();
    for component in relative.components() {
        match component {
            Component::Normal(seg) => {
                cursor.push(seg);
                match fs::symlink_metadata(&cursor) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(SessionOpsError::SecurityPolicy(
                                "refusing to create directory through a forbidden symlink"
                                    .to_owned(),
                            ));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(SessionOpsError::SecurityPolicy(
                                "refusing to create directory through a non-directory path"
                                    .to_owned(),
                            ));
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        private::create_dir_all(&cursor)?;
                        let created_meta = fs::symlink_metadata(&cursor)?;
                        if created_meta.file_type().is_symlink()
                            || !created_meta.file_type().is_dir()
                        {
                            return Err(SessionOpsError::SecurityPolicy(
                                "refusing to use non-directory or symlinked skill directory"
                                    .to_owned(),
                            ));
                        }
                    }
                    Err(err) => return Err(SessionOpsError::from(err)),
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SessionOpsError::SecurityPolicy(
                    "refusing to create directory outside confined skills root".to_owned(),
                ));
            }
        }
    }
    let _contained = boundary.resolve(dir)?;
    Ok(())
}

pub(super) fn remove_confined_tree(
    boundary: &WorkspaceBoundary,
    target: &Path,
) -> Result<(), SessionOpsError> {
    reject_symlink_components_for_path(boundary, target, false, "remove skill directory")?;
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

pub(super) fn path_entry_exists_nofollow(path: &Path) -> Result<bool, SessionOpsError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(SessionOpsError::from(err)),
    }
}

pub(super) fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| i64::try_from(dur.as_millis()).unwrap_or(i64::MAX))
}
