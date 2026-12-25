//! Bounded `SKILL.md` frontmatter parser, validator, and canonical bundle integrity digest
//! (`CS-34`, `CS-37`).

use std::collections::{BTreeMap, HashSet};

use oms_contracts::ContentDigest;
use semver::Version;
use serde::{Deserialize, Serialize};

use crate::{error::SessionOpsError, types::SkillName};

/// Maximum byte size permitted for the frontmatter section of a `SKILL.md` document (`CS-37`).
pub const MAX_FRONTMATTER_BYTES: usize = 32 * 1024;
/// Maximum byte length permitted for a skill description (`CS-37`).
pub const MAX_SKILL_DESCRIPTION_BYTES: usize = 1_024;
/// Maximum number of tags or allowed tools declared in frontmatter (`CS-37`).
pub const MAX_FRONTMATTER_LIST_ITEMS: usize = 64;

/// Validated metadata extracted from a `SKILL.md` YAML-style frontmatter header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillFrontmatter {
    /// Canonical validated skill name (`my-skill` or `@scope/my-skill`).
    pub name: SkillName,
    /// Non-empty human-readable description.
    pub description: String,
    /// Semantic version (defaults to `0.1.0` if omitted).
    pub version: Version,
    /// Optional SPDX license string.
    pub license: Option<String>,
    /// Whether this skill is hidden from model system prompt listings.
    pub hide: bool,
    /// Whether automatic model invocation is disabled (manual `/skill:<name>` only).
    pub disable_model_invocation: bool,
    /// Optional allowlist of tool names requested by the skill.
    pub allowed_tools: Vec<String>,
    /// Optional discovery tags.
    pub tags: Vec<String>,
}

/// Parsed `SKILL.md` containing validated [`SkillFrontmatter`] and Markdown body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSkillDocument {
    /// Validated frontmatter metadata.
    pub frontmatter: SkillFrontmatter,
    /// Markdown body following the closing `---` fence.
    pub body: String,
}

/// Parse and strictly validate a `SKILL.md` document with YAML-style `---` frontmatter.
pub fn parse_skill_markdown(raw: &str) -> Result<ParsedSkillDocument, SessionOpsError> {
    let normalized = raw.replace("\r\n", "\n");
    let after_open = normalized.strip_prefix("---\n").ok_or_else(|| {
        SessionOpsError::Parse(
            "SKILL.md must begin with a YAML frontmatter fence (`---`)".to_owned(),
        )
    })?;

    let (frontmatter_text, body_text) = split_frontmatter_fence(after_open).ok_or_else(|| {
        SessionOpsError::Parse("SKILL.md frontmatter is missing closing `---` fence".to_owned())
    })?;

    if frontmatter_text.len() > MAX_FRONTMATTER_BYTES {
        return Err(SessionOpsError::LimitExceeded {
            resource: "skill_frontmatter_bytes",
            observed: u64::try_from(frontmatter_text.len()).unwrap_or(u64::MAX),
            max: u64::try_from(MAX_FRONTMATTER_BYTES).unwrap_or(u64::MAX),
        });
    }

    let mut scalars: BTreeMap<String, String> = BTreeMap::new();
    let mut lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut current_list_key: Option<String> = None;

    for (line_idx, raw_line) in frontmatter_text.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(item_raw) = trimmed.strip_prefix("- ") {
            let Some(ref list_key) = current_list_key else {
                return Err(SessionOpsError::Parse(format!(
                    "unexpected list item on frontmatter line {}",
                    line_idx.saturating_add(2)
                )));
            };
            let entry = lists.entry(list_key.clone()).or_default();
            if entry.len() >= MAX_FRONTMATTER_LIST_ITEMS {
                return Err(SessionOpsError::LimitExceeded {
                    resource: "skill_frontmatter_list_items",
                    observed: u64::try_from(entry.len().saturating_add(1)).unwrap_or(u64::MAX),
                    max: u64::try_from(MAX_FRONTMATTER_LIST_ITEMS).unwrap_or(u64::MAX),
                });
            }
            entry.push(unquote_yaml_scalar(item_raw.trim())?);
            continue;
        }
        current_list_key = None;

        let Some((key_raw, val_raw)) = trimmed.split_once(':') else {
            return Err(SessionOpsError::Parse(format!(
                "malformed frontmatter entry on line {}",
                line_idx.saturating_add(2)
            )));
        };
        let key = key_raw.trim().to_ascii_lowercase();
        if key.is_empty()
            || !key.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
            })
        {
            return Err(SessionOpsError::Parse(format!(
                "invalid frontmatter key `{key}`"
            )));
        }
        if !seen_keys.insert(key.clone()) {
            return Err(SessionOpsError::Parse(format!(
                "duplicate frontmatter key `{key}`"
            )));
        }

        let val_trimmed = val_raw.trim();
        if val_trimmed.is_empty() {
            current_list_key = Some(key.clone());
            lists.entry(key).or_default();
        } else if val_trimmed.starts_with('[') && val_trimmed.ends_with(']') {
            let parsed_list = parse_inline_list(val_trimmed)?;
            lists.insert(key, parsed_list);
        } else {
            scalars.insert(key, unquote_yaml_scalar(val_trimmed)?);
        }
    }

    let raw_name = scalars.get("name").ok_or_else(|| {
        SessionOpsError::Parse("SKILL.md frontmatter requires a `name` field".to_owned())
    })?;
    let name = SkillName::new(raw_name.clone())?;

    let description = scalars
        .get("description")
        .map(|val| val.trim().to_owned())
        .filter(|val| !val.is_empty())
        .ok_or_else(|| {
            SessionOpsError::Parse(
                "SKILL.md frontmatter requires a non-empty `description`".to_owned(),
            )
        })?;
    if description.len() > MAX_SKILL_DESCRIPTION_BYTES {
        return Err(SessionOpsError::LimitExceeded {
            resource: "skill_description_bytes",
            observed: u64::try_from(description.len()).unwrap_or(u64::MAX),
            max: u64::try_from(MAX_SKILL_DESCRIPTION_BYTES).unwrap_or(u64::MAX),
        });
    }
    if description.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(SessionOpsError::Parse(
            "SKILL.md description must not contain control characters".to_owned(),
        ));
    }

    let version = match scalars.get("version") {
        Some(ver_str) => Version::parse(ver_str).map_err(|err| {
            SessionOpsError::Parse(format!("invalid SKILL.md version `{ver_str}`: {err}"))
        })?,
        None => Version::new(0, 1, 0),
    };

    let license = scalars
        .get("license")
        .cloned()
        .filter(|val| !val.is_empty());
    let hide = parse_optional_bool(scalars.get("hide"), "hide")?;
    let disable_model_invocation = parse_optional_bool(
        scalars
            .get("disable-model-invocation")
            .or_else(|| scalars.get("disable_model_invocation")),
        "disable-model-invocation",
    )?;
    let allowed_tools = lists
        .remove("allowed-tools")
        .or_else(|| lists.remove("allowed_tools"))
        .unwrap_or_default();
    let tags = lists.remove("tags").unwrap_or_default();

    Ok(ParsedSkillDocument {
        frontmatter: SkillFrontmatter {
            name,
            description,
            version,
            license,
            hide,
            disable_model_invocation,
            allowed_tools,
            tags,
        },
        body: body_text.trim_start_matches('\n').to_owned(),
    })
}

/// Compute a canonical deterministic SHA-256 integrity digest across every file in a skill bundle.
///
/// The digest commits to sorted relative paths, path lengths, file lengths, and per-file SHA-256
/// hashes so renaming, adding, removing, or modifying any single byte changes the digest.
pub fn compute_skill_bundle_digest(files: &BTreeMap<String, Vec<u8>>) -> ContentDigest {
    let mut canonical = Vec::new();
    canonical.extend_from_slice(b"oms-skill-bundle-v1\0");
    let count_u64 = u64::try_from(files.len()).unwrap_or(u64::MAX);
    canonical.extend_from_slice(&count_u64.to_le_bytes());

    for (rel_path, content) in files {
        let path_len = u64::try_from(rel_path.len()).unwrap_or(u64::MAX);
        let content_len = u64::try_from(content.len()).unwrap_or(u64::MAX);
        let file_digest = ContentDigest::sha256_of(content);
        canonical.extend_from_slice(&path_len.to_le_bytes());
        canonical.extend_from_slice(rel_path.as_bytes());
        canonical.extend_from_slice(&content_len.to_le_bytes());
        canonical.extend_from_slice(file_digest.as_hex().as_bytes());
    }

    ContentDigest::sha256_of(&canonical)
}

fn split_frontmatter_fence(after_open: &str) -> Option<(&str, &str)> {
    let mut offset: usize = 0;
    for line in after_open.split_inclusive('\n') {
        let trimmed = line.trim_end_matches('\n').trim();
        if trimmed == "---" {
            let (front, rest) = after_open.split_at_checked(offset)?;
            let body = rest
                .split_at_checked(line.len())
                .map_or("", |(_, tail)| tail);
            return Some((front, body));
        }
        offset = offset.checked_add(line.len())?;
    }
    None
}

fn parse_inline_list(raw: &str) -> Result<Vec<String>, SessionOpsError> {
    let inner = raw
        .strip_prefix('[')
        .and_then(|val| val.strip_suffix(']'))
        .ok_or_else(|| SessionOpsError::Parse("malformed inline list in frontmatter".to_owned()))?
        .trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    for piece in inner.split(',') {
        let cleaned = piece.trim();
        if cleaned.is_empty() {
            continue;
        }
        if items.len() >= MAX_FRONTMATTER_LIST_ITEMS {
            return Err(SessionOpsError::LimitExceeded {
                resource: "skill_frontmatter_list_items",
                observed: u64::try_from(items.len().saturating_add(1)).unwrap_or(u64::MAX),
                max: u64::try_from(MAX_FRONTMATTER_LIST_ITEMS).unwrap_or(u64::MAX),
            });
        }
        items.push(unquote_yaml_scalar(cleaned)?);
    }
    Ok(items)
}

fn unquote_yaml_scalar(raw: &str) -> Result<String, SessionOpsError> {
    if raw.starts_with('"') {
        return serde_json::from_str::<String>(raw).map_err(|err| {
            SessionOpsError::Parse(format!("invalid double-quoted frontmatter value: {err}"))
        });
    }
    if let Some(inner) = raw
        .strip_prefix('\'')
        .and_then(|val| val.strip_suffix('\''))
    {
        return Ok(inner.replace("''", "'"));
    }
    Ok(raw.to_owned())
}

fn parse_optional_bool(value: Option<&String>, field: &str) -> Result<bool, SessionOpsError> {
    let Some(raw) = value else {
        return Ok(false);
    };
    match raw.to_ascii_lowercase().as_str() {
        "true" | "yes" => Ok(true),
        "false" | "no" => Ok(false),
        _ => Err(SessionOpsError::Parse(format!(
            "frontmatter `{field}` must be a boolean (`true` or `false`), got `{raw}`"
        ))),
    }
}
