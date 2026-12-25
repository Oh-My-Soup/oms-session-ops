//! Behavior tests for confined [`SkillRegistryManager`] CRUD, frontmatter validation,
//! script-install gates, SHA-256 tamper detection, and CLI parsing.

use std::{collections::BTreeMap, fs};

use oms_contracts::ContentDigest;
use oms_session_ops::{
    InstallSkillOptions, SKILL_ENTRYPOINT_FILENAME, SessionOpsError, SkillBundle, SkillCliAction,
    SkillIntegrityStatus, SkillName, SkillRegistryManager, SkillSource,
    compute_skill_bundle_digest, parse_skill_cli_args, parse_skill_markdown,
};
use tempfile::TempDir;

const SAMPLE_SKILL_MD: &str = r"---
name: rust-audit
description: Audits Rust crates for RFC-0002 safety and lint hygiene
version: 1.2.3
license: MIT
hide: false
allowed-tools: [read, grep, cargo]
tags:
  - rust
  - security
---

# Rust Audit Workflow

Inspect `#![forbid(unsafe_code)]`, checked math, and error redaction.
";

#[test]
fn skill_frontmatter_parser_validates_fields_and_rejects_malformed_documents() {
    let parsed = parse_skill_markdown(SAMPLE_SKILL_MD).expect("valid SKILL.md");
    assert_eq!(parsed.frontmatter.name.as_str(), "rust-audit");
    assert_eq!(parsed.frontmatter.version.to_string(), "1.2.3");
    assert_eq!(parsed.frontmatter.license.as_deref(), Some("MIT"));
    assert_eq!(
        parsed.frontmatter.allowed_tools,
        vec!["read", "grep", "cargo"]
    );
    assert_eq!(parsed.frontmatter.tags, vec!["rust", "security"]);
    assert!(parsed.body.contains("Rust Audit Workflow"));

    // Missing frontmatter fence rejected.
    assert!(parse_skill_markdown("# Just Markdown").is_err());

    // Missing required description rejected.
    let no_desc = "---\nname: minimal-skill\n---\nbody\n";
    assert!(parse_skill_markdown(no_desc).is_err());

    // Duplicate key rejected.
    let dup_key = "---\nname: dup-skill\ndescription: first\ndescription: second\n---\nbody\n";
    assert!(parse_skill_markdown(dup_key).is_err());

    // Path traversal or reserved Windows names rejected in SkillName.
    assert!(SkillName::new("../escape").is_err());
    assert!(SkillName::new("CON").is_err());
    assert!(SkillName::new("Uppercase").is_err());
    assert!(SkillName::new("@acme/audit-helper").is_ok());
}

#[test]
fn skill_registry_manager_supports_full_crud_lifecycle_and_tamper_detection() {
    let temp_dir = TempDir::new().expect("tempdir");
    let skills_root = temp_dir.path().join(".oms").join("skills");
    let manager = SkillRegistryManager::open(&skills_root).expect("open skill registry");

    let mut files = BTreeMap::new();
    files.insert(
        SKILL_ENTRYPOINT_FILENAME.to_owned(),
        SAMPLE_SKILL_MD.as_bytes().to_vec(),
    );
    files.insert(
        "references/checklist.md".to_owned(),
        b"- Check clippy\n- Check rustdoc\n".to_vec(),
    );
    let expected_digest = compute_skill_bundle_digest(&files);
    let bundle = SkillBundle {
        files,
        expected_digest: Some(expected_digest.clone()),
        source: SkillSource::VerifiedBundle {
            origin: "https://skills.ohmysoup.invalid/rust-audit".to_owned(),
        },
    };

    // Install verified bundle.
    let installed = manager
        .install(&bundle, &InstallSkillOptions::default())
        .expect("install skill");
    assert_eq!(installed.name.as_str(), "rust-audit");
    assert!(installed.enabled);
    assert_eq!(installed.integrity, expected_digest);

    // Duplicate install without overwrite fails closed.
    let dup_err = manager
        .install(&bundle, &InstallSkillOptions::default())
        .expect_err("duplicate install without overwrite must fail");
    assert!(matches!(dup_err, SessionOpsError::AlreadyExists(_)));

    // List reflects installed enabled verified skill.
    let listed = manager.list().expect("list skills");
    assert_eq!(listed.len(), 1);
    assert!(listed[0].enabled);
    assert!(listed[0].integrity_verified);

    // Inspect verifies integrity and parses live markdown.
    let skill_name = SkillName::new("rust-audit").expect("name");
    let inspected = manager.inspect(&skill_name).expect("inspect skill");
    assert!(matches!(
        inspected.integrity_status,
        SkillIntegrityStatus::Verified { .. }
    ));
    assert!(inspected.body.contains("Rust Audit Workflow"));

    // Disable and re-enable persist across reload.
    let disabled = manager.disable(&skill_name).expect("disable skill");
    assert!(!disabled.enabled);
    let enabled = manager.enable(&skill_name).expect("enable skill");
    assert!(enabled.enabled);

    // Post-install tampering on disk is caught by verify_integrity and inspect!
    let installed_ref_file = manager
        .root()
        .join("rust-audit")
        .join("references")
        .join("checklist.md");
    fs::write(&installed_ref_file, b"TAMPERED CONTENT").expect("tamper file");

    let tamper_status = manager
        .verify_integrity(&skill_name)
        .expect("verify integrity after tamper");
    assert!(matches!(
        tamper_status,
        SkillIntegrityStatus::Tampered { .. }
    ));
    assert!(!manager.list().expect("list after tamper")[0].integrity_verified);

    // Remove cleans up registry state and files.
    assert!(manager.remove(&skill_name).expect("remove skill"));
    assert!(
        !manager
            .remove(&skill_name)
            .expect("second remove returns false")
    );
    assert_eq!(manager.list().expect("list empty").len(), 0);
    assert!(!manager.root().join("rust-audit").exists());
}

#[test]
fn skill_registry_enforces_script_approval_digest_match_and_directory_confinement() {
    let temp_dir = TempDir::new().expect("tempdir");
    let skills_root = temp_dir.path().join("skills");
    let manager = SkillRegistryManager::open(&skills_root).expect("open registry");

    // 1. Bundle shipping scripts is refused unless `allow_scripts: true`.
    let mut script_files = BTreeMap::new();
    script_files.insert(
        SKILL_ENTRYPOINT_FILENAME.to_owned(),
        b"---\nname: @team/helper-scripts\ndescription: Skill with helper script\n---\nUse helper.\n"
            .to_vec(),
    );
    script_files.insert(
        "scripts/run.sh".to_owned(),
        b"#!/bin/sh\necho hi\n".to_vec(),
    );
    let script_bundle = SkillBundle {
        files: script_files,
        expected_digest: None,
        source: SkillSource::Local,
    };

    let script_err = manager
        .install(&script_bundle, &InstallSkillOptions::default())
        .expect_err("scripts without allow_scripts must fail closed");
    assert!(matches!(script_err, SessionOpsError::SecurityPolicy(_)));

    let allowed = manager
        .install(
            &script_bundle,
            &InstallSkillOptions {
                overwrite: false,
                allow_scripts: true,
            },
        )
        .expect("explicitly approved script skill installs");
    assert!(allowed.has_scripts);
    assert_eq!(allowed.name.as_str(), "@team/helper-scripts");
    assert!(
        manager
            .remove(&SkillName::new("@team/helper-scripts").unwrap())
            .expect("remove scoped skill")
    );
    assert!(!manager.root().join("@team").exists());

    // 2. Wrong expected digest fails closed before writing anything.
    let mut tampered_bundle = SkillBundle::from_markdown(SAMPLE_SKILL_MD);
    tampered_bundle.expected_digest = Some(ContentDigest::sha256_of(b"wrong-digest-bytes"));
    let digest_err = manager
        .install(&tampered_bundle, &InstallSkillOptions::default())
        .expect_err("mismatched expected digest must fail closed");
    assert!(matches!(digest_err, SessionOpsError::IntegrityMismatch(_)));
    assert!(!manager.root().join("rust-audit").exists());

    // 3. Path traversal in bundle keys is rejected by confined relative path validation.
    let mut traversal_files = BTreeMap::new();
    traversal_files.insert(
        SKILL_ENTRYPOINT_FILENAME.to_owned(),
        SAMPLE_SKILL_MD.as_bytes().to_vec(),
    );
    traversal_files.insert("../escape.txt".to_owned(), b"nope".to_vec());
    let traversal_bundle = SkillBundle {
        files: traversal_files,
        expected_digest: None,
        source: SkillSource::Local,
    };
    assert!(
        manager
            .install(&traversal_bundle, &InstallSkillOptions::default())
            .is_err()
    );

    // 4. Installing from a local directory works via ConfinedRoot and refuses symlinks.
    let src_dir = temp_dir.path().join("local-skill-src");
    fs::create_dir_all(&src_dir).expect("create src dir");
    fs::write(src_dir.join(SKILL_ENTRYPOINT_FILENAME), SAMPLE_SKILL_MD).expect("write SKILL.md");
    let from_dir = manager
        .install_from_dir(&src_dir, None, &InstallSkillOptions::default())
        .expect("install from local dir");
    assert_eq!(from_dir.name.as_str(), "rust-audit");

    #[cfg(unix)]
    {
        let sym_dir = temp_dir.path().join("symlink-skill-src");
        fs::create_dir_all(&sym_dir).expect("create sym dir");
        fs::write(sym_dir.join(SKILL_ENTRYPOINT_FILENAME), SAMPLE_SKILL_MD).expect("write");
        let outside_file = temp_dir.path().join("outside-secret.txt");
        fs::write(&outside_file, b"top secret").expect("write outside");
        std::os::unix::fs::symlink(&outside_file, sym_dir.join("leak.txt")).expect("symlink");
        let sym_err = manager
            .install_from_dir(
                &sym_dir,
                None,
                &InstallSkillOptions {
                    overwrite: true,
                    allow_scripts: false,
                },
            )
            .expect_err("symlink inside source skill dir must fail closed");
        assert!(matches!(sym_err, SessionOpsError::SecurityPolicy(_)));
    }
}

#[test]
fn skill_cli_parser_recognizes_all_crud_subcommands() {
    assert_eq!(
        parse_skill_cli_args(&["skill", "list"]).unwrap(),
        SkillCliAction::List
    );
    assert!(matches!(
        parse_skill_cli_args(&["skill", "inspect", "rust-audit"]).unwrap(),
        SkillCliAction::Inspect { name } if name.as_str() == "rust-audit"
    ));
    assert!(matches!(
        parse_skill_cli_args(&["skill", "enable", "rust-audit"]).unwrap(),
        SkillCliAction::Enable { name } if name.as_str() == "rust-audit"
    ));
    assert!(matches!(
        parse_skill_cli_args(&["skill", "disable", "rust-audit"]).unwrap(),
        SkillCliAction::Disable { name } if name.as_str() == "rust-audit"
    ));
    assert!(matches!(
        parse_skill_cli_args(&["skill", "remove", "rust-audit"]).unwrap(),
        SkillCliAction::Remove { name } if name.as_str() == "rust-audit"
    ));
    assert!(matches!(
        parse_skill_cli_args(&["skill", "install", "./my-skill", "--allow-scripts", "--overwrite"]).unwrap(),
        SkillCliAction::Install { options, .. } if options.allow_scripts && options.overwrite
    ));
}
