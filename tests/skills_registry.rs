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

#[test]
fn skill_registry_rejects_depth_overflow_and_fails_closed_on_planted_deep_or_crowded_trees() {
    let temp_dir = TempDir::new().expect("tempdir");
    let skills_root = temp_dir.path().join("skills");
    let manager = SkillRegistryManager::open(&skills_root).expect("open registry");

    // 1. Depth-9 bundle is rejected upfront by install() instead of being accepted and marked Tampered.
    let mut too_deep_files = BTreeMap::new();
    too_deep_files.insert(
        SKILL_ENTRYPOINT_FILENAME.to_owned(),
        SAMPLE_SKILL_MD.as_bytes().to_vec(),
    );
    too_deep_files.insert(
        "d1/d2/d3/d4/d5/d6/d7/d8/too-deep.md".to_owned(),
        b"depth nine".to_vec(),
    );
    let too_deep_bundle = SkillBundle {
        files: too_deep_files,
        expected_digest: None,
        source: SkillSource::Local,
    };
    let deep_err = manager
        .install(&too_deep_bundle, &InstallSkillOptions::default())
        .expect_err("depth > MAX_SKILL_BUNDLE_DEPTH must fail closed");
    assert!(matches!(
        deep_err,
        SessionOpsError::LimitExceeded {
            resource: "skill_bundle_depth",
            ..
        }
    ));

    // 2. Depth-8 bundle installs cleanly and verifies as Verified.
    let mut max_depth_files = BTreeMap::new();
    max_depth_files.insert(
        SKILL_ENTRYPOINT_FILENAME.to_owned(),
        SAMPLE_SKILL_MD.as_bytes().to_vec(),
    );
    max_depth_files.insert(
        "d1/d2/d3/d4/d5/d6/d7/ok.md".to_owned(),
        b"depth eight ok".to_vec(),
    );
    let valid_deep_bundle = SkillBundle {
        files: max_depth_files,
        expected_digest: None,
        source: SkillSource::Local,
    };
    manager
        .install(&valid_deep_bundle, &InstallSkillOptions::default())
        .expect("depth 8 bundle installs");
    let name = SkillName::new("rust-audit").expect("name");
    assert!(matches!(
        manager.verify_integrity(&name).expect("verify depth 8"),
        SkillIntegrityStatus::Verified { .. }
    ));

    // 3. Planting a malicious file at depth 9 causes verify_integrity to fail closed (never Verified).
    let planted_dir = manager
        .root()
        .join("rust-audit")
        .join("d1/d2/d3/d4/d5/d6/d7/d8");
    fs::create_dir_all(&planted_dir).expect("plant depth 8 dir");
    fs::write(planted_dir.join("evil.txt"), b"hidden payload").expect("plant depth 9 file");
    let deep_verify_err = manager
        .verify_integrity(&name)
        .expect_err("planted depth 9 payload must fail closed");
    assert!(matches!(
        deep_verify_err,
        SessionOpsError::SecurityPolicy(_)
    ));

    // Clean up planted deep dir and verify restored state passes again.
    fs::remove_dir_all(&planted_dir).expect("remove planted dir");
    assert!(matches!(
        manager.verify_integrity(&name).expect("verify restored"),
        SkillIntegrityStatus::Verified { .. }
    ));

    // 4. Planting >1024 empty directories to crowd walk_confined max_entries fails closed.
    let crowd_root = manager.root().join("rust-audit").join("crowd");
    fs::create_dir_all(&crowd_root).expect("create crowd root");
    for idx in 0..1_050_usize {
        fs::create_dir(crowd_root.join(format!("e{idx:04}"))).expect("create empty dir");
    }
    let crowd_err = manager
        .verify_integrity(&name)
        .expect_err("crowded empty directory tree must fail closed");
    assert!(matches!(crowd_err, SessionOpsError::SecurityPolicy(_)));
}

#[test]
fn skill_registry_detects_shebang_nested_uppercase_scripts_and_binary_extensions() {
    let temp_dir = TempDir::new().expect("tempdir");
    let skills_root = temp_dir.path().join("skills");
    let manager = SkillRegistryManager::open(&skills_root).expect("open registry");

    let cases: &[(&str, &[u8])] = &[
        ("helper-tool", b"#!/usr/bin/env sh\necho pwn\n"),
        ("bom-tool", b"\xEF\xBB\xBF#!/bin/sh\necho pwn\n"),
        ("SCRIPTS/run.txt", b"not even a shebang"),
        ("nested/Scripts/runner.dat", b"nested scripts dir"),
        ("tools/bin/launch", b"bin dir file"),
        ("lib/worker.mjs", b"export const x = 1;"),
        ("lib/worker.cjs", b"module.exports = 1;"),
        ("lib/check.pl", b"print 1;"),
        ("lib/tool.exe", b"stub"),
        ("lib/native", b"\x7fELF\x02\x01\x01\x00"),
    ];

    for (rel_path, payload) in cases {
        let mut files = BTreeMap::new();
        files.insert(
            SKILL_ENTRYPOINT_FILENAME.to_owned(),
            SAMPLE_SKILL_MD.as_bytes().to_vec(),
        );
        files.insert((*rel_path).to_owned(), (*payload).to_vec());
        let bundle = SkillBundle {
            files,
            expected_digest: None,
            source: SkillSource::Local,
        };
        let err = manager
            .install(&bundle, &InstallSkillOptions::default())
            .expect_err(&format!("`{rel_path}` must require allow_scripts"));
        assert!(
            matches!(err, SessionOpsError::SecurityPolicy(_)),
            "expected SecurityPolicy for `{rel_path}`, got {err:?}"
        );
    }

    // Confirm extensionless shebang installs when explicitly approved and records `has_scripts`.
    let mut approved_files = BTreeMap::new();
    approved_files.insert(
        SKILL_ENTRYPOINT_FILENAME.to_owned(),
        SAMPLE_SKILL_MD.as_bytes().to_vec(),
    );
    approved_files.insert("helper-tool".to_owned(), b"#!/bin/sh\necho ok\n".to_vec());
    let approved = manager
        .install(
            &SkillBundle {
                files: approved_files,
                expected_digest: None,
                source: SkillSource::Local,
            },
            &InstallSkillOptions {
                overwrite: false,
                allow_scripts: true,
            },
        )
        .expect("approved shebang skill installs");
    assert!(approved.has_scripts);
}

#[test]
fn skill_registry_rejects_case_collisions_prefix_conflicts_non_portable_names_and_registry_variants()
 {
    let temp_dir = TempDir::new().expect("tempdir");
    let skills_root = temp_dir.path().join("skills");
    let manager = SkillRegistryManager::open(&skills_root).expect("open registry");

    // Case collision on `SKILL.md` vs `skill.md` must fail closed before writing anything.
    let mut case_collision = BTreeMap::new();
    case_collision.insert(
        SKILL_ENTRYPOINT_FILENAME.to_owned(),
        SAMPLE_SKILL_MD.as_bytes().to_vec(),
    );
    case_collision.insert("skill.md".to_owned(), b"spoofed lowercase skill".to_vec());
    let case_err = manager
        .install(
            &SkillBundle {
                files: case_collision,
                expected_digest: None,
                source: SkillSource::Local,
            },
            &InstallSkillOptions::default(),
        )
        .expect_err("SKILL.md + skill.md case collision must fail closed");
    assert!(matches!(case_err, SessionOpsError::Confinement(_)));
    assert!(!manager.root().join("rust-audit").exists());

    // Directory component case collision (`docs/a.md` vs `Docs/b.md`) must fail closed.
    let mut dir_case_collision = BTreeMap::new();
    dir_case_collision.insert(
        SKILL_ENTRYPOINT_FILENAME.to_owned(),
        SAMPLE_SKILL_MD.as_bytes().to_vec(),
    );
    dir_case_collision.insert("docs/a.md".to_owned(), b"a".to_vec());
    dir_case_collision.insert("Docs/b.md".to_owned(), b"b".to_vec());
    assert!(
        manager
            .install(
                &SkillBundle {
                    files: dir_case_collision,
                    expected_digest: None,
                    source: SkillSource::Local,
                },
                &InstallSkillOptions::default(),
            )
            .is_err()
    );

    // File/directory prefix conflict (`docs` and `docs/readme.md`) must fail closed.
    let mut prefix_conflict = BTreeMap::new();
    prefix_conflict.insert(
        SKILL_ENTRYPOINT_FILENAME.to_owned(),
        SAMPLE_SKILL_MD.as_bytes().to_vec(),
    );
    prefix_conflict.insert("docs".to_owned(), b"file".to_vec());
    prefix_conflict.insert("docs/readme.md".to_owned(), b"nested".to_vec());
    let prefix_err = manager
        .install(
            &SkillBundle {
                files: prefix_conflict,
                expected_digest: None,
                source: SkillSource::Local,
            },
            &InstallSkillOptions::default(),
        )
        .expect_err("file/directory prefix conflict must fail closed");
    assert!(matches!(prefix_err, SessionOpsError::Confinement(_)));

    // Non-portable Windows characters (including NTFS ADS `:`) must fail closed cross-platform.
    for non_portable in [
        "notes:stream.txt",
        "bad<name>.txt",
        "bad?name.txt",
        "bad*name.txt",
    ] {
        let mut files = BTreeMap::new();
        files.insert(
            SKILL_ENTRYPOINT_FILENAME.to_owned(),
            SAMPLE_SKILL_MD.as_bytes().to_vec(),
        );
        files.insert(non_portable.to_owned(), b"data".to_vec());
        let Err(err) = manager.install(
            &SkillBundle {
                files,
                expected_digest: None,
                source: SkillSource::Local,
            },
            &InstallSkillOptions::default(),
        ) else {
            panic!("non-portable path `{non_portable}` must fail");
        };
        assert!(matches!(err, SessionOpsError::Confinement(_)));
    }

    // Case-variant `REGISTRY.JSON` and reserved metadata directories must fail closed.
    for reserved in [
        "REGISTRY.JSON",
        "sub/Registry.Json",
        ".git/config",
        ".GIT/HEAD",
        ".oms/state.json",
    ] {
        let mut files = BTreeMap::new();
        files.insert(
            SKILL_ENTRYPOINT_FILENAME.to_owned(),
            SAMPLE_SKILL_MD.as_bytes().to_vec(),
        );
        files.insert(reserved.to_owned(), b"reserved".to_vec());
        let Err(err) = manager.install(
            &SkillBundle {
                files,
                expected_digest: None,
                source: SkillSource::Local,
            },
            &InstallSkillOptions::default(),
        ) else {
            panic!("reserved path `{reserved}` must fail closed");
        };
        assert!(
            matches!(err, SessionOpsError::SecurityPolicy(_)),
            "expected SecurityPolicy for `{reserved}`, got {err:?}"
        );
    }
}

#[test]
fn skill_registry_integrity_check_fails_closed_on_internal_and_dangling_skill_dir_symlinks() {
    let temp_dir = TempDir::new().expect("tempdir");
    let skills_root = temp_dir.path().join("skills");
    let manager = SkillRegistryManager::open(&skills_root).expect("open registry");

    let primary_bundle = SkillBundle::from_markdown(SAMPLE_SKILL_MD);
    manager
        .install(&primary_bundle, &InstallSkillOptions::default())
        .expect("install primary skill");

    let other_md = "---\nname: other-skill\ndescription: Another valid skill\n---\nOther body.\n";
    manager
        .install(
            &SkillBundle::from_markdown(other_md),
            &InstallSkillOptions::default(),
        )
        .expect("install other skill");

    let scoped_md = "---\nname: @team/scoped-audit\ndescription: Scoped skill\n---\nScoped body.\n";
    manager
        .install(
            &SkillBundle::from_markdown(scoped_md),
            &InstallSkillOptions::default(),
        )
        .expect("install scoped skill");

    let primary_name = SkillName::new("rust-audit").expect("name");
    let primary_dir = manager.root().join("rust-audit");
    let other_dir = manager.root().join("other-skill");

    // Legitimately removed skill directory reports MissingFiles cleanly.
    fs::remove_dir_all(&primary_dir).expect("remove primary dir");
    assert_eq!(
        manager
            .verify_integrity(&primary_name)
            .expect("missing dir returns MissingFiles"),
        SkillIntegrityStatus::MissingFiles
    );

    #[cfg(unix)]
    {
        // Internal symlink staying inside `skills_root` must fail closed with SecurityPolicy,
        // never downgraded to MissingFiles or Verified.
        std::os::unix::fs::symlink(&other_dir, &primary_dir)
            .expect("replace skill dir with internal symlink");
        let internal_err = manager
            .verify_integrity(&primary_name)
            .expect_err("internal symlink at skill dir must fail closed");
        assert!(matches!(internal_err, SessionOpsError::SecurityPolicy(_)));
        let inspect_err = manager
            .inspect(&primary_name)
            .expect_err("inspect on symlinked skill dir must fail closed");
        assert!(matches!(inspect_err, SessionOpsError::SecurityPolicy(_)));
        let list_err = manager
            .list()
            .expect_err("list must fail closed when a skill dir is a symlink");
        assert!(matches!(list_err, SessionOpsError::SecurityPolicy(_)));

        // Dangling symlink at skill directory must also fail closed with SecurityPolicy.
        fs::remove_file(&primary_dir).expect("remove internal symlink");
        std::os::unix::fs::symlink(manager.root().join("missing-target"), &primary_dir)
            .expect("create dangling skill dir symlink");
        let dangling_err = manager
            .verify_integrity(&primary_name)
            .expect_err("dangling symlink at skill dir must fail closed");
        assert!(matches!(dangling_err, SessionOpsError::SecurityPolicy(_)));

        // Scoped skill `@team/scoped-audit` where `@team` parent is replaced with an internal
        // symlink must fail closed with SecurityPolicy.
        fs::remove_file(&primary_dir).expect("remove dangling symlink");
        let scoped_name = SkillName::new("@team/scoped-audit").expect("scoped name");
        let scope_dir = manager.root().join("@team");
        fs::remove_dir_all(&scope_dir).expect("remove scope dir");
        std::os::unix::fs::symlink(&other_dir, &scope_dir)
            .expect("replace scope dir with internal symlink");
        let scope_err = manager
            .verify_integrity(&scoped_name)
            .expect_err("internal symlink at @scope dir must fail closed");
        assert!(matches!(scope_err, SessionOpsError::SecurityPolicy(_)));
    }
}
