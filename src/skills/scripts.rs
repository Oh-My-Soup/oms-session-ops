//! Script and executable binary payload detection for [`crate::skills`].

use std::path::Path;

/// File extensions treated as executable scripts or binaries requiring explicit opt-in approval.
const SCRIPT_AND_BINARY_EXTENSIONS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "fish",
    "ksh",
    "csh",
    "tcsh",
    "ash",
    "dash",
    "nu",
    "ps1",
    "psm1",
    "psd1",
    "bat",
    "cmd",
    "vbs",
    "vbe",
    "wsf",
    "wsh",
    "msc",
    "exe",
    "dll",
    "com",
    "msi",
    "scr",
    "cpl",
    "pif",
    "lnk",
    "reg",
    "py",
    "pyw",
    "pyc",
    "pyo",
    "js",
    "mjs",
    "cjs",
    "jsx",
    "ts",
    "mts",
    "cts",
    "tsx",
    "rb",
    "pl",
    "pm",
    "php",
    "lua",
    "tcl",
    "awk",
    "r",
    "groovy",
    "applescript",
    "scpt",
    "so",
    "dylib",
    "bin",
    "elf",
    "out",
    "app",
    "command",
    "jar",
    "class",
    "dex",
    "apk",
    "deb",
    "rpm",
    "pkg",
    "dmg",
    "wasm",
];

/// Return `true` when `rel_path` or its `bytes` payload represents a script or executable binary.
pub(crate) fn is_script_or_executable_file(rel_path: &str, bytes: &[u8]) -> bool {
    let segments: Vec<&str> = rel_path.split('/').collect();
    if let Some((_, dir_segments)) = segments.split_last() {
        if dir_segments.iter().any(|segment| {
            segment.eq_ignore_ascii_case("scripts")
                || segment.eq_ignore_ascii_case("script")
                || segment.eq_ignore_ascii_case("bin")
        }) {
            return true;
        }
    }
    let has_script_or_binary_ext = Path::new(rel_path)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            let lower = ext.to_ascii_lowercase();
            SCRIPT_AND_BINARY_EXTENSIONS.contains(&lower.as_str())
        });
    if has_script_or_binary_ext {
        return true;
    }
    has_shebang_or_executable_magic(bytes)
}

fn has_shebang_or_executable_magic(bytes: &[u8]) -> bool {
    let without_bom = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if without_bom.starts_with(b"#!") {
        return true;
    }
    if bytes.starts_with(b"\x7fELF") || bytes.starts_with(b"\0asm") {
        return true;
    }
    if let Some(magic) = bytes.get(0..4) {
        if matches!(
            magic,
            [0xFE, 0xED, 0xFA, 0xCE | 0xCF]
                | [0xCE | 0xCF, 0xFA, 0xED, 0xFE]
                | [0xCA, 0xFE, 0xBA, 0xBE]
                | [0xBE, 0xBA, 0xFE, 0xCA]
        ) {
            return true;
        }
    }
    // Windows PE executable header: `MZ` followed by a valid `e_lfanew` offset to `PE\0\0`.
    if bytes.len() >= 64 && bytes.starts_with(b"MZ") {
        if let Some(off_bytes) = bytes.get(60..64) {
            if let Ok(arr) = <[u8; 4]>::try_from(off_bytes) {
                let pe_offset = usize::try_from(u32::from_le_bytes(arr)).unwrap_or(usize::MAX);
                if let Some(pe_end) = pe_offset.checked_add(4) {
                    if bytes.get(pe_offset..pe_end) == Some(b"PE\0\0") {
                        return true;
                    }
                }
            }
        }
    }
    false
}
