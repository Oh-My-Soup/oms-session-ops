//! Deterministic salted pseudonym tables and PII/credential scrubbers for [`crate::anonymizer`].

use std::collections::HashMap;

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::types::SecretSalt;

type HmacSha256 = Hmac<Sha256>;

/// Category of an anonymized entity, determining its pseudonym prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PseudonymCategory {
    /// OS or application username (`user_1`).
    User,
    /// Repository or project directory name (`repo_1`).
    Repo,
    /// Machine or domain hostname (`host_1`).
    Host,
    /// Email address (`email_1@example.invalid`).
    Email,
    /// IPv4 or IPv6 network address (`ip_1`).
    Ip,
    /// HTTP/HTTPS/SSH/database URL (`url_1`).
    Url,
    /// Credential, token, API key, or private key (`secret_1`).
    Secret,
    /// Generic non-allowlisted path segment (`seg_1`).
    Segment,
    /// Non-allowlisted JSON object key (`field_1`).
    Field,
    /// Opaque placeholder string (`placeholder_1`).
    Placeholder,
}

impl PseudonymCategory {
    const fn prefix(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Repo => "repo",
            Self::Host => "host",
            Self::Email => "email",
            Self::Ip => "ip",
            Self::Url => "url",
            Self::Secret => "secret",
            Self::Segment => "seg",
            Self::Field => "field",
            Self::Placeholder => "placeholder",
        }
    }
}

/// Formatting mode for deterministic salted pseudonyms.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PseudonymStyle {
    /// Sequential per-category pseudonyms (`user_1`, `repo_1`, `host_1`, ...), keyed in memory
    /// exclusively by salted HMAC-SHA256 digests so raw PII is never stored in table keys.
    #[default]
    Sequential,
    /// Short salted HMAC hex tag pseudonyms (`user_a1b2c3d4`, `repo_9f8e7d6c`, ...), unlinkable
    /// across different salts even when entity encounter order matches.
    SaltedHash,
}

/// Counts of entities scrubbed by a [`crate::anonymizer::SessionAnonymizer`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnonymizeStats {
    /// Path values rewritten.
    pub paths_scrubbed: usize,
    /// Usernames replaced.
    pub usernames_scrubbed: usize,
    /// Repository names replaced.
    pub repos_scrubbed: usize,
    /// Hostnames replaced.
    pub hostnames_scrubbed: usize,
    /// Email addresses replaced.
    pub emails_scrubbed: usize,
    /// IP addresses replaced.
    pub ips_scrubbed: usize,
    /// URLs replaced.
    pub urls_scrubbed: usize,
    /// Credentials / tokens / keys replaced.
    pub credentials_scrubbed: usize,
    /// Unknown JSON fields replaced with opaque markers.
    pub opaque_fields_scrubbed: usize,
}

/// Generic path segments kept verbatim because they carry no project-identifying information.
const GENERIC_PATH_SEGMENTS: &[&str] = &[
    "src", "lib", "bin", "test", "tests", "spec", "docs", "doc", "crates", "packages", "scripts",
    "assets", "config", "include", "examples", "target", "build", "dist", "out", "tmp", "temp",
    "home", "Users", "usr", "local", "var", "etc", "opt", "AppData", "Local", "Roaming", ".git",
    ".github", ".oms", ".claude", ".codex", ".cargo", "Cargo", "README", "LICENSE", "AGENTS",
    "CLAUDE", "index", "main", "lib", "package", "tsconfig",
];

/// Known file extensions preserved on anonymized filenames.
const KNOWN_EXTENSIONS: &[&str] = &[
    "rs", "ts", "tsx", "js", "jsx", "json", "jsonl", "toml", "yaml", "yml", "md", "txt", "html",
    "css", "sh", "bash", "zsh", "py", "go", "c", "h", "cpp", "hpp", "java", "sql", "xml", "csv",
    "lock", "log", "diff", "patch", "env", "cfg", "conf", "ini", "plist", "service",
];

/// Allowlisted safe shell program names preserved by [`anonymize_shell_command`].
const ALLOWLISTED_SHELL_PROGRAMS: &[&str] = &[
    "git", "gh", "jj", "cargo", "rustc", "rustup", "npm", "npx", "pnpm", "yarn", "bun", "node",
    "python", "python3", "pytest", "uv", "go", "make", "cmake", "ls", "cat", "head", "tail",
    "grep", "rg", "fd", "find", "sed", "awk", "sort", "uniq", "wc", "echo", "cp", "mv", "rm",
    "mkdir", "pwd", "which", "env", "diff", "patch", "tar", "gzip", "curl", "wget", "ssh",
    "docker", "kubectl", "oms", "taplo",
];

/// Allowlisted safe subcommands preserved in first positional slot.
const ALLOWLISTED_SUBCOMMANDS: &[&str] = &[
    "add",
    "apply",
    "build",
    "check",
    "checkout",
    "clippy",
    "clone",
    "commit",
    "diff",
    "doc",
    "fetch",
    "fmt",
    "grep",
    "help",
    "init",
    "install",
    "list",
    "log",
    "merge",
    "pull",
    "push",
    "rebase",
    "remove",
    "reset",
    "restore",
    "run",
    "show",
    "status",
    "switch",
    "test",
    "uninstall",
    "update",
    "upgrade",
    "version",
    "worktree",
];

/// Allowlisted safe long flags preserved verbatim in shell commands.
const ALLOWLISTED_LONG_FLAGS: &[&str] = &[
    "--all",
    "--all-features",
    "--all-targets",
    "--check",
    "--deny",
    "--dry-run",
    "--force",
    "--global",
    "--help",
    "--json",
    "--lib",
    "--manifest-path",
    "--no-deps",
    "--oneline",
    "--porcelain",
    "--quiet",
    "--recursive",
    "--release",
    "--short",
    "--staged",
    "--stat",
    "--standalone",
    "--tests",
    "--verbose",
    "--version",
    "--workspace",
];

/// Known credential token prefixes scrubbed anywhere inside free text.
const SECRET_TOKEN_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "sk-ant-",
    "sk-proj-",
    "sk-",
    "AIza",
    "AKIA",
    "ASIA",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "glpat-",
    "npm_",
    "eyJhbGciOi",
];

/// Keyed HMAC pseudonym table that never retains plaintext originals as map keys.
pub(crate) struct PseudonymTable {
    salt: SecretSalt,
    style: PseudonymStyle,
    indices: HashMap<(PseudonymCategory, [u8; 32]), usize>,
    next_by_category: HashMap<PseudonymCategory, usize>,
    pub(crate) stats: AnonymizeStats,
}

impl PseudonymTable {
    pub(crate) fn new(salt: SecretSalt, style: PseudonymStyle) -> Self {
        Self {
            salt,
            style,
            indices: HashMap::new(),
            next_by_category: HashMap::new(),
            stats: AnonymizeStats::default(),
        }
    }

    pub(crate) fn pseudonym(&mut self, category: PseudonymCategory, raw: &str) -> String {
        if raw.is_empty() {
            return String::new();
        }
        let digest = self.salted_digest(category, raw);
        let ordinal = if let Some(&existing) = self.indices.get(&(category, digest)) {
            existing
        } else {
            let counter = self.next_by_category.entry(category).or_insert(0);
            *counter = counter.saturating_add(1);
            let assigned = *counter;
            self.indices.insert((category, digest), assigned);
            assigned
        };
        let prefix = category.prefix();
        match self.style {
            PseudonymStyle::Sequential => match category {
                PseudonymCategory::Email => format!("{prefix}_{ordinal}@example.invalid"),
                _ => format!("{prefix}_{ordinal}"),
            },
            PseudonymStyle::SaltedHash => {
                let tag = hex::encode(digest.get(0..4).unwrap_or(&[]));
                match category {
                    PseudonymCategory::Email => format!("{prefix}_{tag}@example.invalid"),
                    _ => format!("{prefix}_{tag}"),
                }
            }
        }
    }

    pub(crate) fn redact_envelope(&mut self, raw: &str) -> String {
        if raw.is_empty() {
            return String::new();
        }
        let token = self.pseudonym(PseudonymCategory::Placeholder, raw);
        let lines = raw.lines().count().max(1);
        let chars = raw.chars().count();
        format!("[redacted {token}: {chars} chars, {lines} lines]")
    }

    fn salted_digest(&self, category: PseudonymCategory, raw: &str) -> [u8; 32] {
        let Ok(mut mac) = HmacSha256::new_from_slice(self.salt.as_bytes()) else {
            // HMAC-SHA256 accepts keys of any length; this branch is never entered.
            return [0u8; 32];
        };
        mac.update(category.prefix().as_bytes());
        mac.update(&[0u8]);
        mac.update(raw.as_bytes());
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    }

    /// Rewrite a filesystem path (Unix or Windows) into a deterministic anonymized path.
    pub(crate) fn scrub_path(&mut self, raw_path: &str) -> String {
        if raw_path.trim().is_empty() {
            return raw_path.to_owned();
        }
        self.stats.paths_scrubbed = self.stats.paths_scrubbed.saturating_add(1);

        // Preserve Windows drive prefix (`C:`) or Unix leading `/`.
        let (drive_prefix, rest) = extract_drive_prefix(raw_path);
        let separator = if raw_path.contains('\\') && !raw_path.contains('/') {
            '\\'
        } else {
            '/'
        };
        let leading_sep = rest.starts_with('/') || rest.starts_with('\\');
        let raw_segments: Vec<&str> = rest.split(['/', '\\']).collect();

        let mut mapped_segments = Vec::with_capacity(raw_segments.len());
        let mut expect_user = false;
        let mut expect_repo = false;

        for (idx, seg) in raw_segments.iter().enumerate() {
            if seg.is_empty() {
                if idx == 0 && leading_sep {
                    mapped_segments.push(String::new());
                }
                continue;
            }
            if *seg == "." || *seg == ".." || *seg == "~" {
                mapped_segments.push((*seg).to_owned());
                expect_user = false;
                expect_repo = false;
                continue;
            }
            if expect_user {
                self.stats.usernames_scrubbed = self.stats.usernames_scrubbed.saturating_add(1);
                mapped_segments.push(self.pseudonym(PseudonymCategory::User, seg));
                expect_user = false;
                expect_repo = true;
                continue;
            }
            if expect_repo && !is_generic_segment(seg) && !seg.starts_with('.') {
                self.stats.repos_scrubbed = self.stats.repos_scrubbed.saturating_add(1);
                mapped_segments.push(self.pseudonym(PseudonymCategory::Repo, seg));
                expect_repo = false;
                continue;
            }
            expect_repo = false;

            if matches!(*seg, "home" | "Users") {
                mapped_segments.push((*seg).to_owned());
                expect_user = true;
                continue;
            }
            if is_generic_segment(seg) {
                mapped_segments.push((*seg).to_owned());
                continue;
            }
            mapped_segments.push(self.anonymize_filename_segment(seg));
        }

        let joined = mapped_segments.join(&separator.to_string());
        format!("{drive_prefix}{joined}")
    }

    fn anonymize_filename_segment(&mut self, segment: &str) -> String {
        if let Some(rest) = segment.strip_prefix('.') {
            if !rest.is_empty() {
                let inner = self.anonymize_filename_segment(rest);
                return format!(".{inner}");
            }
        }
        if let Some((stem, ext)) = split_known_extension(segment) {
            if is_generic_segment(stem) {
                return format!("{stem}.{ext}");
            }
            let mapped = self.pseudonym(PseudonymCategory::Segment, segment);
            return format!("{mapped}.{ext}");
        }
        self.pseudonym(PseudonymCategory::Segment, segment)
    }

    /// Rewrite a shell command keeping allowlisted programs, subcommands, and safe flags.
    pub(crate) fn scrub_shell_command(
        &mut self,
        command: &str,
        known_usernames: &[String],
        known_hostnames: &[String],
        known_repos: &[String],
    ) -> String {
        let mut out = Vec::new();
        let mut at_cmd_start = true;
        let mut allow_subcmd = false;

        for token in command.split_whitespace() {
            if matches!(token, "|" | "||" | "&&" | ";" | ">" | ">>" | "<" | "2>&1") {
                out.push(token.to_owned());
                at_cmd_start = true;
                allow_subcmd = false;
                continue;
            }
            if at_cmd_start {
                if ALLOWLISTED_SHELL_PROGRAMS.contains(&token) {
                    out.push(token.to_owned());
                    at_cmd_start = false;
                    allow_subcmd = true;
                    continue;
                }
                at_cmd_start = false;
                allow_subcmd = false;
                out.push(self.scrub_single_token(
                    token,
                    known_usernames,
                    known_hostnames,
                    known_repos,
                    true,
                ));
                continue;
            }
            if allow_subcmd && ALLOWLISTED_SUBCOMMANDS.contains(&token) {
                out.push(token.to_owned());
                allow_subcmd = false;
                continue;
            }
            allow_subcmd = false;

            if ALLOWLISTED_LONG_FLAGS.contains(&token)
                || (token.starts_with('-')
                    && token.len() == 2
                    && token.as_bytes().get(1).is_some_and(u8::is_ascii_alphabetic))
            {
                out.push(token.to_owned());
                continue;
            }
            out.push(self.scrub_single_token(
                token,
                known_usernames,
                known_hostnames,
                known_repos,
                true,
            ));
        }

        out.join(" ")
    }

    /// Scrub paths, usernames, hostnames, repos, emails, IPs, URLs, and credentials from free text.
    pub(crate) fn scrub_free_text(
        &mut self,
        text: &str,
        known_usernames: &[String],
        known_hostnames: &[String],
        known_repos: &[String],
    ) -> String {
        let pem_scrubbed = self.scrub_pem_blocks(text);
        let mut lines_out = Vec::new();
        for line in pem_scrubbed.split('\n') {
            lines_out.push(self.scrub_text_line(
                line,
                known_usernames,
                known_hostnames,
                known_repos,
            ));
        }
        lines_out.join("\n")
    }

    fn scrub_pem_blocks(&mut self, text: &str) -> String {
        const BEGIN_MARKER: &str = "-----BEGIN ";
        const END_MARKER: &str = "-----END ";
        let mut out = String::with_capacity(text.len());
        let mut cursor = text;
        while let Some(begin_pos) = cursor.find(BEGIN_MARKER) {
            let Some((prefix, from_begin)) = cursor.split_at_checked(begin_pos) else {
                break;
            };
            out.push_str(prefix);
            let Some(end_pos) = from_begin.find(END_MARKER) else {
                self.stats.credentials_scrubbed = self.stats.credentials_scrubbed.saturating_add(1);
                let token = self.pseudonym(PseudonymCategory::Secret, from_begin);
                out.push_str(&token);
                return out;
            };
            let Some((_, from_end)) = from_begin.split_at_checked(end_pos) else {
                break;
            };
            let tail_end = from_end
                .find('\n')
                .map_or(from_end.len(), |nl| nl.saturating_add(1));
            let block_len = end_pos.saturating_add(tail_end);
            let Some((pem_block, remainder)) = from_begin.split_at_checked(block_len) else {
                break;
            };
            self.stats.credentials_scrubbed = self.stats.credentials_scrubbed.saturating_add(1);
            let token = self.pseudonym(PseudonymCategory::Secret, pem_block);
            out.push_str(&token);
            cursor = remainder;
        }
        out.push_str(cursor);
        out
    }

    fn scrub_text_line(
        &mut self,
        line: &str,
        known_usernames: &[String],
        known_hostnames: &[String],
        known_repos: &[String],
    ) -> String {
        let mut out = String::with_capacity(line.len());
        let mut expect_auth_value = false;
        let mut cursor = line;

        while !cursor.is_empty() {
            let ws_len = cursor
                .chars()
                .take_while(|ch| ch.is_whitespace())
                .map(char::len_utf8)
                .sum::<usize>();
            if ws_len > 0 {
                if let Some((ws, rest)) = cursor.split_at_checked(ws_len) {
                    out.push_str(ws);
                    cursor = rest;
                    continue;
                }
            }
            let word_len = cursor
                .chars()
                .take_while(|ch| !ch.is_whitespace())
                .map(char::len_utf8)
                .sum::<usize>();
            let Some((word, rest)) = cursor.split_at_checked(word_len) else {
                break;
            };
            cursor = rest;

            let lower_word = word.to_ascii_lowercase();
            if expect_auth_value {
                if matches!(lower_word.as_str(), "bearer" | "basic") {
                    out.push_str(word);
                    continue;
                }
                expect_auth_value = false;
                self.stats.credentials_scrubbed = self.stats.credentials_scrubbed.saturating_add(1);
                let (lead, core, trail) = peel_punctuation(word);
                let token = self.pseudonym(PseudonymCategory::Secret, core);
                out.push_str(lead);
                out.push_str(&token);
                out.push_str(trail);
                continue;
            }

            if matches!(lower_word.as_str(), "bearer" | "basic") {
                expect_auth_value = true;
                out.push_str(word);
                continue;
            }
            if matches!(
                lower_word.as_str(),
                "authorization:" | "x-api-key:" | "cookie:" | "set-cookie:"
            ) {
                expect_auth_value = true;
                out.push_str(word);
                continue;
            }

            let scrubbed =
                self.scrub_single_token(word, known_usernames, known_hostnames, known_repos, false);
            out.push_str(&scrubbed);
        }

        out
    }

    fn scrub_single_token(
        &mut self,
        raw_word: &str,
        known_usernames: &[String],
        known_hostnames: &[String],
        known_repos: &[String],
        strict_shell_arg: bool,
    ) -> String {
        let (lead, core, trail) = peel_punctuation(raw_word);
        if core.is_empty() {
            return raw_word.to_owned();
        }

        let replaced = self.scrub_core_token(
            core,
            known_usernames,
            known_hostnames,
            known_repos,
            strict_shell_arg,
        );
        format!("{lead}{replaced}{trail}")
    }

    fn scrub_core_token(
        &mut self,
        core: &str,
        known_usernames: &[String],
        known_hostnames: &[String],
        known_repos: &[String],
        strict_shell_arg: bool,
    ) -> String {
        // 1. Key=Value secret assignments (`API_KEY=...`, `password=...`, `token=...`).
        if let Some((key, val)) = core.split_once('=') {
            let lower_key = key.to_ascii_lowercase();
            if !val.is_empty()
                && (lower_key.contains("token")
                    || lower_key.contains("secret")
                    || lower_key.contains("password")
                    || lower_key.contains("passwd")
                    || lower_key.contains("api_key")
                    || lower_key.contains("apikey")
                    || lower_key.contains("credential"))
            {
                self.stats.credentials_scrubbed = self.stats.credentials_scrubbed.saturating_add(1);
                let token = self.pseudonym(PseudonymCategory::Secret, val);
                return format!("{key}={token}");
            }
            if looks_like_url(val) || looks_like_filesystem_path(val) {
                let scrubbed_val = self.scrub_core_token(
                    val,
                    known_usernames,
                    known_hostnames,
                    known_repos,
                    strict_shell_arg,
                );
                return format!("{key}={scrubbed_val}");
            }
        }

        // 2. Known credential token prefixes (`ghp_`, `sk-`, `AKIA`, `AIza`, JWT, etc.).
        if is_secret_token(core) {
            self.stats.credentials_scrubbed = self.stats.credentials_scrubbed.saturating_add(1);
            return self.pseudonym(PseudonymCategory::Secret, core);
        }

        // 3. URLs (`https://...`, `http://...`, `ssh://...`, `postgres://...`, `git://...`).
        if looks_like_url(core) {
            if let Some(scheme_pos) = core.find("://") {
                if let Some((scheme, after)) = core.split_at_checked(scheme_pos) {
                    if after.contains('@') {
                        self.stats.credentials_scrubbed =
                            self.stats.credentials_scrubbed.saturating_add(1);
                    }
                    self.stats.urls_scrubbed = self.stats.urls_scrubbed.saturating_add(1);
                    let token = self.pseudonym(PseudonymCategory::Url, core);
                    return format!("{scheme}://{token}");
                }
            }
            self.stats.urls_scrubbed = self.stats.urls_scrubbed.saturating_add(1);
            return self.pseudonym(PseudonymCategory::Url, core);
        }

        // 4. Email addresses (`alice@corp.example.com`) and SSH user@host targets.
        if looks_like_email(core) {
            self.stats.emails_scrubbed = self.stats.emails_scrubbed.saturating_add(1);
            return self.pseudonym(PseudonymCategory::Email, core);
        }
        if let Some((user_part, host_part)) = split_user_at_host(core) {
            self.stats.usernames_scrubbed = self.stats.usernames_scrubbed.saturating_add(1);
            self.stats.hostnames_scrubbed = self.stats.hostnames_scrubbed.saturating_add(1);
            let mapped_user = self.pseudonym(PseudonymCategory::User, user_part);
            let mapped_host = self.pseudonym(PseudonymCategory::Host, host_part);
            return format!("{mapped_user}@{mapped_host}");
        }

        // 5. IPv4 and IPv6 addresses (including optional `:port` or `/cidr`).
        if let Some((ip_prefix, ip_part, suffix)) = split_ip_token(core) {
            self.stats.ips_scrubbed = self.stats.ips_scrubbed.saturating_add(1);
            let mapped = self.pseudonym(PseudonymCategory::Ip, ip_part);
            return format!("{ip_prefix}{mapped}{suffix}");
        }

        // 6. Filesystem paths (Unix absolute, `~/...`, Windows drive paths).
        if looks_like_filesystem_path(core) {
            return self.scrub_path(core);
        }

        // 7. Explicitly configured known usernames, hostnames, and repository names.
        for username in known_usernames {
            if !username.is_empty() && core.eq_ignore_ascii_case(username) {
                self.stats.usernames_scrubbed = self.stats.usernames_scrubbed.saturating_add(1);
                return self.pseudonym(PseudonymCategory::User, username);
            }
        }
        for hostname in known_hostnames {
            if !hostname.is_empty() && core.eq_ignore_ascii_case(hostname) {
                self.stats.hostnames_scrubbed = self.stats.hostnames_scrubbed.saturating_add(1);
                return self.pseudonym(PseudonymCategory::Host, hostname);
            }
        }
        for repo in known_repos {
            if !repo.is_empty() && core.eq_ignore_ascii_case(repo) {
                self.stats.repos_scrubbed = self.stats.repos_scrubbed.saturating_add(1);
                return self.pseudonym(PseudonymCategory::Repo, repo);
            }
        }

        // 8. FQDN hostnames (`prod-db-01.internal.corp`, `staging.acme.local`).
        if looks_like_hostname(core) {
            self.stats.hostnames_scrubbed = self.stats.hostnames_scrubbed.saturating_add(1);
            return self.pseudonym(PseudonymCategory::Host, core);
        }

        if strict_shell_arg {
            return self.pseudonym(PseudonymCategory::Placeholder, core);
        }
        core.to_owned()
    }
}

fn extract_drive_prefix(raw: &str) -> (&str, &str) {
    let bytes = raw.as_bytes();
    if bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
    {
        if let Some((prefix, rest)) = raw.split_at_checked(2) {
            return (prefix, rest);
        }
    }
    ("", raw)
}

fn is_generic_segment(segment: &str) -> bool {
    GENERIC_PATH_SEGMENTS.contains(&segment)
}

fn split_known_extension(segment: &str) -> Option<(&str, &str)> {
    let dot_pos = segment.rfind('.')?;
    if dot_pos == 0 {
        return None;
    }
    let (stem, dot_ext) = segment.split_at_checked(dot_pos)?;
    let ext = dot_ext.strip_prefix('.')?;
    let lower_ext = ext.to_ascii_lowercase();
    if KNOWN_EXTENSIONS.contains(&lower_ext.as_str()) {
        Some((stem, ext))
    } else {
        None
    }
}

fn peel_punctuation(word: &str) -> (&str, &str, &str) {
    let keep_bracketed_ipv6 = word.starts_with('[') && word.contains("]:");
    let lead_bytes: usize = if keep_bracketed_ipv6 {
        0
    } else {
        word.chars()
            .take_while(|ch| matches!(ch, '(' | '[' | '{' | '"' | '\'' | '`' | '<'))
            .map(char::len_utf8)
            .sum()
    };
    let Some((lead, after_lead)) = word.split_at_checked(lead_bytes) else {
        return ("", word, "");
    };
    let trail_bytes: usize = after_lead
        .chars()
        .rev()
        .take_while(|ch| {
            matches!(
                ch,
                ')' | ']' | '}' | '"' | '\'' | '`' | '>' | ',' | ';' | '.' | '!' | '?'
            )
        })
        .map(char::len_utf8)
        .sum();
    let core_len = after_lead.len().saturating_sub(trail_bytes);
    let Some((core, trail)) = after_lead.split_at_checked(core_len) else {
        return (lead, after_lead, "");
    };
    (lead, core, trail)
}

fn is_secret_token(core: &str) -> bool {
    if core.len() < 12 {
        return false;
    }
    SECRET_TOKEN_PREFIXES
        .iter()
        .any(|prefix| core.starts_with(prefix))
}

fn looks_like_url(core: &str) -> bool {
    let Some(pos) = core.find("://") else {
        return false;
    };
    let Some((scheme, rest)) = core.split_at_checked(pos) else {
        return false;
    };
    !scheme.is_empty()
        && scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
        && rest.len() > 3
}

fn looks_like_email(core: &str) -> bool {
    let Some((local, domain)) = core.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') || !domain.contains('.') {
        return false;
    }
    if local.contains('/') || local.contains('\\') || domain.contains('/') || domain.contains('\\')
    {
        return false;
    }
    let valid_local = local
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+'));
    let valid_domain = domain.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    });
    valid_local && valid_domain
}

fn split_user_at_host(core: &str) -> Option<(&str, &str)> {
    let (user, host_with_path) = core.split_once('@')?;
    if user.is_empty()
        || !user
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return None;
    }
    let host = host_with_path.split(':').next()?;
    if host.is_empty() || host.contains('/') || host.contains('\\') {
        return None;
    }
    if host
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
    {
        Some((user, host))
    } else {
        None
    }
}

fn split_ip_token(core: &str) -> Option<(&str, &str, &str)> {
    // Handle bracketed IPv6 `[2001:db8::1]:8080`.
    if let Some(after_open) = core.strip_prefix('[') {
        if let Some((inner, _)) = after_open.split_once(']') {
            if inner.parse::<std::net::Ipv6Addr>().is_ok() {
                let close_offset = 1_usize.checked_add(inner.len())?;
                let (_, suffix) = core.split_at_checked(close_offset)?;
                return Some(("[", inner, suffix));
            }
        }
    }
    // Check CIDR suffix (`10.0.0.1/24` or `2001:db8::/32`).
    if let Some((addr, cidr)) = core.split_once('/') {
        if cidr.bytes().all(|byte| byte.is_ascii_digit())
            && !cidr.is_empty()
            && (addr.parse::<std::net::Ipv4Addr>().is_ok()
                || addr.parse::<std::net::Ipv6Addr>().is_ok())
        {
            let suffix_pos = addr.len();
            let (_, suffix) = core.split_at_checked(suffix_pos)?;
            return Some(("", addr, suffix));
        }
    }
    // Check IPv4 with optional `:port`.
    if let Some((addr, port)) = core.split_once(':') {
        if port.bytes().all(|byte| byte.is_ascii_digit())
            && !port.is_empty()
            && addr.parse::<std::net::Ipv4Addr>().is_ok()
        {
            let suffix_pos = addr.len();
            let (_, suffix) = core.split_at_checked(suffix_pos)?;
            return Some(("", addr, suffix));
        }
    }
    if core.parse::<std::net::Ipv4Addr>().is_ok() || core.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some(("", core, ""));
    }
    None
}

pub(crate) fn looks_like_filesystem_path(core: &str) -> bool {
    if core.len() < 2 {
        return false;
    }
    if core.starts_with("~/") || core.starts_with("~\\") {
        return true;
    }
    if core.starts_with('/') && core.len() > 1 {
        return true;
    }
    let bytes = core.as_bytes();
    bytes.len() >= 3
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && matches!(bytes.get(2), Some(b'\\' | b'/'))
}

fn looks_like_hostname(core: &str) -> bool {
    let labels: Vec<&str> = core.split('.').collect();
    if labels.len() < 3 {
        return false;
    }
    let Some(tld) = labels.last() else {
        return false;
    };
    let lower_tld = tld.to_ascii_lowercase();
    let known_host_tld = matches!(
        lower_tld.as_str(),
        "internal"
            | "local"
            | "lan"
            | "corp"
            | "home"
            | "arpa"
            | "com"
            | "net"
            | "org"
            | "io"
            | "dev"
            | "cloud"
            | "ai"
    );
    if !known_host_tld {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}
