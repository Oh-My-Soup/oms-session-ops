//! Deterministic salted pseudonym tables and PII/credential scrubbers for [`crate::anonymizer`].

use std::collections::HashMap;

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::{
    anonymizer::patterns::{
        HeaderWordMatch, detect_header_word, extract_drive_prefix, is_assignment_key,
        is_auth_scheme_word, is_generic_segment, is_secret_assignment_key, is_secret_token,
        leading_open_quote, looks_like_email, looks_like_filesystem_path, looks_like_url,
        peel_outer_quotes, peel_punctuation, split_hostname_with_port, split_ip_token,
        split_known_extension, split_user_at_host, url_authority_has_userinfo, word_closes_quote,
        word_ends_with_semicolon,
    },
    types::SecretSalt,
};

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

/// Allowlisted safe shell program names preserved by [`PseudonymTable::scrub_shell_command`].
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

enum LineScrubMode {
    Normal,
    ExpectAuthValue {
        closing_quote: Option<char>,
    },
    ExpectCookieValue {
        closing_quote: Option<char>,
        must_consume_next: bool,
    },
}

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

    /// Deterministically anonymize a URL string, preserving only its scheme if present.
    pub(crate) fn scrub_url(&mut self, raw_url: &str) -> String {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return raw_url.to_owned();
        }
        if looks_like_url(trimmed) {
            if let Some(scheme_pos) = trimmed.find("://") {
                if let Some((scheme, _)) = trimmed.split_at_checked(scheme_pos) {
                    if url_authority_has_userinfo(trimmed) {
                        self.stats.credentials_scrubbed =
                            self.stats.credentials_scrubbed.saturating_add(1);
                    }
                    self.stats.urls_scrubbed = self.stats.urls_scrubbed.saturating_add(1);
                    let token = self.pseudonym(PseudonymCategory::Url, trimmed);
                    return format!("{scheme}://{token}");
                }
            }
        }
        self.stats.urls_scrubbed = self.stats.urls_scrubbed.saturating_add(1);
        self.pseudonym(PseudonymCategory::Url, trimmed)
    }

    /// Rewrite a filesystem path (Unix or Windows) into a deterministic anonymized path.
    pub(crate) fn scrub_path(&mut self, raw_path: &str) -> String {
        if raw_path.trim().is_empty() {
            return raw_path.to_owned();
        }
        self.stats.paths_scrubbed = self.stats.paths_scrubbed.saturating_add(1);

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
        let mut mode = LineScrubMode::Normal;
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
            let Some((raw_word, rest)) = cursor.split_at_checked(word_len) else {
                break;
            };
            cursor = rest;

            for word in split_compact_json_segments(raw_word) {
                match mode {
                    LineScrubMode::ExpectAuthValue { closing_quote } => {
                        let active_quote = closing_quote.or_else(|| leading_open_quote(word));
                        if is_auth_scheme_word(word) {
                            out.push_str(word);
                            let closed =
                                active_quote.is_some_and(|quote| word_closes_quote(word, quote));
                            mode = if closed {
                                LineScrubMode::Normal
                            } else {
                                LineScrubMode::ExpectAuthValue {
                                    closing_quote: active_quote,
                                }
                            };
                            continue;
                        }
                        self.emit_secret_word(word, &mut out);
                        let closed =
                            active_quote.is_none_or(|quote| word_closes_quote(word, quote));
                        mode = if closed {
                            LineScrubMode::Normal
                        } else {
                            LineScrubMode::ExpectAuthValue {
                                closing_quote: active_quote,
                            }
                        };
                        continue;
                    }
                    LineScrubMode::ExpectCookieValue {
                        closing_quote,
                        must_consume_next,
                    } => {
                        let active_quote = closing_quote.or_else(|| {
                            if must_consume_next {
                                leading_open_quote(word)
                            } else {
                                None
                            }
                        });
                        let should_consume =
                            active_quote.is_some() || must_consume_next || word.contains('=');
                        if should_consume {
                            self.emit_secret_word(word, &mut out);
                            if let Some(quote) = active_quote {
                                mode = if word_closes_quote(word, quote) {
                                    LineScrubMode::Normal
                                } else {
                                    LineScrubMode::ExpectCookieValue {
                                        closing_quote: Some(quote),
                                        must_consume_next: true,
                                    }
                                };
                            } else {
                                mode = LineScrubMode::ExpectCookieValue {
                                    closing_quote: None,
                                    must_consume_next: word_ends_with_semicolon(word),
                                };
                            }
                            continue;
                        }
                        mode = LineScrubMode::Normal;
                    }
                    LineScrubMode::Normal => {}
                }

                if let Some(header_match) = detect_header_word(word) {
                    match header_match {
                        HeaderWordMatch::StandaloneHeader {
                            is_cookie,
                            opening_quote,
                        } => {
                            out.push_str(word);
                            mode = if is_cookie {
                                LineScrubMode::ExpectCookieValue {
                                    closing_quote: opening_quote,
                                    must_consume_next: true,
                                }
                            } else {
                                LineScrubMode::ExpectAuthValue {
                                    closing_quote: opening_quote,
                                }
                            };
                            continue;
                        }
                        HeaderWordMatch::InlineHeader {
                            prefix,
                            value,
                            is_cookie,
                            opening_quote,
                            value_quote_closed,
                        } => {
                            out.push_str(prefix);
                            if !is_cookie && is_auth_scheme_word(value) {
                                out.push_str(value);
                                mode = if value_quote_closed {
                                    LineScrubMode::Normal
                                } else {
                                    LineScrubMode::ExpectAuthValue {
                                        closing_quote: opening_quote,
                                    }
                                };
                            } else {
                                self.emit_secret_word(value, &mut out);
                                if value_quote_closed {
                                    mode = LineScrubMode::Normal;
                                } else if is_cookie {
                                    if let Some(quote) = opening_quote {
                                        mode = LineScrubMode::ExpectCookieValue {
                                            closing_quote: Some(quote),
                                            must_consume_next: true,
                                        };
                                    } else {
                                        mode = LineScrubMode::ExpectCookieValue {
                                            closing_quote: None,
                                            must_consume_next: word_ends_with_semicolon(value),
                                        };
                                    }
                                } else if let Some(quote) = opening_quote {
                                    mode = LineScrubMode::ExpectAuthValue {
                                        closing_quote: Some(quote),
                                    };
                                }
                            }
                            continue;
                        }
                        HeaderWordMatch::AuthScheme { opening_quote } => {
                            out.push_str(word);
                            mode = LineScrubMode::ExpectAuthValue {
                                closing_quote: opening_quote,
                            };
                            continue;
                        }
                    }
                }

                let scrubbed = self.scrub_single_token(
                    word,
                    known_usernames,
                    known_hostnames,
                    known_repos,
                    false,
                );
                out.push_str(&scrubbed);
            }
        }

        out
    }

    fn emit_secret_word(&mut self, word: &str, out: &mut String) {
        self.stats.credentials_scrubbed = self.stats.credentials_scrubbed.saturating_add(1);
        let (lead, core, trail) = peel_punctuation(word);
        let token = self.pseudonym(PseudonymCategory::Secret, core);
        out.push_str(lead);
        out.push_str(&token);
        out.push_str(trail);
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
        // 1. URLs FIRST so URLs carrying `?token=...`, `/secret-billing?page=1`, or
        //    `?next=https://...` never bypass URL scrubbing via `split_once('=')`.
        if looks_like_url(core) {
            return self.scrub_url(core);
        }

        // 2. Known credential token prefixes (`ghp_`, `sk-`, `AKIA`, `AIza`, JWT, etc.).
        if is_secret_token(core) {
            self.stats.credentials_scrubbed = self.stats.credentials_scrubbed.saturating_add(1);
            return self.pseudonym(PseudonymCategory::Secret, core);
        }

        // 3. Query-string tokens (`?next=https://...&token=abc` or
        //    `login?next=https://...&token=abc`) so embedded URLs and query secrets are always
        //    scrubbed even when preceded by a relative path segment.
        if let Some((before_q, query_body)) = core.split_once('?') {
            if query_body.contains('=') {
                let scrubbed_query = self.scrub_query_params(
                    query_body,
                    known_usernames,
                    known_hostnames,
                    known_repos,
                    strict_shell_arg,
                );
                if before_q.is_empty() {
                    return format!("?{scrubbed_query}");
                }
                let scrubbed_head = self.scrub_core_token(
                    before_q,
                    known_usernames,
                    known_hostnames,
                    known_repos,
                    strict_shell_arg,
                );
                return format!("{scrubbed_head}?{scrubbed_query}");
            }
        }

        // 4. Key=Value assignments where `key` is strictly a valid identifier or CLI flag.
        if let Some((key, val)) = core.split_once('=') {
            if is_assignment_key(key) && !val.is_empty() {
                return self.scrub_key_value_pair(
                    key,
                    val,
                    known_usernames,
                    known_hostnames,
                    known_repos,
                    strict_shell_arg,
                );
            }
        }

        // 4b. Colon-prefixed inline URLs (`endpoint:https://user:pass@host/path`).
        if let Some((prefix, rest)) = core.split_once(':') {
            if !prefix.is_empty() && looks_like_url(rest) {
                let scrubbed_url = self.scrub_url(rest);
                return format!("{prefix}:{scrubbed_url}");
            }
        }

        // 4c. Compact JSON `"key":"value"` or `'key':'value'` pairs inside free text.
        for sep in ["\":\"", "':'"] {
            if let Some((key_part, val_part)) = core.split_once(sep) {
                if !key_part.is_empty() && !val_part.is_empty() {
                    let scrubbed_val = self.scrub_core_token(
                        val_part,
                        known_usernames,
                        known_hostnames,
                        known_repos,
                        strict_shell_arg,
                    );
                    return format!("{key_part}{sep}{scrubbed_val}");
                }
            }
        }

        // 5. Email addresses (`alice@corp.example.com`) and SSH user@host targets.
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

        // 6. IPv4 and IPv6 addresses (including optional `:port` or `/cidr`).
        if let Some((ip_prefix, ip_part, suffix)) = split_ip_token(core) {
            self.stats.ips_scrubbed = self.stats.ips_scrubbed.saturating_add(1);
            let mapped = self.pseudonym(PseudonymCategory::Ip, ip_part);
            return format!("{ip_prefix}{mapped}{suffix}");
        }

        // 7. Filesystem paths (Unix absolute, `~/...`, Windows drive paths).
        if looks_like_filesystem_path(core) {
            return self.scrub_path(core);
        }

        // 8. Explicitly configured known usernames, hostnames, and repository names.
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

        // 9. FQDN hostnames (`prod-db-01.internal.corp`, optionally with `:port`).
        if let Some((host, port_suffix)) = split_hostname_with_port(core, 3) {
            self.stats.hostnames_scrubbed = self.stats.hostnames_scrubbed.saturating_add(1);
            let mapped = self.pseudonym(PseudonymCategory::Host, host);
            return format!("{mapped}{port_suffix}");
        }

        if strict_shell_arg {
            return self.pseudonym(PseudonymCategory::Placeholder, core);
        }
        core.to_owned()
    }

    fn scrub_key_value_pair(
        &mut self,
        key: &str,
        val: &str,
        known_usernames: &[String],
        known_hostnames: &[String],
        known_repos: &[String],
        strict_shell_arg: bool,
    ) -> String {
        if is_secret_assignment_key(key) {
            self.stats.credentials_scrubbed = self.stats.credentials_scrubbed.saturating_add(1);
            let (open_q, inner, close_q) = peel_outer_quotes(val);
            let token = self.pseudonym(PseudonymCategory::Secret, inner);
            return format!("{key}={open_q}{token}{close_q}");
        }
        if !looks_like_url(val) && val.contains('&') && val.contains('=') {
            let scrubbed_val = self.scrub_query_params(
                val,
                known_usernames,
                known_hostnames,
                known_repos,
                strict_shell_arg,
            );
            return format!("{key}={scrubbed_val}");
        }
        let scrubbed_val = self.scrub_single_token(
            val,
            known_usernames,
            known_hostnames,
            known_repos,
            strict_shell_arg,
        );
        format!("{key}={scrubbed_val}")
    }

    fn scrub_query_params(
        &mut self,
        query: &str,
        known_usernames: &[String],
        known_hostnames: &[String],
        known_repos: &[String],
        strict_shell_arg: bool,
    ) -> String {
        let mut parts = Vec::new();
        for segment in query.split('&') {
            if let Some((key, val)) = segment.split_once('=') {
                if is_assignment_key(key) && !val.is_empty() {
                    parts.push(self.scrub_key_value_pair(
                        key,
                        val,
                        known_usernames,
                        known_hostnames,
                        known_repos,
                        strict_shell_arg,
                    ));
                    continue;
                }
            }
            parts.push(self.scrub_single_token(
                segment,
                known_usernames,
                known_hostnames,
                known_repos,
                strict_shell_arg,
            ));
        }
        parts.join("&")
    }
}

fn split_compact_json_segments(word: &str) -> Vec<&str> {
    if !word.contains("\":") && !word.contains("':") {
        return vec![word];
    }
    let bytes = word.as_bytes();
    let mut segments = Vec::new();
    let mut seg_start: usize = 0;
    let mut idx: usize = 0;
    while idx < bytes.len() {
        let cur = bytes.get(idx).copied();
        let next = bytes.get(idx.saturating_add(1)).copied();
        let prev = idx.checked_sub(1).and_then(|pos| bytes.get(pos).copied());
        let break_after = (cur == Some(b',') && matches!(next, Some(b'"' | b'\'')))
            || (cur == Some(b':')
                && matches!(prev, Some(b'"' | b'\''))
                && matches!(next, Some(b'{' | b'[')));
        if break_after {
            let split_at = idx.saturating_add(1);
            if let Some(chunk) = word.get(seg_start..split_at) {
                if !chunk.is_empty() {
                    segments.push(chunk);
                }
                seg_start = split_at;
            }
        }
        idx = idx.saturating_add(1);
    }
    if let Some(tail) = word.get(seg_start..) {
        if !tail.is_empty() {
            segments.push(tail);
        }
    }
    if segments.is_empty() {
        segments.push(word);
    }
    segments
}
