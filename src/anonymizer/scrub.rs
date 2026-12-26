//! Deterministic salted pseudonym tables and PII/credential scrubbers for [`crate::anonymizer`].

use std::collections::HashMap;

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::{
    anonymizer::patterns::{
        HeaderWordMatch, detect_header_word, extract_drive_prefix, find_bounded_identifier,
        is_assignment_key, is_auth_scheme_word, is_code_delimiter, is_generic_segment,
        is_plain_literal, is_secret_assignment_key, is_secret_token, is_sensitive_header_name,
        leading_open_quote, looks_like_email, looks_like_filesystem_path, looks_like_url,
        peel_outer_quotes, peel_punctuation, quote_open_before, split_hostname_with_port,
        split_ip_token, split_known_extension, split_secret_assignment, split_secret_name,
        split_user_at_host, starts_with_separator, url_authority_has_userinfo,
        value_starts_and_closes_quote, word_closes_quote, word_ends_with_semicolon,
    },
    error::split_compact_json_segments,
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

/// Where the value of a secret ends.
#[derive(Clone, Copy)]
enum SecretValueEnd {
    Word,
    Quote(char),
    Line,
}

enum LineScrubMode {
    Normal,
    /// The name of a secret came, and its separator is the next word.
    ExpectSecretSeparator(SecretValueEnd),
    ExpectSecretValue(SecretValueEnd),
    /// The rest of an unquoted passphrase, up to a comment.
    PassphraseTail,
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

        let mut starts_line = true;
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
            let is_first_word = starts_line;
            // List and diff markers do not count as words.
            starts_line = starts_line && matches!(raw_word, "-" | "+");

            for word in split_compact_json_segments(raw_word) {
                match mode {
                    LineScrubMode::ExpectSecretSeparator(end) => {
                        let value = word.trim_start_matches([':', '=', '>']);
                        let separator_len = word.len().saturating_sub(value.len());
                        out.push_str(word.get(..separator_len).unwrap_or_default());
                        mode = self.scrub_secret_value(value, end, &mut out);
                        continue;
                    }
                    LineScrubMode::ExpectSecretValue(end) => {
                        mode = self.scrub_secret_value(word, end, &mut out);
                        continue;
                    }
                    LineScrubMode::PassphraseTail if !word.starts_with('#') => {
                        self.emit_secret_word(word, &mut out);
                        continue;
                    }
                    LineScrubMode::PassphraseTail => mode = LineScrubMode::Normal,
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

                if let Some(assignment) = split_secret_assignment(word) {
                    out.push_str(&self.scrub_single_token(
                        assignment.head,
                        known_usernames,
                        known_hostnames,
                        known_repos,
                        false,
                    ));
                    out.push_str(assignment.name);
                    let end = if assignment.value.is_empty() {
                        secret_value_end(assignment.head, assignment.name, is_first_word)
                    } else {
                        secret_value_end(assignment.head, assignment.name, false)
                    };
                    mode = self.scrub_secret_value(assignment.value, end, &mut out);
                    continue;
                }
                let bare_name = split_secret_name(word)
                    .filter(|_| word.len() == raw_word.len() && starts_with_separator(rest));
                if let Some((head, name)) = bare_name {
                    out.push_str(&self.scrub_single_token(
                        head,
                        known_usernames,
                        known_hostnames,
                        known_repos,
                        false,
                    ));
                    out.push_str(name);
                    mode = LineScrubMode::ExpectSecretSeparator(secret_value_end(
                        head,
                        name,
                        is_first_word,
                    ));
                    continue;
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

    /// Replace `word`, a part of the value of a secret, and return what comes after it. The word
    /// is empty if the value has not started yet.
    fn scrub_secret_value(
        &mut self,
        word: &str,
        end: SecretValueEnd,
        out: &mut String,
    ) -> LineScrubMode {
        if word.is_empty() {
            return LineScrubMode::ExpectSecretValue(end);
        }

        let end = match (end, leading_open_quote(word)) {
            (SecretValueEnd::Word | SecretValueEnd::Line, Some(quote)) => {
                SecretValueEnd::Quote(quote)
            }
            (SecretValueEnd::Line, None) if value_starts_and_closes_quote(word) => {
                SecretValueEnd::Word
            }
            _ => end,
        };
        let is_scheme = is_auth_scheme_word(word);
        if is_scheme || is_plain_literal(word) {
            out.push_str(word);
        } else {
            self.emit_secret_word(word, out);
        }

        match end {
            SecretValueEnd::Quote(quote) if word_closes_quote(word, quote) => LineScrubMode::Normal,
            SecretValueEnd::Quote(_) => LineScrubMode::ExpectSecretValue(end),
            SecretValueEnd::Word | SecretValueEnd::Line if is_scheme => {
                LineScrubMode::ExpectSecretValue(end)
            }
            SecretValueEnd::Word => LineScrubMode::Normal,
            SecretValueEnd::Line => LineScrubMode::PassphraseTail,
        }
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

        // 2b. Compact JSON `"key":"value"` or `'key':'value'` pairs inside free text (before
        //     query-string splitting so URLs with query parameters inside JSON stay intact).
        for sep in ["\":\"", "':'"] {
            if let Some((key_part, val_part)) = core.split_once(sep) {
                if !key_part.is_empty() && !val_part.is_empty() {
                    if (!key_part.to_ascii_lowercase().ends_with("_tokens")
                        && is_secret_assignment_key(key_part))
                        || is_sensitive_header_name(key_part)
                    {
                        self.stats.credentials_scrubbed =
                            self.stats.credentials_scrubbed.saturating_add(1);
                        let token = self.pseudonym(PseudonymCategory::Secret, val_part);
                        return format!("{key_part}{sep}{token}");
                    }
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

        // 10. Names, strings and paths inside code, as in `open("/home/alice/x")`.
        if core.contains(is_code_delimiter) {
            let mut out = String::with_capacity(core.len());
            for piece in core.split_inclusive(is_code_delimiter) {
                let body = piece.strip_suffix(is_code_delimiter).unwrap_or(piece);
                out.push_str(&self.scrub_single_token(
                    body,
                    known_usernames,
                    known_hostnames,
                    known_repos,
                    false,
                ));
                out.push_str(piece.get(body.len()..).unwrap_or_default());
            }
            return out;
        }

        // 11. Known names inside a longer word, as in `alice:staff`. A hostname often holds the
        //     username, so it goes first.
        let mut text = core.to_owned();
        for (category, names) in [
            (PseudonymCategory::Host, known_hostnames),
            (PseudonymCategory::Repo, known_repos),
            (PseudonymCategory::User, known_usernames),
        ] {
            for name in names {
                text = self.scrub_embedded_name(text, name, category);
            }
        }
        text
    }

    /// Replace every separate occurrence of `name` in `text`, in any ASCII case.
    fn scrub_embedded_name(
        &mut self,
        text: String,
        name: &str,
        category: PseudonymCategory,
    ) -> String {
        if name.is_empty() {
            return text;
        }
        // ASCII case does not change the length, so positions in both texts are the same.
        let haystack = text.to_ascii_lowercase();
        let needle = name.to_ascii_lowercase();
        let mut out = String::new();
        let mut copied = 0;
        while let Some(start) = find_bounded_identifier(&haystack, &needle, copied) {
            out.push_str(text.get(copied..start).unwrap_or_default());
            out.push_str(&self.pseudonym(category, name));
            copied = start.saturating_add(needle.len());
            let count = match category {
                PseudonymCategory::Host => &mut self.stats.hostnames_scrubbed,
                PseudonymCategory::Repo => &mut self.stats.repos_scrubbed,
                _ => &mut self.stats.usernames_scrubbed,
            };
            *count = count.saturating_add(1);
        }
        if copied == 0 {
            return text;
        }
        out.push_str(text.get(copied..).unwrap_or_default());
        out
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

/// Where the value of the secret `name` ends. An unquoted passphrase in a YAML or INI line can
/// have several words.
fn secret_value_end(head: &str, name: &str, is_first_word: bool) -> SecretValueEnd {
    if let Some(quote) = quote_open_before(head, name) {
        return SecretValueEnd::Quote(quote);
    }
    let is_whole_line = is_first_word && (head.is_empty() || head.ends_with(':'));
    if is_whole_line && name.to_ascii_lowercase().contains("pass") {
        SecretValueEnd::Line
    } else {
        SecretValueEnd::Word
    }
}
