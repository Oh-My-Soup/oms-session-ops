# oms-session-ops

Standalone opt-in session operations and host-management crate for [OMS](https://github.com/Oh-My-Soup/oms-next).

## Subsystems

`oms-session-ops` is organized into seven modular, pure-Rust subsystems:

1. **`importers`** — Bounded JSONL/JSON session importers for Claude Code (`@claude`), OpenAI Codex (`@codex`), and Antigravity (`@agy`), normalizing user, assistant, reasoning, bash, compaction, and paired tool-call/tool-result messages while preserving timestamps and conversation branch trees.
2. **`export_html`** — Self-contained offline themed HTML session viewer featuring dark/light/auto CSS custom-property palettes, interactive collapsible tool cards, a branch tree switcher, a subagent trace timeline, strict context-aware HTML/attribute/CSS/script-JSON escaping, and zero external CDN requests. The file holds the whole transcript, so only its owner can read it. Anonymize a session before you export it for others.
3. **`anonymizer`** — Deterministic allowlist-based session anonymizer (`/dump [all|anon]`, `oms anonymize`) that scrubs paths, usernames, hostnames, emails, IPv4/IPv6 addresses, URLs, and credentials using stable HMAC-SHA256 salted pseudonyms (`user_1`, `repo_1`, `host_1`, `email_1@example.invalid`, `ip_1`, `url_1`, `secret_1`), while tokenizing unknown JSON fields into opaque markers.
4. **`archive`** — Incremental SQLite FTS5 `transcripts.db` indexer and cross-project search engine supporting idempotent session indexing, byte-offset JSONL tailing, BM25-ranked snippet highlighting, and project/date/role filters inside an owner-private `0600` WAL database.
5. **`service_host`** — Persistent PTY terminal service manifest and unit generator for Linux `systemd --user`, macOS `launchd` LaunchAgent plists, and Windows `WinSW` v2 XML (`oms service install|start|stop|status|uninstall`, `--standalone`), with strict platform-specific escaping and pinned `WinSW` SHA-256 verification.
6. **`updater`** — SHA-256 verified GitHub Releases self-updater (`oms update`) with release manifest validation, package-manager ownership detection (`brew`, `mise`, `nix`, `bun`, `npm`), per-hop `oms_contracts::RedirectPolicy` enforcement (`DenyAll` or explicit GitHub asset host allowlist), constant-time digest verification, and atomic executable replacement.
7. **`skills`** — Confined `SkillRegistryManager` (`oms skill list|inspect|enable|disable|install|remove`) managing local and verified skill bundles strictly beneath a confined `~/.oms/skills/` root with `SKILL.md` frontmatter validation, script-approval gates, and canonical SHA-256 bundle integrity verification. `remove` never touches a folder that the registry did not install, and `install` replaces one only with `--overwrite`.

## RFC-0001 / RFC-0002 Security Model

- **`#![forbid(unsafe_code)]`**: Zero `unsafe` across every module (`CS-15`, `CS-64`).
- **Checked Math & Explicit Bounds**: `#![warn(clippy::arithmetic_side_effects)]` with checked/saturating arithmetic (`CS-36`) and explicit byte, line, message, branch, query, file-count, and response ceilings (`CS-37`).
- **Typed Identifiers & Fail-Closed Validation**: Validated domain wrappers (`ImportedSessionId`, `ImportedMessageId`, `ImportedBranchId`, `ServiceId`, `SkillName`) reject traversal segments, control bytes, flag injection, and Windows reserved device names (`CS-27`, `CS-34`).
- **Secret Hygiene**: `SecretSalt` redacts its bytes in `Debug`/`Display`; `ServiceManifest` redacts secret environment values in `Debug`; `SessionOpsError` scrubs authorization headers, URL userinfo, signed query secrets, and known token prefixes in both `Debug` and `Display`; the anonymizer keys its lookup map exclusively on salted HMAC-SHA256 digests so raw PII is never stored in table keys (`CS-54`, `CS-56`, `R19`).
- **Zero-XSS Offline HTML**: Context-aware escaping for HTML text, attributes, `<script type="application/json">` (`\u003c`, `\u003e`, `\u0026`, `\u2028`, `\u2029`), validated CSS tokens, strict `Content-Security-Policy`, and DOM-safe inline viewer logic (never passing session data to `innerHTML`).
- **Private Storage & Confinement**: `TranscriptArchive` creates owner-private `0600` databases via `oms-platform-user::private`; `SkillRegistryManager` confines all installs, walks, inspections, and removals via `oms-platform-fs-safe::{ConfinedRoot, WorkspaceBoundary}` while refusing symlinks.
- **Redirect & Integrity Hardening**: The self-updater enforces HTTPS-only URLs, per-hop `RedirectPolicy` validation, strips `Authorization`, `Proxy-Authorization`, `Cookie`, and `X-Api-Key` headers across origins (`RFC-0001 B5`), and refuses unverified, draft, off-channel, size-mismatched, or SHA-256-mismatched binaries before touching the installed executable.

## Development

Requires Rust `1.100.1` with `oms-contracts` and `oms-platform` checked out alongside this repository.

```bash
cargo test --all-features
```

## License

[MIT](LICENSE)
