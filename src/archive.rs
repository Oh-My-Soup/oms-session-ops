//! Incremental SQLite FTS5 `transcripts.db` indexer and cross-project search engine.
//!
//! Creates and maintains a private `0600` SQLite WAL database via `oms-platform-user::private`,
//! supports idempotent [`TranscriptArchive::index_session`] and byte-offset incremental
//! [`TranscriptArchive::index_jsonl_file`] indexing, and executes sanitized FTS5 searches with
//! snippet highlighting and project/date/role filters (`CS-34`, `CS-37`).

mod files;

use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

use oms_contracts::ContentDigest;
use rusqlite::{Connection, OptionalExtension, limits::Limit, params};
use serde::{Deserialize, Serialize};

use crate::{
    archive::files::{enable_wal_bounded, prepare_private_sqlite_db, restrict_sqlite_sidecars},
    error::SessionOpsError,
    importers::{
        ImportLimits, ImportMetadataHint, ensure_foreign_import_source, import_session_from_str,
        open_regular_file_no_symlinks,
    },
    types::{
        ForeignSource, ImportedMessage, ImportedMessageId, ImportedSession, ImportedSessionId,
        MAX_IDENTIFIER_LEN, MessageRole,
    },
};

/// Default search hit ceiling returned by [`TranscriptArchive::search_archive`].
pub const DEFAULT_SEARCH_LIMIT: usize = 20;
/// Hard ceiling on search results per query (`CS-37`).
pub const MAX_SEARCH_LIMIT: usize = 200;
/// Maximum byte length of a search query string (`CS-37`).
pub const MAX_SEARCH_QUERY_BYTES: usize = 1_024;
/// Maximum number of individual search terms parsed from a query (`CS-37`).
pub const MAX_SEARCH_TERMS: usize = 32;
/// Maximum snippet highlight marker byte length (`CS-37`).
pub const MAX_HIGHLIGHT_MARKER_BYTES: usize = 32;

const ARCHIVE_SCHEMA_DDL: &str = "
PRAGMA busy_timeout = 5000;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY,
    session_id TEXT NOT NULL,
    source TEXT NOT NULL,
    project_cwd TEXT NOT NULL,
    title TEXT NOT NULL,
    file_path TEXT UNIQUE,
    indexed_offset INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL,
    modified_at_ms INTEGER NOT NULL,
    message_count INTEGER NOT NULL DEFAULT 0,
    content_digest TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_project ON sessions(project_cwd);
CREATE INDEX IF NOT EXISTS idx_sessions_modified ON sessions(modified_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_session ON sessions(session_id);
-- A session can span several files (Claude subagents), so only `file_path` is unique for them.
CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_without_file
    ON sessions(session_id) WHERE file_path IS NULL;

CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY,
    session_row_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    message_id TEXT NOT NULL,
    role TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    text TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_row_id);
CREATE INDEX IF NOT EXISTS idx_messages_timestamp ON messages(timestamp_ms DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    text,
    content='messages',
    content_rowid='id',
    tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS messages_ai AFTER INSERT ON messages BEGIN
    INSERT INTO messages_fts(rowid, text) VALUES (new.id, new.text);
END;

CREATE TRIGGER IF NOT EXISTS messages_ad AFTER DELETE ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, text) VALUES ('delete', old.id, old.text);
END;

CREATE TRIGGER IF NOT EXISTS messages_au AFTER UPDATE ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, text) VALUES ('delete', old.id, old.text);
    INSERT INTO messages_fts(rowid, text) VALUES (new.id, new.text);
END;
";

/// Report returned by [`TranscriptArchive::index_session`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexSessionReport {
    /// Indexed session identifier.
    pub session_id: ImportedSessionId,
    /// Number of text messages written to the FTS5 index.
    pub messages_indexed: usize,
    /// True when the session digest matched what was already stored and re-indexing was skipped.
    pub skipped_unchanged: bool,
}

/// Report returned by [`TranscriptArchive::index_jsonl_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexFileReport {
    /// Session identifier associated with the file.
    pub session_id: ImportedSessionId,
    /// Byte offset reached in the JSONL file after indexing.
    pub indexed_offset: u64,
    /// Newly indexed messages added during this pass.
    pub messages_added: usize,
    /// True when the file was re-indexed from offset 0 (initial pass or truncation).
    pub full_reindex: bool,
    /// True when the file had no new bytes since the previous pass.
    pub skipped_unchanged: bool,
}

/// Search parameters for [`TranscriptArchive::search_archive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveSearchQuery {
    /// Free-text search terms matched across indexed messages (AND word-prefix semantics).
    pub query: String,
    /// Optional exact project working directory filter.
    pub project_cwd: Option<String>,
    /// Optional inclusive start timestamp filter (Unix epoch milliseconds).
    pub since_ms: Option<i64>,
    /// Optional exclusive end timestamp filter (Unix epoch milliseconds).
    pub until_ms: Option<i64>,
    /// Optional role filter (`User`, `Assistant`, etc.).
    pub role: Option<MessageRole>,
    /// Maximum number of hits returned (clamped to [`MAX_SEARCH_LIMIT`]).
    pub limit: usize,
    /// Opening highlight tag emitted around matched tokens (default `<mark>`).
    pub highlight_open: String,
    /// Closing highlight tag emitted around matched tokens (default `</mark>`).
    pub highlight_close: String,
}

impl ArchiveSearchQuery {
    /// Construct a cross-project query with safe defaults.
    pub fn new(query: impl Into<String>) -> Self {
        Self {
            query: query.into(),
            project_cwd: None,
            since_ms: None,
            until_ms: None,
            role: None,
            limit: DEFAULT_SEARCH_LIMIT,
            highlight_open: "<mark>".to_owned(),
            highlight_close: "</mark>".to_owned(),
        }
    }
}

/// A single FTS5 search hit returned by [`TranscriptArchive::search_archive`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArchiveSearchHit {
    /// Matching session identifier.
    pub session_id: ImportedSessionId,
    /// Originating source of the session.
    pub source: ForeignSource,
    /// Project working directory of the session.
    pub project_cwd: String,
    /// Session title (or session ID when untitled).
    pub title: String,
    /// Matching message identifier.
    pub message_id: ImportedMessageId,
    /// Role of the matching message.
    pub role: MessageRole,
    /// Timestamp of the matching message in Unix epoch ms.
    pub timestamp_ms: i64,
    /// Highlighted snippet excerpt surrounding matched terms.
    pub snippet: String,
    /// SQLite FTS5 BM25 relevance score (lower / more negative means stronger match).
    pub rank: f64,
}

/// Per-project summary returned by [`TranscriptArchive::list_projects`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveProjectSummary {
    /// Recorded project working directory.
    pub project_cwd: String,
    /// Total indexed sessions under this project.
    pub session_count: usize,
    /// Total indexed messages under this project.
    pub message_count: usize,
    /// Latest session modification timestamp in Unix epoch ms.
    pub last_modified_ms: i64,
}

/// Aggregate archive statistics returned by [`TranscriptArchive::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveStats {
    /// Total indexed sessions.
    pub session_count: usize,
    /// Total indexed messages.
    pub message_count: usize,
    /// Distinct indexed projects.
    pub project_count: usize,
}

/// Incremental SQLite FTS5 session transcript archive (`transcripts.db`).
pub struct TranscriptArchive {
    conn: Connection,
}

impl std::fmt::Debug for TranscriptArchive {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TranscriptArchive")
            .finish_non_exhaustive()
    }
}

impl TranscriptArchive {
    /// Open or create a private `0600` SQLite FTS5 archive database at `db_path`.
    ///
    /// Refuses symlinks and non-regular files at `db_path`, its ancestor directories, and SQLite
    /// sidecars (`-wal`, `-shm`, `-journal`), creates missing database files atomically with
    /// owner-only permissions without opening existing database descriptors, and restricts created
    /// sidecars fail-closed (`CS-34`, `CS-49`).
    pub fn open(db_path: &Path) -> Result<Self, SessionOpsError> {
        prepare_private_sqlite_db(db_path)?;

        let conn = Connection::open(db_path)?;
        configure_connection(&conn, true)?;
        restrict_sqlite_sidecars(db_path)?;
        Ok(Self { conn })
    }

    /// Open an ephemeral in-memory FTS5 archive (useful for tests or transient indexing).
    pub fn open_in_memory() -> Result<Self, SessionOpsError> {
        let conn = Connection::open_in_memory()?;
        configure_connection(&conn, false)?;
        Ok(Self { conn })
    }

    /// Close the underlying SQLite connection explicitly (recommended on Windows before removing
    /// temporary directories).
    pub fn close(self) -> Result<(), SessionOpsError> {
        self.conn
            .close()
            .map_err(|(_, err)| SessionOpsError::from(err))
    }

    /// Incrementally index a normalized [`ImportedSession`].
    ///
    /// If the session is already stored with the same canonical content digest, indexing is skipped
    /// cleanly (`skipped_unchanged == true`).
    pub fn index_session(
        &mut self,
        session: &ImportedSession,
    ) -> Result<IndexSessionReport, SessionOpsError> {
        self.index_session_inner(session, None, false)
    }

    fn index_session_inner(
        &mut self,
        session: &ImportedSession,
        file_binding: Option<(&str, i64)>,
        force_reindex: bool,
    ) -> Result<IndexSessionReport, SessionOpsError> {
        let digest = compute_session_digest(session);
        let existing: Option<(i64, String, i64)> = self
            .conn
            .query_row(
                "SELECT id, content_digest, message_count FROM sessions
                 WHERE session_id = ?1 AND file_path IS ?2",
                params![session.id.as_str(), file_binding.map(|(path, _)| path)],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;

        if !force_reindex {
            if let Some((_, stored_digest, stored_count)) = &existing {
                if stored_digest == digest.as_hex() {
                    return Ok(IndexSessionReport {
                        session_id: session.id.clone(),
                        messages_indexed: usize::try_from(*stored_count).unwrap_or(0),
                        skipped_unchanged: true,
                    });
                }
            }
        }

        let project_cwd = session.cwd.as_deref().unwrap_or("");
        let title = session
            .title
            .as_deref()
            .filter(|val| !val.trim().is_empty())
            .unwrap_or(session.id.as_str());

        let tx = self.conn.transaction()?;
        if let Some((path_key, _)) = file_binding {
            // Remove any prior session row bound to `file_path` under a different `session_id`
            // so rewriting a file with a new session ID never hits a UNIQUE constraint or leaves
            // orphaned messages behind.
            tx.execute(
                "DELETE FROM sessions WHERE file_path = ?1 AND session_id != ?2",
                params![path_key, session.id.as_str()],
            )?;
        }

        let session_row_id: i64 = if let Some((row_id, _, _)) = existing {
            tx.execute(
                "DELETE FROM messages WHERE session_row_id = ?1",
                params![row_id],
            )?;
            if let Some((path_key, db_offset)) = file_binding {
                tx.execute(
                    "UPDATE sessions
                     SET source = ?2, project_cwd = ?3, title = ?4, created_at_ms = ?5,
                         modified_at_ms = ?6, content_digest = ?7, file_path = ?8,
                         indexed_offset = ?9
                     WHERE id = ?1",
                    params![
                        row_id,
                        session.source.slug(),
                        project_cwd,
                        title,
                        session.created_at_ms,
                        session.modified_at_ms,
                        digest.as_hex(),
                        path_key,
                        db_offset
                    ],
                )?;
            } else {
                tx.execute(
                    "UPDATE sessions
                     SET source = ?2, project_cwd = ?3, title = ?4, created_at_ms = ?5,
                         modified_at_ms = ?6, content_digest = ?7
                     WHERE id = ?1",
                    params![
                        row_id,
                        session.source.slug(),
                        project_cwd,
                        title,
                        session.created_at_ms,
                        session.modified_at_ms,
                        digest.as_hex()
                    ],
                )?;
            }
            row_id
        } else {
            let (bound_path, bound_offset) = match file_binding {
                Some((path_key, db_offset)) => (Some(path_key), db_offset),
                None => (None, 0),
            };
            tx.execute(
                "INSERT INTO sessions (
                     session_id, source, project_cwd, title, file_path, indexed_offset,
                     created_at_ms, modified_at_ms, message_count, content_digest
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9)",
                params![
                    session.id.as_str(),
                    session.source.slug(),
                    project_cwd,
                    title,
                    bound_path,
                    bound_offset,
                    session.created_at_ms,
                    session.modified_at_ms,
                    digest.as_hex()
                ],
            )?;
            tx.last_insert_rowid()
        };

        let mut indexed_count: usize = 0;
        {
            let mut insert_msg = tx.prepare(
                "INSERT INTO messages (session_row_id, message_id, role, timestamp_ms, text)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for message in &session.messages {
                if message.is_meta {
                    continue;
                }
                let text = message.plain_text();
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    continue;
                }
                insert_msg.execute(params![
                    session_row_id,
                    message.id.as_str(),
                    message.role.as_str(),
                    message.timestamp_ms,
                    trimmed
                ])?;
                indexed_count = indexed_count
                    .checked_add(1)
                    .ok_or(SessionOpsError::ArithmeticOverflow("archive_indexed_count"))?;
            }
        }

        let count_i64 = i64::try_from(indexed_count)
            .map_err(|_| SessionOpsError::ArithmeticOverflow("archive_indexed_count"))?;
        tx.execute(
            "UPDATE sessions SET message_count = ?2 WHERE id = ?1",
            params![session_row_id, count_i64],
        )?;
        tx.commit()?;

        Ok(IndexSessionReport {
            session_id: session.id.clone(),
            messages_indexed: indexed_count,
            skipped_unchanged: false,
        })
    }

    /// Incrementally tail and index a JSONL transcript file on disk by byte offset.
    ///
    /// - Skips completely when the file size matches the recorded `indexed_offset`.
    /// - Appends only newly written complete newline-terminated lines when the file grew.
    /// - Re-indexes from offset `0` cleanly when the file shrank or was rewritten.
    /// - Stores nothing, also no offset, when no message was found, so that a later pass with the
    ///   right `source` reads the same bytes again.
    /// - Opens the target without following symlinks at the file or its parent directories
    ///   (`CS-34`) and enforces [`ImportLimits`] (`CS-37`).
    /// - Rejects [`ForeignSource::Oms`] fail-closed; native OMS sessions should be indexed via
    ///   [`Self::index_session`].
    pub fn index_jsonl_file(
        &mut self,
        source: ForeignSource,
        file_path: &Path,
        limits: &ImportLimits,
    ) -> Result<IndexFileReport, SessionOpsError> {
        ensure_foreign_import_source(source)?;
        let (mut file, file_size) = open_regular_file_no_symlinks(file_path)?;
        let max_u64 = u64::try_from(limits.max_input_bytes).unwrap_or(u64::MAX);
        if file_size > max_u64 {
            return Err(SessionOpsError::LimitExceeded {
                resource: "archive_file_bytes",
                observed: file_size,
                max: max_u64,
            });
        }

        // One file must keep one key, however its path was written.
        let path_key = fs::canonicalize(file_path)?.to_string_lossy().into_owned();
        let existing: Option<(i64, String, i64, String)> = self
            .conn
            .query_row(
                "SELECT id, session_id, indexed_offset, content_digest
                 FROM sessions WHERE file_path = ?1",
                params![&path_key],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;

        if let Some((row_id, stored_session_id, stored_offset, stored_digest)) = existing {
            let stored_u64 = u64::try_from(stored_offset).unwrap_or(0);
            if file_size == stored_u64 {
                return Ok(IndexFileReport {
                    session_id: ImportedSessionId::new(stored_session_id)?,
                    indexed_offset: stored_u64,
                    messages_added: 0,
                    full_reindex: false,
                    skipped_unchanged: true,
                });
            }
            if file_size > stored_u64 {
                let delta_bytes = file_size.saturating_sub(stored_u64);
                file.seek(SeekFrom::Start(stored_u64))?;
                let mut chunk = Vec::new();
                file.by_ref().take(delta_bytes).read_to_end(&mut chunk)?;

                let complete_len = last_newline_offset(&chunk);
                if complete_len == 0 {
                    return Ok(IndexFileReport {
                        session_id: ImportedSessionId::new(stored_session_id)?,
                        indexed_offset: stored_u64,
                        messages_added: 0,
                        full_reindex: false,
                        skipped_unchanged: true,
                    });
                }
                let complete_slice = chunk.get(0..complete_len).unwrap_or(&[]);
                let delta_text = std::str::from_utf8(complete_slice).map_err(|err| {
                    SessionOpsError::Parse(format!("appended transcript chunk is not UTF-8: {err}"))
                })?;
                let next_offset = stored_u64
                    .checked_add(u64::try_from(complete_len).unwrap_or(0))
                    .ok_or(SessionOpsError::ArithmeticOverflow(
                        "archive_indexed_offset",
                    ))?;
                let next_offset_i64 = i64::try_from(next_offset)
                    .map_err(|_| SessionOpsError::ArithmeticOverflow("archive_indexed_offset"))?;

                if delta_text.trim().is_empty() {
                    self.conn.execute(
                        "UPDATE sessions SET indexed_offset = ?2 WHERE id = ?1",
                        params![row_id, next_offset_i64],
                    )?;
                    return Ok(IndexFileReport {
                        session_id: ImportedSessionId::new(stored_session_id)?,
                        indexed_offset: next_offset,
                        messages_added: 0,
                        full_reindex: false,
                        skipped_unchanged: false,
                    });
                }

                let hint = ImportMetadataHint {
                    fallback_session_id: Some(stored_session_id.clone()),
                    ..ImportMetadataHint::default()
                };
                let parsed = import_session_from_str(source, delta_text, limits, &hint)?;
                if !has_indexable_text(&parsed.messages) {
                    return Ok(IndexFileReport {
                        session_id: ImportedSessionId::new(stored_session_id)?,
                        indexed_offset: stored_u64,
                        messages_added: 0,
                        full_reindex: false,
                        skipped_unchanged: false,
                    });
                }
                let updated_digest =
                    compute_incremental_digest(&stored_digest, next_offset, &parsed.messages);

                let tx = self.conn.transaction()?;
                let mut added: usize = 0;
                {
                    let mut insert_msg = tx.prepare(
                        "INSERT INTO messages (session_row_id, message_id, role, timestamp_ms, text)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                    )?;
                    for (ordinal, message) in parsed.messages.iter().enumerate() {
                        if message.is_meta {
                            continue;
                        }
                        let text = message.plain_text();
                        let trimmed = text.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let unique_id =
                            build_bounded_offset_message_id(next_offset, ordinal, &message.id)?;
                        insert_msg.execute(params![
                            row_id,
                            unique_id.as_str(),
                            message.role.as_str(),
                            message.timestamp_ms,
                            trimmed
                        ])?;
                        added = added
                            .checked_add(1)
                            .ok_or(SessionOpsError::ArithmeticOverflow(
                                "archive_messages_added",
                            ))?;
                    }
                }
                let added_i64 = i64::try_from(added)
                    .map_err(|_| SessionOpsError::ArithmeticOverflow("archive_messages_added"))?;
                tx.execute(
                    "UPDATE sessions
                     SET indexed_offset = ?2,
                         message_count = message_count + ?3,
                         modified_at_ms = MAX(modified_at_ms, ?4),
                         content_digest = ?5
                     WHERE id = ?1",
                    params![
                        row_id,
                        next_offset_i64,
                        added_i64,
                        parsed.modified_at_ms,
                        updated_digest.as_hex()
                    ],
                )?;
                tx.commit()?;

                return Ok(IndexFileReport {
                    session_id: ImportedSessionId::new(stored_session_id)?,
                    indexed_offset: next_offset,
                    messages_added: added,
                    full_reindex: false,
                    skipped_unchanged: false,
                });
            }
        }

        // Initial indexing or truncated/rewritten file: read from already-open handle up to last
        // complete newline.
        file.seek(SeekFrom::Start(0))?;
        let mut raw = Vec::new();
        file.by_ref()
            .take(max_u64.saturating_add(1))
            .read_to_end(&mut raw)?;
        if raw.len() > limits.max_input_bytes {
            return Err(SessionOpsError::LimitExceeded {
                resource: "archive_file_bytes",
                observed: u64::try_from(raw.len()).unwrap_or(u64::MAX),
                max: max_u64,
            });
        }
        let complete_len = last_newline_offset(&raw);
        let effective_len = if complete_len > 0 {
            complete_len
        } else {
            raw.len()
        };
        let effective_slice = raw.get(0..effective_len).unwrap_or(&[]);
        let text = std::str::from_utf8(effective_slice)
            .map_err(|err| SessionOpsError::Parse(format!("transcript is not UTF-8: {err}")))?;
        let stem = file_path
            .file_stem()
            .and_then(|val| val.to_str())
            .map(str::to_owned);
        let hint = ImportMetadataHint {
            fallback_session_id: stem,
            ..ImportMetadataHint::default()
        };
        let session = import_session_from_str(source, text, limits, &hint)?;
        if !has_indexable_text(&session.messages) {
            // The file was rewritten, so what was stored of it is gone.
            self.conn.execute(
                "DELETE FROM sessions WHERE file_path = ?1",
                params![path_key],
            )?;
            return Ok(IndexFileReport {
                session_id: session.id,
                indexed_offset: 0,
                messages_added: 0,
                full_reindex: true,
                skipped_unchanged: false,
            });
        }

        let indexed_offset = u64::try_from(effective_len).unwrap_or(0);
        let db_offset = i64::try_from(indexed_offset)
            .map_err(|_| SessionOpsError::ArithmeticOverflow("archive_indexed_offset"))?;
        let report = self.index_session_inner(&session, Some((&path_key, db_offset)), true)?;

        Ok(IndexFileReport {
            session_id: report.session_id,
            indexed_offset,
            messages_added: report.messages_indexed,
            full_reindex: true,
            skipped_unchanged: false,
        })
    }

    /// Execute a full-text search across indexed sessions with snippet highlighting and filters.
    pub fn search_archive(
        &self,
        query: &ArchiveSearchQuery,
    ) -> Result<Vec<ArchiveSearchHit>, SessionOpsError> {
        if query.query.len() > MAX_SEARCH_QUERY_BYTES {
            return Err(SessionOpsError::LimitExceeded {
                resource: "archive_search_query_bytes",
                observed: u64::try_from(query.query.len()).unwrap_or(u64::MAX),
                max: u64::try_from(MAX_SEARCH_QUERY_BYTES).unwrap_or(u64::MAX),
            });
        }
        if query.highlight_open.len() > MAX_HIGHLIGHT_MARKER_BYTES
            || query.highlight_close.len() > MAX_HIGHLIGHT_MARKER_BYTES
        {
            return Err(SessionOpsError::InvalidInput(format!(
                "highlight markers must be at most {MAX_HIGHLIGHT_MARKER_BYTES} bytes"
            )));
        }
        let Some(fts_expr) = build_safe_fts5_match(&query.query)? else {
            return Ok(Vec::new());
        };
        let limit = query.limit.clamp(1, MAX_SEARCH_LIMIT);
        let limit_i64 = i64::try_from(limit).unwrap_or(200);
        let role_filter = query.role.map(MessageRole::as_str);

        let mut stmt = self.conn.prepare(
            "SELECT
                s.session_id,
                s.source,
                s.project_cwd,
                s.title,
                m.message_id,
                m.role,
                m.timestamp_ms,
                snippet(messages_fts, 0, ?2, ?3, '…', 24) AS excerpt,
                bm25(messages_fts) AS rank
             FROM messages_fts
             JOIN messages m ON m.id = messages_fts.rowid
             JOIN sessions s ON s.id = m.session_row_id
             WHERE messages_fts MATCH ?1
               AND (?4 IS NULL OR s.project_cwd = ?4)
               AND (?5 IS NULL OR m.timestamp_ms >= ?5)
               AND (?6 IS NULL OR m.timestamp_ms < ?6)
               AND (?7 IS NULL OR m.role = ?7)
             ORDER BY rank ASC, m.timestamp_ms DESC, m.id DESC
             LIMIT ?8",
        )?;

        let rows = stmt.query_map(
            params![
                fts_expr,
                &query.highlight_open,
                &query.highlight_close,
                query.project_cwd.as_deref(),
                query.since_ms,
                query.until_ms,
                role_filter,
                limit_i64
            ],
            |row| {
                let session_id_raw: String = row.get(0)?;
                let source_raw: String = row.get(1)?;
                let project_cwd: String = row.get(2)?;
                let title: String = row.get(3)?;
                let message_id_raw: String = row.get(4)?;
                let role_raw: String = row.get(5)?;
                let timestamp_ms: i64 = row.get(6)?;
                let snippet: String = row.get(7)?;
                let rank: f64 = row.get(8)?;
                Ok((
                    session_id_raw,
                    source_raw,
                    project_cwd,
                    title,
                    message_id_raw,
                    role_raw,
                    timestamp_ms,
                    snippet,
                    rank,
                ))
            },
        )?;

        let mut hits = Vec::new();
        for row_result in rows {
            let (
                session_id_raw,
                source_raw,
                project_cwd,
                title,
                message_id_raw,
                role_raw,
                timestamp_ms,
                snippet,
                rank,
            ) = row_result?;
            hits.push(ArchiveSearchHit {
                session_id: ImportedSessionId::new(session_id_raw)?,
                source: ForeignSource::parse_tag(&source_raw)?,
                project_cwd,
                title,
                message_id: ImportedMessageId::new(message_id_raw)?,
                role: MessageRole::parse_slug(&role_raw)?,
                timestamp_ms,
                snippet,
                rank,
            });
        }
        Ok(hits)
    }

    /// Remove a session and all its indexed messages (cascading into `messages_fts`).
    pub fn remove_session(
        &mut self,
        session_id: &ImportedSessionId,
    ) -> Result<bool, SessionOpsError> {
        let deleted = self.conn.execute(
            "DELETE FROM sessions WHERE session_id = ?1",
            params![session_id.as_str()],
        )?;
        Ok(deleted > 0)
    }

    /// List indexed projects ordered by most recent session activity.
    pub fn list_projects(
        &self,
        limit: usize,
    ) -> Result<Vec<ArchiveProjectSummary>, SessionOpsError> {
        let clamped = i64::try_from(limit.clamp(1, MAX_SEARCH_LIMIT)).unwrap_or(200);
        let mut stmt = self.conn.prepare(
            "SELECT
                project_cwd,
                COUNT(DISTINCT session_id) AS session_count,
                COALESCE(SUM(message_count), 0) AS message_count,
                MAX(modified_at_ms) AS last_modified_ms
             FROM sessions
             GROUP BY project_cwd
             ORDER BY last_modified_ms DESC, project_cwd ASC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![clamped], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;

        let mut out = Vec::new();
        for item in rows {
            let (project_cwd, session_count, message_count, last_modified_ms) = item?;
            out.push(ArchiveProjectSummary {
                project_cwd,
                session_count: usize::try_from(session_count).unwrap_or(0),
                message_count: usize::try_from(message_count).unwrap_or(0),
                last_modified_ms,
            });
        }
        Ok(out)
    }

    /// Return aggregate session, message, and project counts stored in the archive.
    pub fn stats(&self) -> Result<ArchiveStats, SessionOpsError> {
        let session_count: i64 = self.conn.query_row(
            "SELECT COUNT(DISTINCT session_id) FROM sessions",
            [],
            |row| row.get(0),
        )?;
        let message_count: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM messages", [], |row| row.get(0))?;
        let project_count: i64 = self.conn.query_row(
            "SELECT COUNT(DISTINCT project_cwd) FROM sessions",
            [],
            |row| row.get(0),
        )?;
        Ok(ArchiveStats {
            session_count: usize::try_from(session_count).unwrap_or(0),
            message_count: usize::try_from(message_count).unwrap_or(0),
            project_count: usize::try_from(project_count).unwrap_or(0),
        })
    }
}

fn configure_connection(conn: &Connection, enable_wal: bool) -> Result<(), SessionOpsError> {
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, 16 * 1024 * 1024)?;
    conn.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 128 * 1024)?;
    conn.set_limit(Limit::SQLITE_LIMIT_VARIABLE_NUMBER, 999)?;
    if enable_wal {
        enable_wal_bounded(conn)?;
    }
    conn.execute_batch(ARCHIVE_SCHEMA_DDL)?;
    Ok(())
}

/// Convert untrusted user search text into a safe FTS5 `MATCH` expression using quoted tokens and
/// prefix wildcards so FTS5 operators or syntax characters never inject or error (`CS-34`).
fn build_safe_fts5_match(raw_query: &str) -> Result<Option<String>, SessionOpsError> {
    let mut terms = Vec::new();
    for token in raw_query.split(|ch: char| !ch.is_alphanumeric() && ch != '_') {
        let cleaned = token.trim();
        if cleaned.is_empty() {
            continue;
        }
        terms.push(format!("\"{cleaned}\"*"));
        if terms.len() > MAX_SEARCH_TERMS {
            return Err(SessionOpsError::LimitExceeded {
                resource: "archive_search_terms",
                observed: u64::try_from(terms.len()).unwrap_or(u64::MAX),
                max: u64::try_from(MAX_SEARCH_TERMS).unwrap_or(u64::MAX),
            });
        }
    }
    if terms.is_empty() {
        Ok(None)
    } else {
        Ok(Some(terms.join(" AND ")))
    }
}

fn last_newline_offset(bytes: &[u8]) -> usize {
    match bytes.iter().rposition(|byte| *byte == b'\n') {
        Some(pos) => pos.saturating_add(1),
        None => 0,
    }
}

fn has_indexable_text(messages: &[ImportedMessage]) -> bool {
    messages
        .iter()
        .any(|message| !message.is_meta && !message.plain_text().trim().is_empty())
}

fn compute_session_digest(session: &ImportedSession) -> ContentDigest {
    let mut buf = Vec::new();
    buf.extend_from_slice(session.id.as_str().as_bytes());
    buf.push(0);
    buf.extend_from_slice(session.source.slug().as_bytes());
    buf.push(0);
    buf.extend_from_slice(session.cwd.as_deref().unwrap_or("").as_bytes());
    buf.push(0);
    buf.extend_from_slice(session.title.as_deref().unwrap_or("").as_bytes());
    buf.push(0);
    for message in &session.messages {
        if message.is_meta {
            continue;
        }
        let text = message.plain_text();
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        buf.extend_from_slice(message.id.as_str().as_bytes());
        buf.push(0);
        buf.extend_from_slice(message.role.as_str().as_bytes());
        buf.push(0);
        buf.extend_from_slice(&message.timestamp_ms.to_le_bytes());
        buf.extend_from_slice(trimmed.as_bytes());
        buf.push(0);
    }
    ContentDigest::sha256_of(&buf)
}

fn compute_incremental_digest(
    previous_digest: &str,
    next_offset: u64,
    appended_messages: &[ImportedMessage],
) -> ContentDigest {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"incremental\0");
    buf.extend_from_slice(previous_digest.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&next_offset.to_le_bytes());
    for message in appended_messages {
        if message.is_meta {
            continue;
        }
        let text = message.plain_text();
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        buf.extend_from_slice(message.id.as_str().as_bytes());
        buf.push(0);
        buf.extend_from_slice(message.role.as_str().as_bytes());
        buf.push(0);
        buf.extend_from_slice(&message.timestamp_ms.to_le_bytes());
        buf.extend_from_slice(trimmed.as_bytes());
        buf.push(0);
    }
    ContentDigest::sha256_of(&buf)
}

fn build_bounded_offset_message_id(
    offset: u64,
    ordinal: usize,
    base_id: &ImportedMessageId,
) -> Result<ImportedMessageId, SessionOpsError> {
    let prefix = format!("off-{offset}-");
    let raw = base_id.as_str();
    if prefix.len().saturating_add(raw.len()) <= MAX_IDENTIFIER_LEN {
        return ImportedMessageId::new(format!("{prefix}{raw}"));
    }
    let digest = ContentDigest::sha256_of(raw.as_bytes());
    let short_hash = digest.as_hex().get(0..16).unwrap_or("0");
    let suffix = format!("-{ordinal}-{short_hash}");
    let budget = MAX_IDENTIFIER_LEN
        .saturating_sub(prefix.len())
        .saturating_sub(suffix.len());
    let mut truncated = String::new();
    for ch in raw.chars() {
        if truncated.len().saturating_add(ch.len_utf8()) > budget {
            break;
        }
        truncated.push(ch);
    }
    let clean_head = truncated.trim_end();
    if clean_head.is_empty() {
        ImportedMessageId::new(format!("{prefix}{ordinal}-{short_hash}"))
    } else {
        ImportedMessageId::new(format!("{prefix}{clean_head}{suffix}"))
    }
}
