//! Append-only audit journal of storage operations (metadata only, never file content).

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use storage_api::redact::redact_text;
use tracing::warn;

/// Default maximum number of lines retained in [`FileJournal`].
pub const DEFAULT_MAX_JOURNAL_LINES: usize = 10_000;

/// Maximum length of a sanitized `detail` field in characters.
const MAX_DETAIL_CHARS: usize = 512;

/// Outcome of an audited storage operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalOutcome {
    Allowed,
    Denied,
    Error,
}

/// One audit journal record. Never stores file content or secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    /// ISO-8601 UTC timestamp (`chrono::Utc::now().to_rfc3339()`).
    pub timestamp: String,
    pub profile: String,
    pub provider: String,
    /// Operation name: `list`, `size`, `meta`, `read`, `mkdir`, `write`, `move`, `copy`,
    /// `rename`, `delete`, `share_list`, `share_create`, `share_revoke`.
    pub operation: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    pub outcome: JournalOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<usize>,
}

impl JournalEntry {
    /// Construct a new entry stamped with the current UTC time.
    pub fn now(
        profile: impl Into<String>,
        provider: impl Into<String>,
        operation: impl Into<String>,
        target: impl Into<String>,
        outcome: JournalOutcome,
    ) -> Self {
        Self {
            timestamp: Utc::now().to_rfc3339(),
            profile: profile.into(),
            provider: provider.into(),
            operation: operation.into(),
            target: redact_text(&target.into(), &[]),
            destination: None,
            outcome,
            detail: None,
            bytes: None,
            items: None,
        }
    }

    pub fn with_destination(mut self, destination: impl Into<String>) -> Self {
        self.destination = Some(redact_text(&destination.into(), &[]));
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(sanitize_detail(&detail.into()));
        self
    }

    pub fn with_bytes(mut self, bytes: u64) -> Self {
        self.bytes = Some(bytes);
        self
    }

    pub fn with_items(mut self, items: usize) -> Self {
        self.items = Some(items);
        self
    }

    /// Redact any credential patterns in free-form fields before persistence.
    pub fn sanitized(mut self) -> Self {
        self.target = redact_text(&self.target, &[]);
        self.destination = self.destination.map(|d| redact_text(&d, &[]));
        self.detail = self.detail.map(|d| sanitize_detail(&d));
        self
    }
}

fn sanitize_detail(raw: &str) -> String {
    let redacted = redact_text(raw, &[]);
    let single_line = redacted.replace(['\r', '\n'], " ");
    let mut chars = single_line.chars();
    let truncated: String = chars.by_ref().take(MAX_DETAIL_CHARS).collect();
    if chars.next().is_some() {
        format!("{truncated}...")
    } else {
        truncated
    }
}

/// Audit journal abstraction.
pub trait Journal: Send + Sync {
    /// Append an entry. Returning `Err` causes reads and mutations to fail closed.
    fn record(&self, entry: JournalEntry) -> Result<(), String>;

    /// Read up to `limit` most recent entries (newest first).
    fn read_recent(&self, limit: usize) -> Result<Vec<JournalEntry>, String>;
}

/// JSONL file-backed audit journal with retention truncation and corrupt-line tolerance.
pub struct FileJournal {
    path: PathBuf,
    max_lines: usize,
    lock: Mutex<()>,
}

impl FileJournal {
    /// Open or create a journal file at `path` with [`DEFAULT_MAX_JOURNAL_LINES`] retention.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self::with_max_lines(path, DEFAULT_MAX_JOURNAL_LINES)
    }

    /// Open or create a journal file at `path` retaining at most `max_lines` entries.
    pub fn with_max_lines(path: impl Into<PathBuf>, max_lines: usize) -> Self {
        Self {
            path: path.into(),
            max_lines: max_lines.max(1),
            lock: Mutex::new(()),
        }
    }

    /// Path to the JSONL journal file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn trim_if_needed(&self) -> Result<(), String> {
        let file = File::open(&self.path).map_err(|e| format!("open journal for trim: {e}"))?;
        let reader = BufReader::new(file);
        let mut lines = Vec::new();
        for line in reader.lines() {
            let line = line.map_err(|e| format!("read journal line: {e}"))?;
            if !line.trim().is_empty() {
                lines.push(line);
            }
        }
        if lines.len() <= self.max_lines {
            return Ok(());
        }
        let keep_from = lines.len() - self.max_lines;
        let kept = &lines[keep_from..];

        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("journal.jsonl");
        let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

        {
            let mut tmp = open_private_write(&tmp_path)
                .map_err(|e| format!("create temp journal file: {e}"))?;
            for line in kept {
                writeln!(tmp, "{line}").map_err(|e| format!("write temp journal: {e}"))?;
            }
            tmp.flush()
                .map_err(|e| format!("flush temp journal: {e}"))?;
            tmp.sync_all()
                .map_err(|e| format!("sync temp journal: {e}"))?;
        }

        fs::rename(&tmp_path, &self.path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("replace journal atomically: {e}")
        })
    }
}

impl Journal for FileJournal {
    fn record(&self, entry: JournalEntry) -> Result<(), String> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| "journal lock poisoned".to_owned())?;
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| format!("create journal directory: {e}"))?;
        }
        let sanitized = entry.sanitized();
        let line = serde_json::to_string(&sanitized)
            .map_err(|e| format!("serialize journal entry: {e}"))?;

        {
            let mut file = open_private_append(&self.path)
                .map_err(|e| format!("open journal for append: {e}"))?;
            writeln!(file, "{line}").map_err(|e| format!("append journal entry: {e}"))?;
            file.flush().map_err(|e| format!("flush journal: {e}"))?;
        }

        self.trim_if_needed()?;
        Ok(())
    }

    fn read_recent(&self, limit: usize) -> Result<Vec<JournalEntry>, String> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| "journal lock poisoned".to_owned())?;
        if limit == 0 || !self.path.exists() {
            return Ok(Vec::new());
        }
        let file = File::open(&self.path).map_err(|e| format!("open journal: {e}"))?;
        let reader = BufReader::new(file);
        let mut parsed = Vec::new();
        for (line_no, line_res) in reader.lines().enumerate() {
            let Ok(line) = line_res else {
                warn!(line = line_no + 1, "skipping unreadable journal line");
                continue;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str::<JournalEntry>(trimmed) {
                Ok(entry) => parsed.push(entry),
                Err(err) => {
                    warn!(
                        line = line_no + 1,
                        error = %err,
                        "skipping corrupt journal line"
                    );
                }
            }
        }
        parsed.reverse();
        parsed.truncate(limit);
        Ok(parsed)
    }
}

#[cfg(unix)]
fn open_private_append(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_private_append(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

#[cfg(unix)]
fn open_private_write(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_private_write(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
}

/// In-memory audit journal for unit and integration tests.
#[derive(Default)]
pub struct MemoryJournal {
    state: Mutex<MemoryJournalState>,
}

#[derive(Default)]
struct MemoryJournalState {
    entries: Vec<JournalEntry>,
    fail_error: Option<String>,
}

impl MemoryJournal {
    pub fn new() -> Self {
        Self::default()
    }

    /// Force subsequent [`Journal::record`] calls to fail with `Some(msg)` (or succeed with `None`).
    pub fn set_failure(&self, error: Option<String>) {
        self.state.lock().expect("journal lock poisoned").fail_error = error;
    }

    /// Snapshot of all recorded entries in chronological order (oldest first).
    pub fn entries(&self) -> Vec<JournalEntry> {
        self.state
            .lock()
            .expect("journal lock poisoned")
            .entries
            .clone()
    }
}

impl Journal for MemoryJournal {
    fn record(&self, entry: JournalEntry) -> Result<(), String> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| "journal lock poisoned".to_owned())?;
        if let Some(err) = &guard.fail_error {
            return Err(err.clone());
        }
        guard.entries.push(entry.sanitized());
        Ok(())
    }

    fn read_recent(&self, limit: usize) -> Result<Vec<JournalEntry>, String> {
        let guard = self
            .state
            .lock()
            .map_err(|_| "journal lock poisoned".to_owned())?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        Ok(guard.entries.iter().rev().take(limit).cloned().collect())
    }
}
