use std::fs::{self, OpenOptions};
use std::io::Write;

use chrono::DateTime;
use storage_mcp_core::journal::{
    FileJournal, Journal, JournalEntry, JournalOutcome, MemoryJournal,
};
use tempfile::tempdir;

#[test]
fn memory_journal_records_redacts_and_fails_when_configured() {
    let journal = MemoryJournal::new();
    let entry = JournalEntry::now(
        "work",
        "yandex_disk",
        "read",
        "/Work/a.txt",
        JournalOutcome::Allowed,
    )
    .with_bytes(128)
    .with_detail("Authorization: Bearer super_secret_token_xyz");

    DateTime::parse_from_rfc3339(&entry.timestamp).expect("valid RFC3339 UTC timestamp");
    journal.record(entry).unwrap();

    let recent = journal.read_recent(10).unwrap();
    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0].bytes, Some(128));
    let detail = recent[0].detail.as_deref().unwrap();
    assert!(!detail.contains("super_secret_token_xyz"));
    assert!(detail.contains("[redacted]"));

    journal.set_failure(Some("disk full".into()));
    let err = journal
        .record(JournalEntry::now(
            "work",
            "yandex_disk",
            "delete",
            "/Work/a.txt",
            JournalOutcome::Allowed,
        ))
        .unwrap_err();
    assert!(err.contains("disk full"));
}

#[test]
fn file_journal_persists_truncates_and_tolerates_corrupt_lines() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("nested").join("audit.jsonl");
    let journal = FileJournal::with_max_lines(&path, 5);

    // Missing file returns empty list cleanly.
    assert!(journal.read_recent(10).unwrap().is_empty());

    for i in 0..12usize {
        let entry = JournalEntry::now(
            "personal",
            "s3",
            "list",
            format!("/Folder/{i}"),
            JournalOutcome::Allowed,
        )
        .with_items(i)
        .with_detail(format!(
            "url=https://s3.example.com/obj?X-Amz-Signature=deadbeef{i}\nline2"
        ));
        journal.record(entry).unwrap();
    }

    // Retention keeps only the 5 most recent entries (7..=11), returned newest first.
    let recent = journal.read_recent(10).unwrap();
    assert_eq!(recent.len(), 5);
    assert_eq!(recent[0].target, "/Folder/11");
    assert_eq!(recent[4].target, "/Folder/7");
    for e in &recent {
        let detail = e.detail.as_deref().unwrap();
        assert!(!detail.contains("deadbeef"));
        assert!(!detail.contains('\n'));
    }

    // Limit smaller than available entries.
    let top2 = journal.read_recent(2).unwrap();
    assert_eq!(top2.len(), 2);
    assert_eq!(top2[0].target, "/Folder/11");
    assert_eq!(top2[1].target, "/Folder/10");

    // Inject corrupt lines and verify read_recent skips them gracefully.
    {
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(f, "{{not valid json").unwrap();
        writeln!(f).unwrap();
        writeln!(f, "truncated line").unwrap();
    }
    let after_corrupt = journal.read_recent(10).unwrap();
    assert_eq!(after_corrupt.len(), 5);
    assert_eq!(after_corrupt[0].target, "/Folder/11");

    // Ensure no leftover temp file remains.
    let files: Vec<_> = fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(files.len(), 1);
}
