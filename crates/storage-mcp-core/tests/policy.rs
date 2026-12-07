use storage_api::{Entry, EntryKind, FileHashes};
use storage_mcp_core::policy::{
    AccessLevel, MAX_DENY_PATTERN_LEN, MAX_EXPORT_JSON_BYTES, MemoryPolicySource, NodeGrant,
    NodeKey, NodeRule, Policy, PolicyMode, PolicySource, matches_deny_pattern, policy_diff, widens,
};

#[test]
fn access_level_ordering_helpers_and_serde() {
    let levels = AccessLevel::ALL;
    for pair in levels.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[1].allows(pair[0]));
        assert!(!pair[0].allows(pair[1]));
        assert_eq!(pair[0].next(), pair[1]);
        assert_eq!(pair[1].prev(), pair[0]);
    }
    assert_eq!(AccessLevel::None.prev(), AccessLevel::None);
    assert_eq!(AccessLevel::Delete.next(), AccessLevel::Delete);
    assert_eq!(AccessLevel::Read.label(), "read");
    assert_eq!(AccessLevel::Delete.to_string(), "delete");

    for level in levels {
        let json = serde_json::to_string(&level).unwrap();
        let back: AccessLevel = serde_json::from_str(&json).unwrap();
        assert_eq!(back, level);
        assert_eq!(json, format!("\"{}\"", level.label()));
    }
}

#[test]
fn default_policy_is_tree_default_deny() {
    let policy = Policy::default();
    assert_eq!(policy.version, Policy::CURRENT_VERSION);
    assert_eq!(policy.mode, PolicyMode::Tree);
    assert!(policy.rules.is_empty());
    assert_eq!(policy.effective_for_path("/"), NodeGrant::NONE);
    assert_eq!(policy.effective_for_path("/Work/a.txt"), NodeGrant::NONE);
    assert!(!policy.is_transit_folder("/"));
    assert!(policy.validate().is_empty());
}

#[test]
fn all_disk_applies_uniform_grant() {
    let policy = Policy::all_disk(AccessLevel::Meta, true);
    let expected = NodeGrant::new(AccessLevel::Meta, true);
    assert_eq!(policy.effective_for_path("/"), expected);
    assert_eq!(
        policy.effective_for_path("/Anything/Deep/file.txt"),
        expected
    );
    assert_eq!(policy.effective_for_ancestry(None, &["id-1"]), expected);
    assert!(!policy.is_transit_folder("/"));
    assert!(!policy.has_hidden_descendants("/"));
}

#[test]
fn tree_policy_deepest_ancestor_raises_lowers_and_regrants() {
    let policy = Policy::tree(vec![
        NodeRule::path("/Work", NodeGrant::new(AccessLevel::Read, false)),
        NodeRule::path("/Work/Editable", NodeGrant::new(AccessLevel::Write, true)),
        NodeRule::path("/Work/Private", NodeGrant::NONE),
        NodeRule::path(
            "/Work/Private/Shared",
            NodeGrant::new(AccessLevel::List, false),
        ),
    ]);

    assert_eq!(policy.effective_for_path("/"), NodeGrant::NONE);
    assert_eq!(policy.effective_for_path("/Workspace"), NodeGrant::NONE);
    assert_eq!(
        policy.effective_for_path("/Work/report.pdf"),
        NodeGrant::new(AccessLevel::Read, false)
    );
    assert_eq!(
        policy.effective_for_path("/Work/Editable/doc.md"),
        NodeGrant::new(AccessLevel::Write, true)
    );
    assert_eq!(policy.effective_for_path("/Work/Private"), NodeGrant::NONE);
    assert_eq!(
        policy.effective_for_path("/Work/Private/secret.txt"),
        NodeGrant::NONE
    );
    assert_eq!(
        policy.effective_for_path("/Work/Private/Shared/note.txt"),
        NodeGrant::new(AccessLevel::List, false)
    );
    // Traversal / invalid paths fail closed.
    assert_eq!(
        policy.effective_for_path("/Work/../Personal"),
        NodeGrant::NONE
    );
}

#[test]
fn ancestry_resolution_supports_id_and_mixed_rules() {
    let policy = Policy::tree(vec![
        NodeRule::id(
            "work-id",
            Some("/Work".into()),
            NodeGrant::new(AccessLevel::Write, false),
        ),
        NodeRule::id("secret-id", Some("/Work/Secret".into()), NodeGrant::NONE),
        NodeRule::path("/Work/ReadOnly", NodeGrant::new(AccessLevel::Read, false)),
    ]);

    // ID-only ancestry
    assert_eq!(
        policy.effective_for_ancestry(None, &["root", "work-id", "file-id"]),
        NodeGrant::new(AccessLevel::Write, false)
    );
    // Deeper ID rule hides child
    assert_eq!(
        policy.effective_for_ancestry(None, &["root", "work-id", "secret-id", "file-id"]),
        NodeGrant::NONE
    );
    // Closer path rule under broader ID rule lowers access
    assert_eq!(
        policy.effective_for_ancestry(
            Some("/Work/ReadOnly/file.txt"),
            &["root", "work-id", "ro-id", "file-id"]
        ),
        NodeGrant::new(AccessLevel::Read, false)
    );
    // Works even if root is omitted from id_chain
    assert_eq!(
        policy.effective_for_ancestry(
            Some("/Work/ReadOnly/file.txt"),
            &["work-id", "ro-id", "file-id"]
        ),
        NodeGrant::new(AccessLevel::Read, false)
    );
    // Exact distance tie takes conservative intersection
    let tie_policy = Policy::tree(vec![
        NodeRule::path("/Work", NodeGrant::new(AccessLevel::Write, true)),
        NodeRule::id("work-id", None, NodeGrant::new(AccessLevel::Read, false)),
    ]);
    assert_eq!(
        tie_policy.effective_for_ancestry(Some("/Work"), &["root", "work-id"]),
        NodeGrant::new(AccessLevel::Read, false)
    );
}

#[test]
fn transit_folders_and_children() {
    let policy = Policy::tree(vec![
        NodeRule::path(
            "/Work/Projects/Alpha",
            NodeGrant::new(AccessLevel::Read, false),
        ),
        NodeRule::path("/Work/Secret", NodeGrant::NONE),
        NodeRule::id(
            "drive-folder",
            Some("/Shared/Team".into()),
            NodeGrant::new(AccessLevel::List, false),
        ),
    ]);

    assert!(policy.is_transit_folder("/"));
    assert_eq!(policy.transit_children("/"), vec!["Shared", "Work"]);

    assert!(policy.is_transit_folder("/Work"));
    assert_eq!(policy.transit_children("/Work"), vec!["Projects"]);

    assert!(policy.is_transit_folder("/Work/Projects"));
    assert_eq!(policy.transit_children("/Work/Projects"), vec!["Alpha"]);

    // Granted folder itself is NOT a transit folder
    assert!(!policy.is_transit_folder("/Work/Projects/Alpha"));
    assert!(policy.transit_children("/Work/Projects/Alpha").is_empty());

    // Hidden leaf with no granted descendants is NOT a transit folder
    assert!(!policy.is_transit_folder("/Work/Secret"));
    assert!(!policy.is_transit_folder("/Other"));
}

#[test]
fn has_hidden_descendants_detects_narrowing_rules() {
    let policy = Policy::tree(vec![
        NodeRule::path("/Work", NodeGrant::new(AccessLevel::Read, false)),
        NodeRule::path("/Work/Sub", NodeGrant::new(AccessLevel::Write, false)),
        NodeRule::path("/Work/Sub/Secret", NodeGrant::NONE),
        NodeRule::path("/Public", NodeGrant::new(AccessLevel::List, false)),
        NodeRule::path("/Public/More", NodeGrant::new(AccessLevel::Write, false)),
    ]);

    assert!(policy.has_hidden_descendants("/"));
    assert!(policy.has_hidden_descendants("/Work"));
    assert!(policy.has_hidden_descendants("/Work/Sub"));
    assert!(!policy.has_hidden_descendants("/Work/Sub/Secret"));
    assert!(!policy.has_hidden_descendants("/Public"));
}

#[test]
fn widens_covers_all_transitions_conservatively() {
    let empty_tree = Policy::default();

    // Tree -> AllDisk
    assert!(widens(
        &empty_tree,
        &Policy::all_disk(AccessLevel::List, false)
    ));
    assert!(widens(
        &empty_tree,
        &Policy::all_disk(AccessLevel::None, true)
    ));
    assert!(!widens(
        &empty_tree,
        &Policy::all_disk(AccessLevel::None, false)
    ));

    // AllDisk -> AllDisk
    let all_read = Policy::all_disk(AccessLevel::Read, false);
    assert!(widens(
        &all_read,
        &Policy::all_disk(AccessLevel::Write, false)
    ));
    assert!(widens(
        &all_read,
        &Policy::all_disk(AccessLevel::Read, true)
    ));
    assert!(!widens(
        &all_read,
        &Policy::all_disk(AccessLevel::Read, false)
    ));
    assert!(!widens(
        &all_read,
        &Policy::all_disk(AccessLevel::List, false)
    ));

    // AllDisk -> Tree
    let tree_list = Policy::tree(vec![NodeRule::path(
        "/Work",
        NodeGrant::new(AccessLevel::List, false),
    )]);
    let tree_write = Policy::tree(vec![NodeRule::path(
        "/Work",
        NodeGrant::new(AccessLevel::Write, false),
    )]);
    assert!(!widens(&all_read, &tree_list));
    assert!(widens(&all_read, &tree_write));

    // Tree -> Tree (path rules)
    let work_write_hidden_secret = Policy::tree(vec![
        NodeRule::path("/Work", NodeGrant::new(AccessLevel::Write, false)),
        NodeRule::path("/Work/Secret", NodeGrant::NONE),
    ]);
    let work_write_only = Policy::tree(vec![NodeRule::path(
        "/Work",
        NodeGrant::new(AccessLevel::Write, false),
    )]);
    // Adding a hiding rule narrows -> does NOT widen
    assert!(!widens(&work_write_only, &work_write_hidden_secret));
    // Removing a hiding rule under an open parent WIDENS!
    assert!(widens(&work_write_hidden_secret, &work_write_only));

    // Narrowing parent while keeping child at old parent level does NOT widen
    let narrowed_parent = Policy::tree(vec![
        NodeRule::path("/Work", NodeGrant::new(AccessLevel::Read, false)),
        NodeRule::path("/Work/Sub", NodeGrant::new(AccessLevel::Write, false)),
    ]);
    assert!(!widens(&work_write_only, &narrowed_parent));

    // Enabling share widens
    let work_write_share = Policy::tree(vec![NodeRule::path(
        "/Work",
        NodeGrant::new(AccessLevel::Write, true),
    )]);
    assert!(widens(&work_write_only, &work_write_share));
    assert!(!widens(&work_write_share, &work_write_only));

    // Tree -> Tree (ID rules)
    let id_write = Policy::tree(vec![NodeRule::id(
        "f1",
        None,
        NodeGrant::new(AccessLevel::Write, false),
    )]);
    let id_write_hide_child = Policy::tree(vec![
        NodeRule::id("f1", None, NodeGrant::new(AccessLevel::Write, false)),
        NodeRule::id("f2", None, NodeGrant::NONE),
    ]);
    assert!(!widens(&id_write, &id_write_hide_child));
    // Removing hiding ID rule while another rule grants Write -> conservatively widens!
    assert!(widens(&id_write_hide_child, &id_write));
    // Removing the only ID rule -> narrows to empty
    assert!(!widens(&id_write, &empty_tree));
}

#[test]
fn validate_catches_invalid_policies() {
    let mut bad = Policy {
        version: 99,
        mode: PolicyMode::AllDisk {
            level: AccessLevel::None,
            share: true,
        },
        rules: vec![
            NodeRule {
                key: NodeKey::Path("/Work/".into()),
                display_path: None,
                grant: NodeGrant::new(AccessLevel::Read, false),
            },
            NodeRule {
                key: NodeKey::Path("/Work".into()),
                display_path: None,
                grant: NodeGrant::new(AccessLevel::None, true),
            },
            NodeRule {
                key: NodeKey::Path("/a/../b".into()),
                display_path: None,
                grant: NodeGrant::new(AccessLevel::Read, false),
            },
            NodeRule {
                key: NodeKey::Id("  ".into()),
                display_path: Some("/bad\\path".into()),
                grant: NodeGrant::new(AccessLevel::Read, false),
            },
        ],
        deny_patterns: vec!["".into(), "*.env".into(), "*.env".into()],
    };

    let issues = bad.validate();
    assert!(issues.iter().any(|i| i.contains("version")));
    assert!(issues.iter().any(|i| i.contains("all_disk")));
    assert!(issues.iter().any(|i| i.contains("duplicate path")));
    assert!(issues.iter().any(|i| i.contains("invalid path")));
    assert!(issues.iter().any(|i| i.contains("invalid node id")));
    assert!(issues.iter().any(|i| i.contains("invalid display_path")));
    assert!(issues.iter().any(|i| i.contains("deny pattern is empty")));
    assert!(issues.iter().any(|i| i.contains("duplicate deny pattern")));

    bad.version = 1;
    bad.mode = PolicyMode::Tree;
    bad.rules = vec![NodeRule::path(
        "/Work",
        NodeGrant::new(AccessLevel::Read, true),
    )];
    bad.deny_patterns = vec!["*.kdbx".into()];
    assert!(bad.validate().is_empty());
}

#[test]
fn policy_serde_roundtrip_and_memory_source() {
    let p = Policy::tree(vec![
        NodeRule::path("/Work", NodeGrant::new(AccessLevel::Read, false)),
        NodeRule::id(
            "id-42",
            Some("/Work/Doc".into()),
            NodeGrant::new(AccessLevel::Write, true),
        ),
    ]);
    let json = serde_json::to_string_pretty(&p).unwrap();
    assert!(!json.contains("deny_patterns"));
    let parsed: Policy = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, p);

    let source = MemoryPolicySource::new(Policy::default());
    assert_eq!(source.load_policy(), Policy::default());
    source.set_policy(p.clone());
    assert_eq!(source.load_policy(), p);
}

#[test]
fn deny_patterns_match_globs_components_paths_and_override_all_grants() {
    assert!(matches_deny_pattern(".env", ".env", Some("/Work/.env")));
    assert!(matches_deny_pattern(
        ".env",
        "FILE.TXT",
        Some("/a/.ENV/file.txt")
    ));
    assert!(matches_deny_pattern(
        "*.kdbx",
        "Vault.KDBX",
        Some("/Personal/Vault.KDBX")
    ));
    assert!(matches_deny_pattern(
        "secret?",
        "secrets",
        Some("/a/secrets/notes.txt")
    ));
    assert!(!matches_deny_pattern(
        "secret?",
        "secret",
        Some("/a/secret/notes.txt")
    ));
    assert!(matches_deny_pattern(
        "secrets",
        "file.txt",
        Some("/a/secrets/file.txt")
    ));

    // Path patterns containing `/`
    assert!(matches_deny_pattern(
        "/Work/Private",
        "a.txt",
        Some("/Work/Private/a.txt")
    ));
    assert!(!matches_deny_pattern(
        "/Work/Private",
        "a.txt",
        Some("/Other/Work/Private/a.txt")
    ));
    assert!(matches_deny_pattern(
        "secrets/*.key",
        "id.key",
        Some("/Work/secrets/id.key")
    ));
    assert!(matches_deny_pattern(
        "a/b",
        "file.txt",
        Some("/root/a/b/file.txt")
    ));

    // Pathological glob completes instantaneously without exponential backtracking.
    let pat = format!("{}b", "*a".repeat(25));
    let txt = "a".repeat(100);
    assert!(!matches_deny_pattern(&pat, &txt, None));

    // Deny patterns strictly override AllDisk and explicit Tree rules.
    let mut all_disk = Policy::all_disk(AccessLevel::Delete, true);
    all_disk.add_deny_pattern(".env").unwrap();
    all_disk.add_deny_pattern("*.kdbx").unwrap();
    all_disk.add_deny_pattern("secrets").unwrap();
    // Deduplication
    all_disk.add_deny_pattern(".env").unwrap();
    assert_eq!(all_disk.deny_patterns.len(), 3);

    assert_eq!(
        all_disk.effective_grant_for_path("/Work/.env"),
        NodeGrant::NONE
    );
    assert_eq!(
        all_disk.effective_grant_for_path("/Work/vault.KDBX"),
        NodeGrant::NONE
    );
    assert_eq!(
        all_disk.effective_grant_for_path("/Work/secrets/notes.txt"),
        NodeGrant::NONE
    );
    assert_eq!(
        all_disk.effective_grant_for_path("/Work/public.txt"),
        NodeGrant::new(AccessLevel::Delete, true)
    );

    let mut tree = Policy::tree(vec![
        NodeRule::path("/Work", NodeGrant::new(AccessLevel::Delete, true)),
        NodeRule::path("/Work/.env", NodeGrant::new(AccessLevel::Delete, true)),
        NodeRule::id("id-secret", None, NodeGrant::new(AccessLevel::Read, false)),
    ]);
    tree.add_deny_pattern(".env").unwrap();
    tree.add_deny_pattern("*.pem").unwrap();

    assert_eq!(tree.effective_for_path("/Work/.env"), NodeGrant::NONE);
    let pem_entry = Entry {
        name: "key.pem".into(),
        id: Some("id-secret".into()),
        path: None,
        kind: EntryKind::File,
        size: Some(128),
        created_at: None,
        modified_at: None,
        mime_type: None,
        hashes: FileHashes::default(),
        export_formats: Vec::new(),
        parent_ids: Vec::new(),
    };
    assert_eq!(tree.effective_grant_for_entry(&pem_entry), NodeGrant::NONE);

    // Pattern validation
    assert!(tree.add_deny_pattern("   ").is_err());
    assert!(tree.add_deny_pattern("bad\npat").is_err());
    assert!(
        tree.add_deny_pattern("a".repeat(MAX_DENY_PATTERN_LEN + 1))
            .is_err()
    );
    assert!(tree.remove_deny_pattern("*.pem"));
    assert!(!tree.remove_deny_pattern("*.pem"));
}

#[test]
fn widens_treats_deny_pattern_removal_or_change_as_widening() {
    let mut base = Policy::tree(vec![NodeRule::path(
        "/Work",
        NodeGrant::new(AccessLevel::Read, false),
    )]);
    let mut narrowed = base.clone();
    narrowed.add_deny_pattern(".env").unwrap();

    // Adding a deny pattern narrows -> does NOT widen.
    assert!(!Policy::widens(&base, &narrowed));
    // Removing a deny pattern widens -> requires approval!
    assert!(Policy::widens(&narrowed, &base));

    // Modifying an existing deny pattern widens!
    let mut modified = narrowed.clone();
    modified.remove_deny_pattern(".env");
    modified.add_deny_pattern(".env.local").unwrap();
    assert!(widens(&narrowed, &modified));

    // Keeping all existing patterns and adding another does NOT widen.
    let mut even_narrower = narrowed.clone();
    even_narrower.add_deny_pattern("*.kdbx").unwrap();
    assert!(!widens(&narrowed, &even_narrower));

    // Even in AllDisk mode, removing a deny pattern widens.
    base = Policy::all_disk(AccessLevel::Read, false);
    let mut all_with_deny = base.clone();
    all_with_deny.add_deny_pattern("secrets").unwrap();
    assert!(!widens(&base, &all_with_deny));
    assert!(widens(&all_with_deny, &base));
}

#[test]
fn policy_diff_and_export_import_roundtrip() {
    let mut prev = Policy::tree(vec![
        NodeRule::path("/Work", NodeGrant::new(AccessLevel::Read, false)),
        NodeRule::path("/Old", NodeGrant::new(AccessLevel::List, false)),
    ]);
    prev.add_deny_pattern(".env").unwrap();

    let mut next = Policy::tree(vec![
        NodeRule::path("/Work", NodeGrant::new(AccessLevel::Write, true)),
        NodeRule::path("/New", NodeGrant::new(AccessLevel::Meta, false)),
    ]);
    next.add_deny_pattern("*.kdbx").unwrap();

    assert!(policy_diff(&prev, &prev).is_empty());

    let diff = policy_diff(&prev, &next);
    assert!(
        diff.iter()
            .any(|l| l.contains("~ rule /Work: read -> write+share"))
    );
    assert!(diff.iter().any(|l| l.contains("- rule /Old: list")));
    assert!(diff.iter().any(|l| l.contains("+ rule /New: meta")));
    assert!(diff.iter().any(|l| l.contains("+ deny_pattern *.kdbx")));
    assert!(diff.iter().any(|l| l.contains("- deny_pattern .env")));

    let all_disk = Policy::all_disk(AccessLevel::Read, true);
    let mode_diff = policy_diff(&prev, &all_disk);
    assert!(
        mode_diff
            .iter()
            .any(|l| l.contains("mode: tree -> all_disk(read+share)"))
    );

    // Export / import roundtrip
    let exported = next.to_export_json().unwrap();
    let imported = Policy::from_export_json(&exported).unwrap();
    assert_eq!(imported, next);

    // Rejects wrong version, invalid rule, invalid deny pattern, and oversized JSON.
    assert!(
        Policy::from_export_json(r#"{"version": 2, "mode": {"type":"tree"}, "rules": []}"#)
            .is_err()
    );
    assert!(
        Policy::from_export_json(
            r#"{"version": 1, "mode": {"type":"tree"}, "rules": [{"key":{"path":"/a/../b"},"grant":{"level":"read"}}]}"#
        )
        .is_err()
    );
    assert!(
        Policy::from_export_json(
            r#"{"version": 1, "mode": {"type":"tree"}, "rules": [], "deny_patterns": [""]}"#
        )
        .is_err()
    );
    let huge = " ".repeat(MAX_EXPORT_JSON_BYTES + 1);
    assert!(Policy::from_export_json(&huge).is_err());
}
