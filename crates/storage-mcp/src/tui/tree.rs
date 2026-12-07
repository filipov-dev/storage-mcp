//! Interactive cloud tree state for the `2 Access` tab of `storage-mcp ui`.
//!
//! Pure state machine decoupled from terminal I/O so tree navigation, lazy folder expansion,
//! incremental filtering, rule inheritance, deny masks, overrides (`none`..`delete` + `share`),
//! and policy diffs are thoroughly unit-tested.

use std::collections::{BTreeMap, HashSet};

use storage_api::{AddressingMode, Entry, EntryKind, NodeRef, StorageProvider};
use storage_mcp_core::policy::{
    AccessLevel, NodeGrant, NodeKey, NodeRule, Policy, PolicyMode, policy_diff,
};

/// One materialized node in the TUI tree.
#[derive(Debug, Clone)]
pub struct TreeNode {
    /// Stable rule key (`NodeKey::Id` for Google Drive/OneDrive, `NodeKey::Path` for path-based).
    pub key: NodeKey,
    /// Reference used to load children from the provider.
    pub node_ref: NodeRef,
    /// Display name (segment or `/`).
    pub name: String,
    /// Full display path (for display and path-based inheritance).
    pub display_path: String,
    /// Chain of node IDs from root down to this node (for id-based inheritance).
    pub id_chain: Vec<String>,
    pub kind: EntryKind,
    pub size: Option<u64>,
    pub depth: usize,
    pub loaded: bool,
    pub expanded: bool,
    pub children: Vec<TreeNode>,
}

/// Flattened visible row for rendering the tree widget.
#[derive(Debug, Clone)]
pub struct VisibleRow {
    /// Index path from root (`[]` = root, `[0, 2]` = root.children[0].children[2]).
    pub index_path: Vec<usize>,
    pub key: NodeKey,
    pub name: String,
    pub display_path: String,
    pub kind: EntryKind,
    pub size: Option<u64>,
    pub depth: usize,
    pub expanded: bool,
    pub explicit_grant: Option<NodeGrant>,
    pub effective_grant: NodeGrant,
    /// True when the node matches a configured `deny_patterns` glob mask.
    pub denied_by_mask: bool,
}

/// Interactive tree browser + pending policy editor.
#[derive(Debug, Clone)]
pub struct TreeAccessState {
    pub addressing: AddressingMode,
    pub root: TreeNode,
    pub policy: Policy,
    pub saved_policy: Policy,
    pub selected: usize,
    /// Case-insensitive incremental filter across loaded tree nodes.
    pub filter: String,
    /// Whether the rules & deny-masks summary overlay is currently active.
    pub show_rules_only: bool,
}

impl TreeAccessState {
    pub fn new(addressing: AddressingMode, policy: Policy) -> Self {
        let (root_key, root_ref, id_chain) = match addressing {
            AddressingMode::IdBased => (
                NodeKey::Id("root".into()),
                NodeRef::Id("root".into()),
                vec!["root".into()],
            ),
            AddressingMode::PathBased => (
                NodeKey::Path("/".into()),
                NodeRef::Path("/".into()),
                Vec::new(),
            ),
        };
        let root = TreeNode {
            key: root_key,
            node_ref: root_ref,
            name: "/".into(),
            display_path: "/".into(),
            id_chain,
            kind: EntryKind::Folder,
            size: None,
            depth: 0,
            loaded: false,
            expanded: true,
            children: Vec::new(),
        };
        Self {
            addressing,
            root,
            saved_policy: policy.clone(),
            policy,
            selected: 0,
            filter: String::new(),
            show_rules_only: false,
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.policy != self.saved_policy
    }

    pub fn mark_saved(&mut self) {
        self.saved_policy = self.policy.clone();
    }

    /// Update the incremental filter query and clamp selection to the resulting visible rows.
    pub fn set_filter(&mut self, query: String) {
        self.filter = query;
        let max = self.visible_rows().len().saturating_sub(1);
        self.selected = self.selected.min(max);
    }

    /// Clear the incremental filter query and clamp selection to the resulting visible rows.
    pub fn clear_filter(&mut self) {
        self.filter.clear();
        let max = self.visible_rows().len().saturating_sub(1);
        self.selected = self.selected.min(max);
    }

    /// Locate `key` in the loaded tree, expand its ancestors (clearing any hiding filter if
    /// needed), and move `self.selected` to its visible row. Returns `false` if not loaded.
    pub fn select_key(&mut self, key: &NodeKey) -> bool {
        let mut target_path = Vec::new();
        if !find_key_path(&self.root, key, &mut target_path) {
            return false;
        }

        // Expand root and every ancestor along `target_path`.
        self.root.expanded = true;
        let mut cur = &mut self.root;
        if let Some((&_, ancestors)) = target_path.split_last() {
            for &idx in ancestors {
                if let Some(child) = cur.children.get_mut(idx) {
                    child.expanded = true;
                    cur = child;
                } else {
                    return false;
                }
            }
        }

        if let Some(pos) = self.visible_rows().iter().position(|r| &r.key == key) {
            self.selected = pos;
            return true;
        }

        // Active filter hid the target; clear it and re-locate.
        if !self.filter.is_empty() {
            self.filter.clear();
            if let Some(pos) = self.visible_rows().iter().position(|r| &r.key == key) {
                self.selected = pos;
                return true;
            }
        }
        false
    }

    /// Validate and add a deny-mask pattern to the pending policy.
    pub fn add_deny_pattern(&mut self, pattern: String) -> Result<(), String> {
        self.policy.add_deny_pattern(pattern)
    }

    /// Remove an exact deny-mask pattern from the pending policy.
    pub fn remove_deny_pattern(&mut self, pattern: &str) -> bool {
        self.policy.remove_deny_pattern(pattern)
    }

    /// Human-readable diff lines between the last saved policy and the pending policy.
    pub fn diff_from_saved(&self) -> Vec<String> {
        policy_diff(&self.saved_policy, &self.policy)
    }

    /// Human-readable diff lines between the current pending policy and `candidate`.
    pub fn diff_with(&self, candidate: &Policy) -> Vec<String> {
        policy_diff(&self.policy, candidate)
    }

    /// Flatten visible rows according to `expanded` flags and active `filter`, computing
    /// explicit grants, effective grants, and deny-mask overrides.
    pub fn visible_rows(&self) -> Vec<VisibleRow> {
        let query = self.filter.trim().to_lowercase();
        let mut rows = Vec::new();
        let mut path = Vec::new();
        self.collect_rows(&self.root, &query, &mut path, &mut rows);
        rows
    }

    fn collect_rows(
        &self,
        node: &TreeNode,
        query: &str,
        path: &mut Vec<usize>,
        out: &mut Vec<VisibleRow>,
    ) {
        if !query.is_empty() && !subtree_matches_query(node, query) {
            return;
        }

        let explicit_grant = self.find_explicit_grant(&node.key);
        let id_refs: Vec<&str> = node.id_chain.iter().map(String::as_str).collect();
        let denied_by_mask = self
            .policy
            .is_denied_by_pattern(&node.name, Some(&node.display_path));
        let effective_grant = if denied_by_mask {
            NodeGrant::NONE
        } else {
            self.policy
                .effective_for_entry_ancestry(&node.name, Some(&node.display_path), &id_refs)
        };

        out.push(VisibleRow {
            index_path: path.clone(),
            key: node.key.clone(),
            name: node.name.clone(),
            display_path: node.display_path.clone(),
            kind: node.kind,
            size: node.size,
            depth: node.depth,
            expanded: node.expanded,
            explicit_grant,
            effective_grant,
            denied_by_mask,
        });

        let should_descend = if query.is_empty() {
            node.kind == EntryKind::Folder && node.expanded
        } else {
            node.kind == EntryKind::Folder && !node.children.is_empty()
        };

        if should_descend {
            for (idx, child) in node.children.iter().enumerate() {
                path.push(idx);
                self.collect_rows(child, query, path, out);
                path.pop();
            }
        }
    }

    fn find_explicit_grant(&self, key: &NodeKey) -> Option<NodeGrant> {
        self.policy
            .rules
            .iter()
            .find(|r| &r.key == key)
            .map(|r| r.grant)
    }

    fn node_at(&self, index_path: &[usize]) -> Option<&TreeNode> {
        let mut cur = &self.root;
        for &idx in index_path {
            cur = cur.children.get(idx)?;
        }
        Some(cur)
    }

    fn node_at_mut(&mut self, index_path: &[usize]) -> Option<&mut TreeNode> {
        let mut cur = &mut self.root;
        for &idx in index_path {
            cur = cur.children.get_mut(idx)?;
        }
        Some(cur)
    }

    pub fn move_up(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    pub fn move_down(&mut self) {
        let max = self.visible_rows().len().saturating_sub(1);
        if self.selected < max {
            self.selected += 1;
        }
    }

    /// Collapse the selected folder (or jump selection to parent if already collapsed/file).
    pub fn collapse_or_parent(&mut self) {
        let rows = self.visible_rows();
        let Some(row) = rows.get(self.selected) else {
            return;
        };
        if row.kind == EntryKind::Folder && row.expanded && !row.index_path.is_empty() {
            let idx_path = row.index_path.clone();
            if let Some(node) = self.node_at_mut(&idx_path) {
                node.expanded = false;
            }
            return;
        }
        if !row.index_path.is_empty() {
            let mut parent_path = row.index_path.clone();
            parent_path.pop();
            if let Some(pos) = rows.iter().position(|r| r.index_path == parent_path) {
                self.selected = pos;
            }
        }
    }

    /// Populate children of `index_path` from fetched cloud entries, preserving any already
    /// loaded child subtrees and expansion flags across refreshes.
    pub fn set_children(&mut self, index_path: &[usize], entries: Vec<Entry>) {
        let addressing = self.addressing;
        let Some(parent) = self.node_at_mut(index_path) else {
            return;
        };
        let parent_path = parent.display_path.clone();
        let parent_chain = parent.id_chain.clone();
        let child_depth = parent.depth + 1;

        let mut prev_expanded: HashSet<NodeKey> = HashSet::new();
        let mut prev_children: BTreeMap<NodeKey, TreeNode> = BTreeMap::new();
        for old in parent.children.drain(..) {
            if old.expanded {
                prev_expanded.insert(old.key.clone());
            }
            if old.loaded || !old.children.is_empty() {
                prev_children.insert(old.key.clone(), old);
            }
        }

        let mut sorted = entries;
        sorted.sort_by(|a, b| {
            let ka = matches!(a.kind, EntryKind::Folder);
            let kb = matches!(b.kind, EntryKind::Folder);
            kb.cmp(&ka).then_with(|| a.name.cmp(&b.name))
        });

        let mut new_children = Vec::with_capacity(sorted.len());
        for entry in sorted {
            let child_path = entry.path.clone().unwrap_or_else(|| {
                if parent_path == "/" {
                    format!("/{}", entry.name)
                } else {
                    format!("{parent_path}/{}", entry.name)
                }
            });
            let (key, node_ref, id_chain) = match addressing {
                AddressingMode::IdBased => {
                    let id = entry.id.clone().unwrap_or_else(|| child_path.clone());
                    let mut chain = parent_chain.clone();
                    chain.push(id.clone());
                    (NodeKey::Id(id.clone()), NodeRef::Id(id), chain)
                }
                AddressingMode::PathBased => (
                    NodeKey::Path(child_path.clone()),
                    NodeRef::Path(child_path.clone()),
                    Vec::new(),
                ),
            };
            if let Some(mut existing) = prev_children.remove(&key) {
                existing.node_ref = node_ref;
                existing.name = entry.name;
                existing.display_path = child_path;
                existing.id_chain = id_chain;
                existing.kind = entry.kind;
                existing.size = entry.size;
                existing.depth = child_depth;
                existing.expanded = prev_expanded.contains(&key);
                new_children.push(existing);
            } else {
                new_children.push(TreeNode {
                    key,
                    node_ref,
                    name: entry.name,
                    display_path: child_path,
                    id_chain,
                    kind: entry.kind,
                    size: entry.size,
                    depth: child_depth,
                    loaded: false,
                    expanded: false,
                    children: Vec::new(),
                });
            }
        }

        parent.children = new_children;
        parent.loaded = true;
        parent.expanded = true;
    }

    /// Expand the selected folder, loading its children lazily from `provider` if not yet loaded
    /// (or always if `force_reload` is true).
    pub async fn expand_selected(
        &mut self,
        provider: &dyn StorageProvider,
        force_reload: bool,
    ) -> Result<(), String> {
        let rows = self.visible_rows();
        let Some(row) = rows.get(self.selected) else {
            return Ok(());
        };
        if row.kind != EntryKind::Folder {
            return Ok(());
        }
        let idx_path = row.index_path.clone();
        let (node_ref, already_loaded) = match self.node_at(&idx_path) {
            Some(node) => (node.node_ref.clone(), node.loaded),
            None => return Ok(()),
        };
        if already_loaded && !force_reload {
            if let Some(node) = self.node_at_mut(&idx_path) {
                node.expanded = true;
            }
            return Ok(());
        }

        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..20 {
            let page = provider
                .list_children(&node_ref, cursor.as_deref(), 200)
                .await
                .map_err(|err| format!("failed to list `{}`: {err}", row.display_path))?;
            all.extend(page.entries);
            match page.next_cursor {
                Some(next) if !next.is_empty() => cursor = Some(next),
                _ => break,
            }
        }
        self.set_children(&idx_path, all);
        Ok(())
    }

    /// Cycle access level on the currently selected node (`None -> List -> Meta -> Read -> Write -> Delete -> None`).
    pub fn cycle_level_selected(&mut self) {
        if let PolicyMode::AllDisk { level, .. } = &mut self.policy.mode {
            *level = cycle_level(*level);
            return;
        }
        let rows = self.visible_rows();
        let Some(row) = rows.get(self.selected) else {
            return;
        };
        let next_level = cycle_level(row.effective_grant.level);
        let share = row.effective_grant.share;
        self.upsert_rule(
            row.key.clone(),
            row.display_path.clone(),
            NodeGrant::new(next_level, share),
        );
    }

    /// Toggle the orthogonal `share` flag on the currently selected node (or globally in `AllDisk`).
    pub fn toggle_share_selected(&mut self) {
        if let PolicyMode::AllDisk { share, .. } = &mut self.policy.mode {
            *share = !*share;
            return;
        }
        let rows = self.visible_rows();
        let Some(row) = rows.get(self.selected) else {
            return;
        };
        let next_share = !row.effective_grant.share;
        let level = if next_share && row.effective_grant.level == AccessLevel::None {
            AccessLevel::List
        } else {
            row.effective_grant.level
        };
        self.upsert_rule(
            row.key.clone(),
            row.display_path.clone(),
            NodeGrant::new(level, next_share),
        );
    }

    /// Remove explicit override on the selected node so it inherits from its parent.
    pub fn clear_override_selected(&mut self) {
        if !matches!(self.policy.mode, PolicyMode::Tree) {
            return;
        }
        let rows = self.visible_rows();
        let Some(row) = rows.get(self.selected) else {
            return;
        };
        self.policy.rules.retain(|r| r.key != row.key);
    }

    /// Toggle between `Tree` mode and `AllDisk` mode.
    pub fn toggle_mode(&mut self) {
        self.policy.mode = match self.policy.mode {
            PolicyMode::Tree => PolicyMode::AllDisk {
                level: AccessLevel::List,
                share: false,
            },
            PolicyMode::AllDisk { .. } => PolicyMode::Tree,
        };
    }

    fn upsert_rule(&mut self, key: NodeKey, display_path: String, grant: NodeGrant) {
        if let Some(existing) = self.policy.rules.iter_mut().find(|r| r.key == key) {
            existing.grant = grant;
            existing.display_path = Some(display_path);
        } else {
            self.policy.rules.push(NodeRule {
                key,
                display_path: Some(display_path),
                grant,
            });
        }
    }
}

fn node_matches_query(node: &TreeNode, query: &str) -> bool {
    node.name.to_lowercase().contains(query) || node.display_path.to_lowercase().contains(query)
}

fn subtree_matches_query(node: &TreeNode, query: &str) -> bool {
    node_matches_query(node, query)
        || node
            .children
            .iter()
            .any(|child| subtree_matches_query(child, query))
}

fn find_key_path(node: &TreeNode, target: &NodeKey, path: &mut Vec<usize>) -> bool {
    if &node.key == target {
        return true;
    }
    for (idx, child) in node.children.iter().enumerate() {
        path.push(idx);
        if find_key_path(child, target, path) {
            return true;
        }
        path.pop();
    }
    false
}

fn cycle_level(level: AccessLevel) -> AccessLevel {
    match level {
        AccessLevel::None => AccessLevel::List,
        AccessLevel::List => AccessLevel::Meta,
        AccessLevel::Meta => AccessLevel::Read,
        AccessLevel::Read => AccessLevel::Write,
        AccessLevel::Write => AccessLevel::Delete,
        AccessLevel::Delete => AccessLevel::None,
    }
}

#[cfg(test)]
mod tests {
    use storage_api::ProviderKind;
    use storage_api::mock::MockStorageProvider;

    use super::*;

    #[tokio::test]
    async fn tree_lazy_loads_and_applies_overrides_and_inheritance() {
        let provider = MockStorageProvider::new(ProviderKind::YandexDisk);
        provider.add_folder("/Work");
        provider.add_folder("/Work/Private");
        provider.add_file("/Work/report.md", b"# Q1", "text/markdown");

        let mut state = TreeAccessState::new(AddressingMode::PathBased, Policy::default());
        state.expand_selected(&provider, false).await.unwrap();
        let rows = state.visible_rows();
        assert_eq!(rows.len(), 2); // `/` and `/Work`
        assert_eq!(rows[1].display_path, "/Work");
        assert_eq!(rows[1].effective_grant.level, AccessLevel::None);

        // Select `/Work`, grant Read (`None -> List -> Meta -> Read`)
        state.move_down();
        state.cycle_level_selected(); // List
        state.cycle_level_selected(); // Meta
        state.cycle_level_selected(); // Read
        state.expand_selected(&provider, false).await.unwrap();

        let rows = state.visible_rows();
        // `/`, `/Work`, `/Work/Private`, `/Work/report.md`
        assert_eq!(rows.len(), 4);
        // Inherited Read on `/Work/Private` and `/Work/report.md`
        assert_eq!(rows[2].effective_grant.level, AccessLevel::Read);
        assert!(rows[2].explicit_grant.is_none());

        // Hide `/Work/Private` by cycling to None (Read -> Write -> Delete -> None)
        state.move_down(); // select `/Work/Private`
        state.cycle_level_selected(); // Write
        state.cycle_level_selected(); // Delete
        state.cycle_level_selected(); // None
        let rows = state.visible_rows();
        assert_eq!(rows[2].effective_grant.level, AccessLevel::None);
        assert_eq!(rows[2].explicit_grant, Some(NodeGrant::NONE));

        // Toggle share on `/Work/report.md`
        state.move_down(); // `/Work/report.md`
        state.toggle_share_selected();
        let rows = state.visible_rows();
        assert!(rows[3].effective_grant.share);
        assert!(state.is_dirty());

        // Clear override on `/Work/Private` -> reverts to inherited Read
        state.move_up();
        state.clear_override_selected();
        let rows = state.visible_rows();
        assert_eq!(rows[2].effective_grant.level, AccessLevel::Read);
        assert!(rows[2].explicit_grant.is_none());
    }

    #[tokio::test]
    async fn incremental_filter_keeps_ancestors_and_clears_cleanly() {
        let provider = MockStorageProvider::new(ProviderKind::YandexDisk);
        provider.add_folder("/Work");
        provider.add_file("/Work/QuarterlyReport.md", b"# Q2", "text/markdown");
        provider.add_folder("/Photos");
        provider.add_file("/Photos/beach.jpg", b"jpg", "image/jpeg");

        let mut state = TreeAccessState::new(AddressingMode::PathBased, Policy::default());
        state.expand_selected(&provider, false).await.unwrap();
        // Expand /Photos and /Work
        state.move_down(); // /Photos
        state.expand_selected(&provider, false).await.unwrap();
        state.move_down(); // /Photos/beach.jpg
        state.move_down(); // /Work
        state.expand_selected(&provider, false).await.unwrap();

        assert_eq!(state.visible_rows().len(), 5);
        state.selected = 4;

        // Case-insensitive match on file name keeps `/` -> `/Work` -> `/Work/QuarterlyReport.md`
        state.set_filter("report".into());
        let filtered = state.visible_rows();
        let paths: Vec<&str> = filtered.iter().map(|r| r.display_path.as_str()).collect();
        assert_eq!(paths, vec!["/", "/Work", "/Work/QuarterlyReport.md"]);
        // Selected index was clamped to filtered bounds
        assert_eq!(state.selected, 2);

        // Clearing restores full expanded tree
        state.clear_filter();
        assert_eq!(state.visible_rows().len(), 5);
    }

    #[tokio::test]
    async fn denied_by_mask_overrides_effective_grant_to_none() {
        let provider = MockStorageProvider::new(ProviderKind::YandexDisk);
        provider.add_folder("/Vault");
        provider.add_file(
            "/Vault/passwords.kdbx",
            b"secret",
            "application/octet-stream",
        );
        provider.add_file("/Vault/notes.txt", b"hello", "text/plain");

        let mut policy = Policy::tree(vec![NodeRule::path(
            "/Vault",
            NodeGrant::new(AccessLevel::Read, true),
        )]);
        policy.add_deny_pattern("*.kdbx").unwrap();

        let mut state = TreeAccessState::new(AddressingMode::PathBased, policy);
        state.expand_selected(&provider, false).await.unwrap();
        state.move_down(); // /Vault
        state.expand_selected(&provider, false).await.unwrap();

        let rows = state.visible_rows();
        let notes = rows
            .iter()
            .find(|r| r.display_path == "/Vault/notes.txt")
            .unwrap();
        assert!(!notes.denied_by_mask);
        assert_eq!(
            notes.effective_grant,
            NodeGrant::new(AccessLevel::Read, true)
        );

        let kdbx = rows
            .iter()
            .find(|r| r.display_path == "/Vault/passwords.kdbx")
            .unwrap();
        assert!(kdbx.denied_by_mask);
        assert_eq!(kdbx.effective_grant, NodeGrant::NONE);
    }

    #[tokio::test]
    async fn select_key_expands_collapsed_ancestors_and_clears_hiding_filter() {
        let provider = MockStorageProvider::new(ProviderKind::YandexDisk);
        provider.add_folder("/Work");
        provider.add_file("/Work/spec.md", b"spec", "text/markdown");
        provider.add_folder("/Archive");

        let mut state = TreeAccessState::new(AddressingMode::PathBased, Policy::default());
        state.expand_selected(&provider, false).await.unwrap();
        // Expand /Work then collapse it
        state.selected = 2; // /Work (after / and /Archive)
        state.expand_selected(&provider, false).await.unwrap();
        state.collapse_or_parent(); // collapses /Work

        // Set a filter that hides /Work/spec.md
        state.set_filter("archive".into());
        assert_eq!(state.visible_rows().len(), 2); // `/` and `/Archive`

        // Jump directly to `/Work/spec.md`
        let found = state.select_key(&NodeKey::Path("/Work/spec.md".into()));
        assert!(found);
        assert!(state.filter.is_empty());
        let rows = state.visible_rows();
        assert_eq!(rows[state.selected].display_path, "/Work/spec.md");

        // Unloaded node returns false
        assert!(!state.select_key(&NodeKey::Path("/NonExistent".into())));
    }

    #[test]
    fn diff_from_saved_and_diff_with_report_rules_and_deny_patterns() {
        let initial = Policy::tree(vec![NodeRule::path(
            "/Work",
            NodeGrant::new(AccessLevel::List, false),
        )]);
        let mut state = TreeAccessState::new(AddressingMode::PathBased, initial);
        assert!(state.diff_from_saved().is_empty());

        state.policy.rules[0].grant = NodeGrant::new(AccessLevel::Read, false);
        state.add_deny_pattern("*.kdbx".into()).unwrap();
        state.add_deny_pattern(".env".into()).unwrap();

        let diff = state.diff_from_saved();
        assert!(
            diff.iter()
                .any(|l| l.contains("~ rule /Work: list -> read"))
        );
        assert!(diff.iter().any(|l| l == "+ deny_pattern *.kdbx"));
        assert!(diff.iter().any(|l| l == "+ deny_pattern .env"));

        assert!(state.remove_deny_pattern(".env"));
        let diff_after = state.diff_from_saved();
        assert!(!diff_after.iter().any(|l| l.contains(".env")));

        let candidate = Policy::all_disk(AccessLevel::Read, false);
        let cand_diff = state.diff_with(&candidate);
        assert!(
            cand_diff
                .iter()
                .any(|l| l.contains("mode: tree -> all_disk(read)"))
        );
        assert!(cand_diff.iter().any(|l| l == "- deny_pattern *.kdbx"));
    }

    #[tokio::test]
    async fn refresh_preserves_loaded_child_subtrees() {
        let provider = MockStorageProvider::new(ProviderKind::YandexDisk);
        provider.add_folder("/Work");
        provider.add_file("/Work/doc.txt", b"hi", "text/plain");

        let mut state = TreeAccessState::new(AddressingMode::PathBased, Policy::default());
        state.expand_selected(&provider, false).await.unwrap();
        state.move_down(); // /Work
        state.expand_selected(&provider, false).await.unwrap();
        assert_eq!(state.visible_rows().len(), 3);

        // Force-reload root `/` -> `/Work` stays loaded & expanded with `/Work/doc.txt` cached
        state.selected = 0;
        state.expand_selected(&provider, true).await.unwrap();
        let rows = state.visible_rows();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[2].display_path, "/Work/doc.txt");
    }
}
