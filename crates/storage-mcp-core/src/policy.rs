//! Tree-based and full-disk access policy with monotonic widening checks.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};
use storage_api::{normalize_path, split_parent};

/// Ordered access levels for storage nodes.
///
/// Each higher level includes all capabilities of lower levels:
/// `None < List < Meta < Read < Write < Delete`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AccessLevel {
    /// Hidden and completely inaccessible.
    #[default]
    None,
    /// List folder children (name, kind, id, path, size) and inspect sizes.
    List,
    /// Inspect full metadata including native hashes, timestamps and export formats.
    Meta,
    /// Read file content and export virtual cloud documents.
    Read,
    /// Create folders, upload/overwrite files, move, copy and rename entries.
    Write,
    /// Delete entries (in addition to all write capabilities).
    Delete,
}

impl AccessLevel {
    /// All access levels in ascending order.
    pub const ALL: [Self; 6] = [
        Self::None,
        Self::List,
        Self::Meta,
        Self::Read,
        Self::Write,
        Self::Delete,
    ];

    /// Return `true` if `self` satisfies `required`.
    pub const fn allows(self, required: Self) -> bool {
        (self as u8) >= (required as u8)
    }

    /// Short canonical label for display, logs and TUI.
    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::List => "list",
            Self::Meta => "meta",
            Self::Read => "read",
            Self::Write => "write",
            Self::Delete => "delete",
        }
    }

    /// Step one level higher, saturating at [`Self::Delete`].
    pub const fn next(self) -> Self {
        match self {
            Self::None => Self::List,
            Self::List => Self::Meta,
            Self::Meta => Self::Read,
            Self::Read => Self::Write,
            Self::Write => Self::Delete,
            Self::Delete => Self::Delete,
        }
    }

    /// Step one level lower, saturating at [`Self::None`].
    pub const fn prev(self) -> Self {
        match self {
            Self::None => Self::None,
            Self::List => Self::None,
            Self::Meta => Self::List,
            Self::Read => Self::Meta,
            Self::Write => Self::Read,
            Self::Delete => Self::Write,
        }
    }
}

impl fmt::Display for AccessLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Access grant on a storage node: hierarchical level plus orthogonal sharing right.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NodeGrant {
    pub level: AccessLevel,
    #[serde(default)]
    pub share: bool,
}

impl NodeGrant {
    /// No access and no sharing.
    pub const NONE: Self = Self {
        level: AccessLevel::None,
        share: false,
    };

    /// Construct a grant with `level` and `share`.
    pub const fn new(level: AccessLevel, share: bool) -> Self {
        Self { level, share }
    }

    /// Return `true` if `self.level >= required`.
    pub const fn allows_level(self, required: AccessLevel) -> bool {
        self.level.allows(required)
    }

    /// Return `true` if sharing is permitted (requires both `share == true` and at least `List`).
    pub const fn allows_share(self) -> bool {
        self.share && self.level.allows(AccessLevel::List)
    }

    /// Return `true` if `self` grants strictly more access than `previous`.
    pub const fn widens_over(self, previous: Self) -> bool {
        (self.level as u8) > (previous.level as u8) || (self.share && !previous.share)
    }

    /// Conservative meet (most restrictive combination of two grants).
    pub const fn intersect(self, other: Self) -> Self {
        let level = if (self.level as u8) <= (other.level as u8) {
            self.level
        } else {
            other.level
        };
        Self {
            level,
            share: self.share && other.share,
        }
    }

    /// Join (least upper bound of two grants).
    pub const fn union(self, other: Self) -> Self {
        let level = if (self.level as u8) >= (other.level as u8) {
            self.level
        } else {
            other.level
        };
        Self {
            level,
            share: self.share || other.share,
        }
    }
}

/// Top-level policy evaluation mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PolicyMode {
    /// Default-deny tree mode: nothing is visible unless explicitly granted by a rule.
    #[default]
    Tree,
    /// Uniform grant applied to the entire storage.
    AllDisk {
        level: AccessLevel,
        #[serde(default)]
        share: bool,
    },
}

/// Node identifier used by a [`NodeRule`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKey {
    /// Normalized path starting with `/` (e.g. `/` or `/Work/Reports`).
    Path(String),
    /// Stable provider-assigned node ID (e.g. Google Drive or OneDrive item ID).
    Id(String),
}

impl NodeKey {
    /// Create a normalized path key if valid.
    pub fn path(raw: &str) -> Result<Self, storage_api::StorageError> {
        Ok(Self::Path(normalize_path(raw)?))
    }

    /// Create an ID key if non-empty and free of control characters.
    pub fn id(raw: &str) -> Result<Self, storage_api::StorageError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(storage_api::StorageError::InvalidInput(
                "invalid node id".into(),
            ));
        }
        Ok(Self::Id(trimmed.to_owned()))
    }
}

/// A single access rule attached to a path or provider node ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRule {
    pub key: NodeKey,
    /// Optional human-readable path for displaying ID-based rules in TUI/CLI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_path: Option<String>,
    pub grant: NodeGrant,
}

impl NodeRule {
    /// Construct a path-based rule (normalizes `path` when valid, otherwise stores raw for validation).
    pub fn path(path: impl AsRef<str>, grant: NodeGrant) -> Self {
        let normalized = normalize_path(path.as_ref()).unwrap_or_else(|_| path.as_ref().to_owned());
        Self {
            key: NodeKey::Path(normalized),
            display_path: None,
            grant,
        }
    }

    /// Construct an ID-based rule with an optional display path.
    pub fn id(id: impl Into<String>, display_path: Option<String>, grant: NodeGrant) -> Self {
        let display_path = display_path.map(|p| normalize_path(&p).unwrap_or(p));
        Self {
            key: NodeKey::Id(id.into()),
            display_path,
            grant,
        }
    }

    /// Return the normalized path associated with this rule (either from `NodeKey::Path` or
    /// `display_path`), if valid.
    fn rule_path(&self) -> Option<String> {
        match &self.key {
            NodeKey::Path(p) => normalize_path(p).ok(),
            NodeKey::Id(_) => self
                .display_path
                .as_deref()
                .and_then(|p| normalize_path(p).ok()),
        }
    }
}

const fn default_policy_version() -> u32 {
    Policy::CURRENT_VERSION
}

/// Complete access policy for a storage profile.
///
/// Defaults to [`PolicyMode::Tree`] with no rules (nothing visible).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default = "default_policy_version")]
    pub version: u32,
    #[serde(default)]
    pub mode: PolicyMode,
    #[serde(default)]
    pub rules: Vec<NodeRule>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: Self::CURRENT_VERSION,
            mode: PolicyMode::Tree,
            rules: Vec::new(),
        }
    }
}

impl Policy {
    /// Current schema version for serialized policies.
    pub const CURRENT_VERSION: u32 = 1;

    /// Construct an `AllDisk` policy.
    pub fn all_disk(level: AccessLevel, share: bool) -> Self {
        Self {
            version: Self::CURRENT_VERSION,
            mode: PolicyMode::AllDisk { level, share },
            rules: Vec::new(),
        }
    }

    /// Construct a `Tree` policy with the given rules.
    pub fn tree(rules: Vec<NodeRule>) -> Self {
        Self {
            version: Self::CURRENT_VERSION,
            mode: PolicyMode::Tree,
            rules,
        }
    }

    /// Return `true` if the policy contains any ID-based rules.
    pub fn has_id_rules(&self) -> bool {
        self.rules.iter().any(|r| matches!(r.key, NodeKey::Id(_)))
    }

    /// Compute the effective grant for a normalized (or raw) path.
    ///
    /// In [`PolicyMode::AllDisk`], returns the global grant.
    /// In [`PolicyMode::Tree`], returns the grant of the deepest matching [`NodeKey::Path`]
    /// ancestor rule, or [`NodeGrant::NONE`] if none matches.
    pub fn effective_for_path(&self, path: &str) -> NodeGrant {
        match self.mode {
            PolicyMode::AllDisk { level, share } => NodeGrant { level, share },
            PolicyMode::Tree => {
                let Ok(norm_path) = normalize_path(path) else {
                    return NodeGrant::NONE;
                };
                self.deepest_path_match(&norm_path)
                    .map(|(_, grant)| grant)
                    .unwrap_or(NodeGrant::NONE)
            }
        }
    }

    /// Compute the effective grant using both an optional path and an ID ancestry chain
    /// ordered from root to node (`[root_id, ..., parent_id, node_id]`).
    ///
    /// Supports both ID-based rules (Google Drive / OneDrive) and path-based rules.
    /// The rule closest to the target node wins; on exact ties at the same distance from
    /// the target, the more restrictive grant wins (fail-closed).
    pub fn effective_for_ancestry(&self, path: Option<&str>, id_chain: &[&str]) -> NodeGrant {
        match self.mode {
            PolicyMode::AllDisk { level, share } => NodeGrant { level, share },
            PolicyMode::Tree => {
                let path_match = path.and_then(|p| {
                    let norm = normalize_path(p).ok()?;
                    let target_depth = path_depth(&norm);
                    let (rule_depth, grant) = self.deepest_path_match(&norm)?;
                    Some((target_depth.saturating_sub(rule_depth), grant))
                });

                let id_match = self.closest_id_match(id_chain);

                match (path_match, id_match) {
                    (None, None) => NodeGrant::NONE,
                    (Some((_, g)), None) | (None, Some((_, g))) => g,
                    (Some((p_dist, p_grant)), Some((i_dist, i_grant))) => {
                        if i_dist < p_dist {
                            i_grant
                        } else if p_dist < i_dist {
                            p_grant
                        } else {
                            p_grant.intersect(i_grant)
                        }
                    }
                }
            }
        }
    }

    /// Return `true` if `path` is a transit folder: its own effective access is [`AccessLevel::None`],
    /// yet at least one strict descendant has effective access above [`AccessLevel::None`].
    pub fn is_transit_folder(&self, path: &str) -> bool {
        if !matches!(self.mode, PolicyMode::Tree) {
            return false;
        }
        let Ok(norm_path) = normalize_path(path) else {
            return false;
        };
        if self.effective_for_path(&norm_path).level != AccessLevel::None {
            return false;
        }
        !self.transit_children(&norm_path).is_empty()
    }

    /// Return sorted, deduplicated immediate child folder names under `path` that lead toward
    /// granted descendants. Returns an empty vector if `path` is not a transit folder.
    pub fn transit_children(&self, path: &str) -> Vec<String> {
        if !matches!(self.mode, PolicyMode::Tree) {
            return Vec::new();
        }
        let Ok(norm_path) = normalize_path(path) else {
            return Vec::new();
        };
        if self.effective_for_path(&norm_path).level != AccessLevel::None {
            return Vec::new();
        }

        let mut children = BTreeSet::new();
        for rule in &self.rules {
            if rule.grant.level == AccessLevel::None {
                continue;
            }
            let Some(rule_path) = rule.rule_path() else {
                continue;
            };
            if !is_strict_descendant(&norm_path, &rule_path) {
                continue;
            }
            // For path rules, verify the rule isn't overridden/narrowed to None at the same path.
            if matches!(rule.key, NodeKey::Path(_))
                && self.effective_for_path(&rule_path).level == AccessLevel::None
            {
                continue;
            }
            if let Some(child_name) = immediate_child_segment(&norm_path, &rule_path) {
                children.insert(child_name.to_owned());
            }
        }
        children.into_iter().collect()
    }

    /// Return `true` if any strict descendant rule under `path` lowers access below its parent.
    ///
    /// Used so providers with native folder sizes (e.g. OneDrive `folder.size`) never leak the
    /// sizes of hidden or restricted subfolders, and so folder move/copy/rename/delete cannot
    /// escape or bypass subtree restrictions.
    pub fn has_hidden_descendants(&self, path: &str) -> bool {
        if !matches!(self.mode, PolicyMode::Tree) {
            return false;
        }
        let Ok(norm_path) = normalize_path(path) else {
            return false;
        };
        let self_level = self.effective_for_path(&norm_path).level;

        for rule in &self.rules {
            let Some(rule_path) = rule.rule_path() else {
                continue;
            };
            if !is_strict_descendant(&norm_path, &rule_path) {
                continue;
            }
            let parent_level = split_parent(&rule_path)
                .ok()
                .flatten()
                .map(|(pp, _)| self.effective_for_path(&pp).level)
                .unwrap_or(self_level);
            if rule.grant.level < parent_level || rule.grant.level < self_level {
                return true;
            }
        }
        false
    }

    /// Validate policy integrity and return a list of human-readable issues (empty means valid).
    pub fn validate(&self) -> Vec<String> {
        let mut issues = Vec::new();
        if self.version == 0 || self.version > Self::CURRENT_VERSION {
            issues.push(format!(
                "unsupported policy version {} (expected 1..={})",
                self.version,
                Self::CURRENT_VERSION
            ));
        }

        if let PolicyMode::AllDisk { level, share } = self.mode
            && share
            && level == AccessLevel::None
        {
            issues.push(
                "all_disk mode enables `share` while `level` is `none`; grant at least `list`"
                    .into(),
            );
        }

        let mut seen_paths = HashSet::new();
        let mut seen_ids = HashSet::new();
        for (idx, rule) in self.rules.iter().enumerate() {
            match &rule.key {
                NodeKey::Path(raw) => match normalize_path(raw) {
                    Ok(norm) => {
                        if !seen_paths.insert(norm.clone()) {
                            issues.push(format!("rule #{idx}: duplicate path rule `{norm}`"));
                        }
                    }
                    Err(err) => {
                        issues.push(format!("rule #{idx}: invalid path `{raw}`: {err}"));
                    }
                },
                NodeKey::Id(raw) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                        issues.push(format!("rule #{idx}: invalid node id `{raw}`"));
                    } else if !seen_ids.insert(trimmed.to_owned()) {
                        issues.push(format!("rule #{idx}: duplicate id rule `{trimmed}`"));
                    }
                }
            }
            if let Some(dp) = &rule.display_path
                && let Err(err) = normalize_path(dp)
            {
                issues.push(format!("rule #{idx}: invalid display_path `{dp}`: {err}"));
            }
            if rule.grant.share && rule.grant.level == AccessLevel::None {
                issues.push(format!(
                    "rule #{idx}: `share` is enabled while `level` is `none`; grant at least `list`"
                ));
            }
        }
        issues
    }

    fn deepest_path_match(&self, norm_path: &str) -> Option<(usize, NodeGrant)> {
        let mut best: Option<(usize, NodeGrant)> = None;
        for rule in &self.rules {
            let NodeKey::Path(raw) = &rule.key else {
                continue;
            };
            let Ok(rule_path) = normalize_path(raw) else {
                continue;
            };
            if !is_same_or_ancestor(&rule_path, norm_path) {
                continue;
            }
            let depth = path_depth(&rule_path);
            best = match best {
                None => Some((depth, rule.grant)),
                Some((best_depth, _)) if depth > best_depth => Some((depth, rule.grant)),
                Some((best_depth, best_grant)) if depth == best_depth => {
                    Some((best_depth, best_grant.intersect(rule.grant)))
                }
                Some(existing) => Some(existing),
            };
        }
        best
    }

    fn closest_id_match(&self, id_chain: &[&str]) -> Option<(usize, NodeGrant)> {
        if id_chain.is_empty() {
            return None;
        }
        let len = id_chain.len();
        let mut best: Option<(usize, NodeGrant)> = None;
        for (idx, candidate_id) in id_chain.iter().enumerate() {
            let dist = len - 1 - idx;
            let mut matched: Option<NodeGrant> = None;
            for rule in &self.rules {
                if let NodeKey::Id(rule_id) = &rule.key
                    && rule_id.trim() == *candidate_id
                {
                    matched = Some(match matched {
                        None => rule.grant,
                        Some(prev) => prev.intersect(rule.grant),
                    });
                }
            }
            if let Some(grant) = matched {
                best = match best {
                    None => Some((dist, grant)),
                    Some((best_dist, _)) if dist < best_dist => Some((dist, grant)),
                    Some((best_dist, best_grant)) if dist == best_dist => {
                        Some((best_dist, best_grant.intersect(grant)))
                    }
                    Some(existing) => Some(existing),
                };
            }
        }
        best
    }

    fn id_rule_map(&self) -> HashMap<String, NodeGrant> {
        let mut map: HashMap<String, NodeGrant> = HashMap::new();
        for rule in &self.rules {
            if let NodeKey::Id(id) = &rule.key {
                let key = id.trim().to_owned();
                map.entry(key)
                    .and_modify(|g| *g = g.intersect(rule.grant))
                    .or_insert(rule.grant);
            }
        }
        map
    }

    fn max_rule_grant(&self) -> NodeGrant {
        self.rules
            .iter()
            .fold(NodeGrant::NONE, |acc, r| acc.union(r.grant))
    }
}

/// Mathematically conservative widening check between `previous` and `next` policies.
///
/// Returns `true` if `next` might grant higher [`AccessLevel`] or `share` on any node compared
/// to `previous`. Safe to use as an approval gate (`Approvable`).
pub fn widens(previous: &Policy, next: &Policy) -> bool {
    match (previous.mode, next.mode) {
        (
            PolicyMode::AllDisk {
                level: prev_level,
                share: prev_share,
            },
            PolicyMode::AllDisk {
                level: next_level,
                share: next_share,
            },
        ) => {
            let prev_grant = NodeGrant::new(prev_level, prev_share);
            let next_grant = NodeGrant::new(next_level, next_share);
            next_grant.widens_over(prev_grant)
        }
        (
            PolicyMode::Tree,
            PolicyMode::AllDisk {
                level: next_level,
                share: next_share,
            },
        ) => next_level > AccessLevel::None || next_share,
        (
            PolicyMode::AllDisk {
                level: prev_level,
                share: prev_share,
            },
            PolicyMode::Tree,
        ) => {
            let prev_grant = NodeGrant::new(prev_level, prev_share);
            next.rules.iter().any(|r| r.grant.widens_over(prev_grant))
        }
        (PolicyMode::Tree, PolicyMode::Tree) => widens_tree(previous, next),
    }
}

fn widens_tree(previous: &Policy, next: &Policy) -> bool {
    // 1. Exact check over every path partition boundary in prev ∪ next (plus root).
    let mut paths = BTreeSet::new();
    paths.insert("/".to_owned());
    for rule in previous.rules.iter().chain(next.rules.iter()) {
        if let NodeKey::Path(raw) = &rule.key
            && let Ok(norm) = normalize_path(raw)
        {
            paths.insert(norm);
        }
    }
    for path in &paths {
        let prev_grant = previous.effective_for_path(path);
        let next_grant = next.effective_for_path(path);
        if next_grant.widens_over(prev_grant) {
            return true;
        }
    }

    // 2. Conservative check over ID-based rules (since parent-child ID topology is external).
    let prev_ids = previous.id_rule_map();
    let next_ids = next.id_rule_map();

    for (id, &next_grant) in &next_ids {
        match prev_ids.get(id) {
            Some(&prev_grant) => {
                if next_grant.widens_over(prev_grant) {
                    return true;
                }
            }
            None => {
                // Newly added ID rule could grant more than the default NONE.
                if next_grant.widens_over(NodeGrant::NONE) {
                    return true;
                }
            }
        }
    }

    // Removing an ID rule could expose the node to a broader ancestor rule in `next`.
    let max_next = next.max_rule_grant();
    for (id, &prev_grant) in &prev_ids {
        if !next_ids.contains_key(id) && max_next.widens_over(prev_grant) {
            return true;
        }
    }

    false
}

/// Source of the active [`Policy`], loaded fresh on every MCP tool call.
pub trait PolicySource: Send + Sync {
    fn load_policy(&self) -> Policy;
}

/// In-memory [`PolicySource`] supporting live updates (useful for tests and hot reload).
pub struct MemoryPolicySource {
    policy: RwLock<Policy>,
}

impl MemoryPolicySource {
    pub fn new(policy: Policy) -> Self {
        Self {
            policy: RwLock::new(policy),
        }
    }

    /// Replace the active policy immediately.
    pub fn set_policy(&self, policy: Policy) {
        *self.policy.write().expect("policy lock poisoned") = policy;
    }
}

impl PolicySource for MemoryPolicySource {
    fn load_policy(&self) -> Policy {
        self.policy.read().expect("policy lock poisoned").clone()
    }
}

fn is_same_or_ancestor(ancestor: &str, path: &str) -> bool {
    if ancestor == "/" {
        return true;
    }
    path == ancestor
        || (path.len() > ancestor.len()
            && path.starts_with(ancestor)
            && path.as_bytes()[ancestor.len()] == b'/')
}

fn is_strict_descendant(parent: &str, descendant: &str) -> bool {
    if parent == "/" {
        return descendant != "/";
    }
    descendant.len() > parent.len()
        && descendant.starts_with(parent)
        && descendant.as_bytes()[parent.len()] == b'/'
}

fn immediate_child_segment<'a>(parent: &str, descendant: &'a str) -> Option<&'a str> {
    let rest = if parent == "/" {
        descendant.strip_prefix('/')?
    } else {
        descendant.strip_prefix(parent)?.strip_prefix('/')?
    };
    let seg = rest.split('/').next()?;
    if seg.is_empty() { None } else { Some(seg) }
}

fn path_depth(norm: &str) -> usize {
    if norm == "/" {
        0
    } else {
        norm.bytes().filter(|&b| b == b'/').count()
    }
}
