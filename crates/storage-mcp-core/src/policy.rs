//! Tree-based and full-disk access policy with monotonic widening checks.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};
use storage_api::{Entry, normalize_path, path_ancestors, split_parent};

/// Maximum length of a single deny-mask pattern in bytes.
pub const MAX_DENY_PATTERN_LEN: usize = 256;

/// Maximum serialized policy JSON size accepted by [`Policy::from_export_json`] (1 MiB).
pub const MAX_EXPORT_JSON_BYTES: usize = 1024 * 1024;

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
    /// Case-insensitive glob masks (supporting `*` and `?`) that strictly override all grants.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_patterns: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: Self::CURRENT_VERSION,
            mode: PolicyMode::Tree,
            rules: Vec::new(),
            deny_patterns: Vec::new(),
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
            deny_patterns: Vec::new(),
        }
    }

    /// Construct a `Tree` policy with the given rules.
    pub fn tree(rules: Vec<NodeRule>) -> Self {
        Self {
            version: Self::CURRENT_VERSION,
            mode: PolicyMode::Tree,
            rules,
            deny_patterns: Vec::new(),
        }
    }

    /// Return `true` if the policy contains any ID-based rules.
    pub fn has_id_rules(&self) -> bool {
        self.rules.iter().any(|r| matches!(r.key, NodeKey::Id(_)))
    }

    /// Return `true` if `name` or `full_path` matches any configured deny-mask pattern.
    pub fn is_denied_by_pattern(&self, name: &str, full_path: Option<&str>) -> bool {
        self.deny_patterns
            .iter()
            .any(|pattern| matches_deny_pattern(pattern, name, full_path))
    }

    /// Validate and append a deny-mask pattern, deduplicating exact entries.
    pub fn add_deny_pattern(&mut self, pattern: impl Into<String>) -> Result<(), String> {
        let validated = validate_deny_pattern(&pattern.into())?;
        if !self.deny_patterns.iter().any(|p| p == &validated) {
            self.deny_patterns.push(validated);
        }
        Ok(())
    }

    /// Remove an exact deny-mask pattern. Returns `true` if a pattern was removed.
    pub fn remove_deny_pattern(&mut self, pattern: &str) -> bool {
        let target = pattern.trim();
        let before = self.deny_patterns.len();
        self.deny_patterns.retain(|p| p != target);
        self.deny_patterns.len() < before
    }

    /// Compute the effective grant for a normalized (or raw) path.
    ///
    /// Deny-mask patterns strictly override all grants (including [`PolicyMode::AllDisk`]).
    /// In [`PolicyMode::AllDisk`], returns the global grant unless denied by a pattern.
    /// In [`PolicyMode::Tree`], returns the grant of the deepest matching [`NodeKey::Path`]
    /// ancestor rule, or [`NodeGrant::NONE`] if none matches.
    pub fn effective_for_path(&self, path: &str) -> NodeGrant {
        let Ok(norm_path) = normalize_path(path) else {
            return NodeGrant::NONE;
        };
        let name = path_basename(&norm_path);
        if self.is_denied_by_pattern(name, Some(&norm_path)) {
            return NodeGrant::NONE;
        }
        match self.mode {
            PolicyMode::AllDisk { level, share } => NodeGrant { level, share },
            PolicyMode::Tree => self
                .deepest_path_match(&norm_path)
                .map(|(_, grant)| grant)
                .unwrap_or(NodeGrant::NONE),
        }
    }

    /// Alias for [`Self::effective_for_path`].
    pub fn effective_grant_for_path(&self, path: &str) -> NodeGrant {
        self.effective_for_path(path)
    }

    /// Compute the effective grant for a storage [`Entry`], enforcing deny patterns first.
    pub fn effective_grant_for_entry(&self, entry: &Entry) -> NodeGrant {
        if self.is_denied_by_pattern(&entry.name, entry.path.as_deref()) {
            return NodeGrant::NONE;
        }
        let mut chain: Vec<&str> = entry.parent_ids.iter().map(String::as_str).collect();
        if let Some(id) = entry.id.as_deref() {
            chain.push(id);
        }
        self.effective_for_ancestry(entry.path.as_deref(), &chain)
    }

    /// Compute the effective grant using entry name, optional path and ID ancestry chain.
    ///
    /// Enforces [`Self::deny_patterns`] before evaluating mode/tree rules.
    pub fn effective_for_entry_ancestry(
        &self,
        name: &str,
        path: Option<&str>,
        id_chain: &[&str],
    ) -> NodeGrant {
        if self.is_denied_by_pattern(name, path) {
            return NodeGrant::NONE;
        }
        self.effective_for_ancestry(path, id_chain)
    }

    /// Compute the effective grant using both an optional path and an ID ancestry chain
    /// ordered from root to node (`[root_id, ..., parent_id, node_id]`).
    ///
    /// Deny-mask patterns strictly override all grants (including [`PolicyMode::AllDisk`]).
    /// Supports both ID-based rules (Google Drive / OneDrive) and path-based rules.
    /// The rule closest to the target node wins; on exact ties at the same distance from
    /// the target, the more restrictive grant wins (fail-closed).
    pub fn effective_for_ancestry(&self, path: Option<&str>, id_chain: &[&str]) -> NodeGrant {
        if let Some(p) = path {
            let norm_opt = normalize_path(p).ok();
            let check_path = norm_opt.as_deref().unwrap_or(p);
            let name = path_basename(check_path);
            if self.is_denied_by_pattern(name, Some(check_path)) {
                return NodeGrant::NONE;
            }
        }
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

    /// Mathematically conservative widening check (delegates to [`widens`]).
    pub fn widens(previous: &Self, next: &Self) -> bool {
        widens(previous, next)
    }

    /// Serialize the policy to pretty-printed JSON suitable for export/backup.
    pub fn to_export_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Parse and validate a policy exported by [`Self::to_export_json`].
    ///
    /// Rejects inputs larger than [`MAX_EXPORT_JSON_BYTES`] (1 MiB), unsupported schema versions,
    /// invalid/duplicate rule keys, and invalid deny patterns.
    pub fn from_export_json(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_EXPORT_JSON_BYTES {
            return Err(format!(
                "policy JSON exceeds maximum allowed size of {MAX_EXPORT_JSON_BYTES} bytes"
            ));
        }
        let policy: Self =
            serde_json::from_str(raw).map_err(|err| format!("invalid policy JSON: {err}"))?;
        if policy.version != Self::CURRENT_VERSION {
            return Err(format!(
                "unsupported policy version {} (expected {})",
                policy.version,
                Self::CURRENT_VERSION
            ));
        }
        let issues = policy.validate();
        if !issues.is_empty() {
            return Err(issues.join("; "));
        }
        Ok(policy)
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
            if self.is_denied_by_pattern(path_basename(&rule_path), Some(&rule_path)) {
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

        let mut seen_patterns = HashSet::new();
        for (idx, raw) in self.deny_patterns.iter().enumerate() {
            match validate_deny_pattern(raw) {
                Ok(pat) => {
                    if !seen_patterns.insert(pat.clone()) {
                        issues.push(format!(
                            "deny_pattern #{idx}: duplicate deny pattern `{pat}`"
                        ));
                    }
                }
                Err(err) => {
                    issues.push(format!("deny_pattern #{idx}: {err}"));
                }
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
/// to `previous`, or if any existing deny-mask pattern in `previous.deny_patterns` was removed
/// or modified. Safe to use as an approval gate (`Approvable`).
pub fn widens(previous: &Policy, next: &Policy) -> bool {
    if previous
        .deny_patterns
        .iter()
        .any(|p| !next.deny_patterns.contains(p))
    {
        return true;
    }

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

fn path_basename(path: &str) -> &str {
    if path == "/" {
        ""
    } else {
        path.rsplit('/').next().unwrap_or("")
    }
}

fn validate_deny_pattern(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("deny pattern is empty".to_owned());
    }
    if trimmed.len() > MAX_DENY_PATTERN_LEN {
        return Err(format!(
            "deny pattern exceeds maximum length of {MAX_DENY_PATTERN_LEN} bytes"
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err("deny pattern contains control characters".to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Case-insensitive glob matching for deny-mask patterns supporting `*` (0+ chars) and `?`
/// (single char) using a polynomial-time iterative matcher (no exponential backtracking).
///
/// - If `pattern` contains `/`, matches against `full_path` (normalized), its ancestor paths,
///   and non-anchored path suffixes (for patterns without a leading `/`).
/// - Otherwise, matches against the entry `name` (basename) AND every path component of
///   `full_path` (so `.env`, `*.kdbx`, or `secrets` denies `/a/secrets/file.txt` as well as
///   `/a/.env`).
pub fn matches_deny_pattern(pattern: &str, name: &str, full_path: Option<&str>) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }

    if pat.contains('/') {
        let norm_pat = if pat.len() > 1 {
            pat.trim_end_matches('/')
        } else {
            pat
        };
        if norm_pat.is_empty() {
            return false;
        }
        let anchored = norm_pat.starts_with('/');
        if let Some(fp) = full_path {
            let norm = normalize_path(fp).unwrap_or_else(|_| fp.trim().to_owned());
            let candidates = path_ancestors(&norm).unwrap_or_else(|_| vec![norm.clone()]);
            for cand in candidates {
                if cand == "/" && norm_pat != "/" {
                    continue;
                }
                if glob_match_ci(norm_pat, &cand) {
                    return true;
                }
                if !anchored {
                    let stripped = cand.trim_start_matches('/');
                    if glob_match_ci(norm_pat, stripped) {
                        return true;
                    }
                    // Also check every `/` boundary suffix (e.g. `secrets/*.key` against
                    // `/work/secrets/id.key`).
                    let mut rest = stripped;
                    while let Some((_, suffix)) = rest.split_once('/') {
                        if glob_match_ci(norm_pat, suffix) {
                            return true;
                        }
                        rest = suffix;
                    }
                }
            }
            return false;
        }
        return !name.is_empty() && name != "/" && glob_match_ci(norm_pat, name);
    }

    if !name.is_empty() && name != "/" && glob_match_ci(pat, name) {
        return true;
    }
    if let Some(fp) = full_path {
        let norm = normalize_path(fp).unwrap_or_else(|_| fp.trim().to_owned());
        for component in norm.split('/').filter(|seg| !seg.is_empty()) {
            if glob_match_ci(pat, component) {
                return true;
            }
        }
    }
    false
}

/// Iterative O(|pattern| * |text|) case-insensitive glob matcher supporting `*` and `?`.
fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let s: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_si = 0usize;

    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_si = si;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Produce concise, deterministic human-readable diff lines comparing `prev` and `next` policies.
///
/// Covers `mode` (`all_disk` vs `tree`) changes, added/changed/removed rules, and added/removed
/// `deny_patterns`. Returns an empty vector when the policies have no semantic differences.
pub fn policy_diff(prev: &Policy, next: &Policy) -> Vec<String> {
    let mut lines = Vec::new();

    if prev.mode != next.mode {
        lines.push(format!(
            "mode: {} -> {}",
            format_mode(prev.mode),
            format_mode(next.mode)
        ));
    }

    let prev_rules = canonical_rule_map(prev);
    let next_rules = canonical_rule_map(next);

    let mut all_keys = BTreeSet::new();
    for key in prev_rules.keys().chain(next_rules.keys()) {
        all_keys.insert(key.clone());
    }
    for key in all_keys {
        match (prev_rules.get(&key), next_rules.get(&key)) {
            (None, Some(new_grant)) => {
                lines.push(format!(
                    "+ rule {}: {}",
                    format_key(&key),
                    format_grant(*new_grant)
                ));
            }
            (Some(old_grant), None) => {
                lines.push(format!(
                    "- rule {}: {}",
                    format_key(&key),
                    format_grant(*old_grant)
                ));
            }
            (Some(old_grant), Some(new_grant)) if old_grant != new_grant => {
                lines.push(format!(
                    "~ rule {}: {} -> {}",
                    format_key(&key),
                    format_grant(*old_grant),
                    format_grant(*new_grant)
                ));
            }
            _ => {}
        }
    }

    let prev_pats: BTreeSet<&str> = prev.deny_patterns.iter().map(String::as_str).collect();
    let next_pats: BTreeSet<&str> = next.deny_patterns.iter().map(String::as_str).collect();
    for pat in next_pats.difference(&prev_pats) {
        lines.push(format!("+ deny_pattern {pat}"));
    }
    for pat in prev_pats.difference(&next_pats) {
        lines.push(format!("- deny_pattern {pat}"));
    }

    lines
}

fn canonical_rule_map(policy: &Policy) -> BTreeMap<NodeKey, NodeGrant> {
    let mut map = BTreeMap::new();
    for rule in &policy.rules {
        let key = match &rule.key {
            NodeKey::Path(raw) => {
                NodeKey::Path(normalize_path(raw).unwrap_or_else(|_| raw.clone()))
            }
            NodeKey::Id(raw) => NodeKey::Id(raw.trim().to_owned()),
        };
        map.entry(key)
            .and_modify(|g: &mut NodeGrant| *g = g.intersect(rule.grant))
            .or_insert(rule.grant);
    }
    map
}

fn format_mode(mode: PolicyMode) -> String {
    match mode {
        PolicyMode::Tree => "tree".to_owned(),
        PolicyMode::AllDisk { level, share } => {
            if share {
                format!("all_disk({level}+share)")
            } else {
                format!("all_disk({level})")
            }
        }
    }
}

fn format_grant(grant: NodeGrant) -> String {
    if grant.share {
        format!("{}+share", grant.level)
    } else {
        grant.level.label().to_owned()
    }
}

fn format_key(key: &NodeKey) -> String {
    match key {
        NodeKey::Path(p) => p.clone(),
        NodeKey::Id(id) => format!("id:{id}"),
    }
}
