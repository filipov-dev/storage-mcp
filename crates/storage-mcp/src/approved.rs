//! Owner-approved profile policy and connection settings in the OS keychain via `mcp_kit::approval`.
//!
//! Both the tree access policy (`storage-mcp.policy`) and the storage connection settings
//! (`storage-mcp.connection`) are stored as approved values: widening access, enabling `share`,
//! switching to full-disk mode, or changing the storage provider/endpoint/account requires
//! Touch ID or the macOS password on macOS.

use anyhow::{anyhow, bail};
use mcp_kit::approval::policy::{
    Approvable, PolicyStore, load_policy_with as kit_load, platform_policy_store, read_policy,
    save_policy_with as kit_save,
};
use mcp_kit::approval::{ApprovalError, ApproveOutcome, Presence, platform_presence};
use serde::{Deserialize, Serialize};
use storage_api::StorageAccountConfig;
use storage_mcp_core::policy::{self, Policy, PolicyMode};

pub const BIN: &str = "storage-mcp";
pub const POLICY_KIND: &str = "policy";
pub const CONNECTION_KIND: &str = "connection";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Saved {
    WithoutPrompt,
    AfterPrompt,
}

#[derive(Debug, Clone)]
pub struct LoadedValue<T> {
    pub value: T,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ApprovedPolicy(pub Policy);

impl Approvable for ApprovedPolicy {
    fn minimal() -> Self {
        Self(Policy::default())
    }

    fn widens(&self, previous: &Self) -> bool {
        policy::widens(&previous.0, &self.0)
    }

    fn summary(&self) -> String {
        match &self.0.mode {
            PolicyMode::AllDisk { level, share } => {
                if *share {
                    format!("full-disk access ({level} + share)")
                } else {
                    format!("full-disk access ({level})")
                }
            }
            PolicyMode::Tree => {
                let count = self.0.rules.len();
                let noun = if count == 1 { "rule" } else { "rules" };
                format!("tree access policy with {count} {noun}")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ApprovedConnection(pub StorageAccountConfig);

impl Approvable for ApprovedConnection {
    fn minimal() -> Self {
        Self(StorageAccountConfig::empty())
    }

    /// Any change to a non-empty connection config is treated as widening because it determines
    /// where passwords, S3 keys or OAuth tokens are sent.
    fn widens(&self, previous: &Self) -> bool {
        !self.0.is_empty() && self != previous
    }

    fn summary(&self) -> String {
        format!("connecting to {}", self.0.summary_label())
    }
}

pub fn load_policy(profile: &str) -> LoadedValue<Policy> {
    match platform_policy_store(BIN, POLICY_KIND) {
        Ok(store) => load_policy_with(&store, profile),
        Err(err) => LoadedValue {
            value: Policy::default(),
            warning: Some(format!(
                "cannot read the approved policy of profile `{profile}` ({err}); nothing in the \
                 storage is visible to the agent"
            )),
        },
    }
}

pub fn load_policy_with(store: &dyn PolicyStore, profile: &str) -> LoadedValue<Policy> {
    let loaded = kit_load::<ApprovedPolicy>(store, profile);
    let warning = loaded.warning(BIN, POLICY_KIND, profile).map(|warning| {
        format!("{warning}; with the minimal policy nothing in the storage is visible")
    });
    LoadedValue {
        value: loaded.value.0,
        warning,
    }
}

pub fn save_policy(profile: &str, policy: &Policy) -> anyhow::Result<Saved> {
    let store = platform_policy_store(BIN, POLICY_KIND).map_err(|err| anyhow!(err))?;
    let presence = platform_presence();
    save_policy_with(&store, presence.as_deref(), profile, policy)
}

pub fn save_policy_with(
    store: &dyn PolicyStore,
    presence: Option<&dyn Presence>,
    profile: &str,
    policy: &Policy,
) -> anyhow::Result<Saved> {
    let problems = policy.validate();
    if !problems.is_empty() {
        bail!("the policy is not saved: {}", problems.join("; "));
    }
    let value = ApprovedPolicy(policy.clone());
    save(store, presence, profile, &value, "policy")
}

pub fn load_connection(profile: &str) -> anyhow::Result<Option<StorageAccountConfig>> {
    let store = platform_policy_store(BIN, CONNECTION_KIND).map_err(|err| anyhow!(err))?;
    load_connection_with(&store, profile)
}

pub fn load_connection_with(
    store: &dyn PolicyStore,
    profile: &str,
) -> anyhow::Result<Option<StorageAccountConfig>> {
    let value = read_policy::<ApprovedConnection>(store, profile).map_err(|err| {
        anyhow!(
            "cannot read the approved storage connection of profile `{profile}` from the system \
             keychain: {err}"
        )
    })?;
    Ok(value.filter(|c| !c.0.is_empty()).map(|c| c.0))
}

pub fn save_connection(profile: &str, account: &StorageAccountConfig) -> anyhow::Result<Saved> {
    let store = platform_policy_store(BIN, CONNECTION_KIND).map_err(|err| anyhow!(err))?;
    let presence = platform_presence();
    save_connection_with(&store, presence.as_deref(), profile, account)
}

pub fn save_connection_with(
    store: &dyn PolicyStore,
    presence: Option<&dyn Presence>,
    profile: &str,
    account: &StorageAccountConfig,
) -> anyhow::Result<Saved> {
    if !account.is_empty() {
        account.validate()?;
    }
    save(
        store,
        presence,
        profile,
        &ApprovedConnection(account.clone()),
        "storage connection",
    )
}

/// Delete approved policy, connection and `allow_path` access entries for `profile`.
pub fn forget(profile: &str) -> anyhow::Result<()> {
    storage_api::validate_profile_name(profile)?;
    if let Some(store) = mcp_kit::approval::platform_store(BIN) {
        let _ = store.remove(profile);
    }
    for kind in [POLICY_KIND, CONNECTION_KIND] {
        if let Ok(store) = platform_policy_store(BIN, kind) {
            store.remove(profile).map_err(|err| anyhow!(err))?;
        }
    }
    Ok(())
}

fn save<T: Approvable>(
    store: &dyn PolicyStore,
    presence: Option<&dyn Presence>,
    profile: &str,
    value: &T,
    label: &str,
) -> anyhow::Result<Saved> {
    storage_api::validate_profile_name(profile)?;
    let target = format!("{BIN} profile \"{profile}\"");
    match kit_save(store, presence, profile, &target, value) {
        Ok(ApproveOutcome::SavedAfterPrompt) => Ok(Saved::AfterPrompt),
        Ok(ApproveOutcome::SavedWithoutPrompt | ApproveOutcome::Removed) => {
            Ok(Saved::WithoutPrompt)
        }
        Err(ApprovalError::Denied(reason)) => {
            Err(anyhow!("saving the {label} was cancelled ({reason})"))
        }
        Err(other) => Err(anyhow!(
            "cannot save the {label} of profile `{profile}`: {other}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use mcp_kit::approval::testing::{FakePresence, MemoryPolicyStore};
    use storage_mcp_core::policy::{AccessLevel, NodeGrant, NodeKey, NodeRule};

    use super::*;

    #[test]
    fn widening_policy_prompts_and_narrowing_does_not() {
        let store = MemoryPolicyStore::default();
        let allow = FakePresence::new(true);
        let deny = FakePresence::new(false);

        let p1 = Policy {
            version: 1,
            mode: PolicyMode::Tree,
            rules: vec![NodeRule {
                key: NodeKey::Path("/Work".into()),
                display_path: None,
                grant: NodeGrant::new(AccessLevel::Read, false),
            }],
            deny_patterns: Vec::new(),
        };

        // Widening denied
        assert!(save_policy_with(&store, Some(&deny), "work", &p1).is_err());
        // Widening approved
        assert_eq!(
            save_policy_with(&store, Some(&allow), "work", &p1).unwrap(),
            Saved::AfterPrompt
        );
        // Narrowing needs no prompt (works even with deny)
        let p2 = Policy {
            version: 1,
            mode: PolicyMode::Tree,
            rules: vec![NodeRule {
                key: NodeKey::Path("/Work".into()),
                display_path: None,
                grant: NodeGrant::new(AccessLevel::List, false),
            }],
            deny_patterns: Vec::new(),
        };
        assert_eq!(
            save_policy_with(&store, Some(&deny), "work", &p2).unwrap(),
            Saved::WithoutPrompt
        );
    }
}
