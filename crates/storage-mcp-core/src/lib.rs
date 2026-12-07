//! Tree access policy, audit journal and MCP tools for `storage-mcp`.

pub mod cursor;
pub mod error;
pub mod journal;
pub mod jq;
pub mod local_files;
pub mod policy;
pub mod server;
pub mod tools;

pub use cursor::{CursorCodec, CursorPayload};
pub use error::{NOT_FOUND_OR_ACCESSIBLE, ToolError};
pub use journal::{
    DEFAULT_MAX_JOURNAL_LINES, FileJournal, Journal, JournalEntry, JournalOutcome, MemoryJournal,
};
pub use jq::{FilterOutput, JqFilter, JqRunner, run_worker};
pub use local_files::LocalFilePolicy;
pub use policy::{
    AccessLevel, MemoryPolicySource, NodeGrant, NodeKey, NodeRule, Policy, PolicyMode,
    PolicySource, matches_deny_pattern, policy_diff, widens,
};
pub use server::{
    DEFAULT_MAX_HASH_BYTES, DEFAULT_MAX_READ_BYTES, DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_MAX_SIZE_SCAN_ENTRIES, DEFAULT_MAX_WRITE_BYTES, ProviderFactory, ProviderSource,
    SERVER_NAME, ServerConfig, StaticProviderSource, StorageServer,
};
