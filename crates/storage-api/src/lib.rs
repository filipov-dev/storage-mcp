//! Cloud and object storage providers, OAuth 2.0 and credentials for `storage-mcp`.

pub mod config;
pub mod credentials;
pub mod error;
pub mod mock;
pub mod model;
pub mod oauth;
pub mod provider;
pub mod providers;
pub mod redact;
pub mod tls;

pub use config::{
    OAuthScopeMode, ProviderKind, S3AddressingStyle, StorageAccountConfig, WebDavAuthMethod,
};
pub use credentials::{
    CredentialStore, MemoryCredentialStore, SecretKind, SecretString, SystemCredentialStore,
    validate_profile_name,
};
pub use error::StorageError;
pub use model::{
    AddressingMode, Capabilities, Entry, EntryKind, ExportFormat, FileHashes, FileVersion,
    ListPage, NodeRef, ReadContent, ShareLink, StorageInfo, StreamHashResult, TrashEntry,
    TrashPage, join_path, normalize_path, path_ancestors, split_parent, validate_entry_name,
};
pub use provider::StorageProvider;
