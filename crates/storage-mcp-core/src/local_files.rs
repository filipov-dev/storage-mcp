//! Safe local filesystem exchange policy (`allow_path`) for `download_to_local` and
//! `upload_from_local`.
//!
//! Disabled by default when `allowed_dirs` is empty. All allowed roots and target/source paths
//! are canonicalized (`std::fs::canonicalize`) so `..` segments and symlink escapes outside
//! approved directories are always detected against real filesystem paths.
//!
//! - Downloads refuse to write through symlinks even when `overwrite: true`, use atomic
//!   `create_new` (mode `0o600` on Unix) when `overwrite: false`, and clean up partial files on
//!   write failure.
//! - Uploads follow symlinks via `canonicalize` and verify the resolved regular file still resides
//!   inside an allowed root, while enforcing `max_bytes` both via metadata and during streaming.

use std::io;
use std::path::{Component, Path, PathBuf};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::error::ToolError;

/// Maximum length of a sanitized fallback filename in characters.
const MAX_FILE_NAME_CHARS: usize = 120;

/// Policy governing allowed local directories for cloud-to-local downloads and uploads.
#[derive(Debug, Clone)]
pub struct LocalFilePolicy {
    /// Deduplicated canonical paths of approved local directories.
    roots: Vec<PathBuf>,
    /// Optional base directory for resolving relative paths.
    base_dir: Option<PathBuf>,
}

impl LocalFilePolicy {
    /// Construct a policy from `allowed_dirs`. Non-existent or non-directory paths are skipped
    /// with a warning; relative paths are rejected.
    pub fn new(allowed_dirs: &[PathBuf]) -> Self {
        Self::with_base_dir(allowed_dirs, None)
    }

    /// Construct a policy from `allowed_dirs` with an optional `base_dir` for relative paths.
    pub fn with_base_dir(allowed_dirs: &[PathBuf], base_dir: Option<PathBuf>) -> Self {
        let mut roots: Vec<PathBuf> = Vec::new();
        for dir in allowed_dirs {
            match dir.canonicalize() {
                Ok(canonical) if canonical.is_dir() => {
                    if !roots.contains(&canonical) {
                        roots.push(canonical);
                    }
                }
                Ok(_) => {
                    tracing::warn!(dir = %dir.display(), "allowed local path is not a directory");
                }
                Err(err) => {
                    tracing::warn!(
                        dir = %dir.display(),
                        %err,
                        "allowed local directory is not accessible; skipping"
                    );
                }
            }
        }
        Self { roots, base_dir }
    }

    /// Canonical paths of all configured allowed roots.
    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// Return `true` when no allowed directories are configured (local exchange disabled).
    pub fn is_disabled(&self) -> bool {
        self.roots.is_empty()
    }

    /// Human-readable description of allowed local directories (or `"none"`).
    pub fn describe(&self) -> String {
        if self.roots.is_empty() {
            return "none".to_owned();
        }
        self.roots
            .iter()
            .map(|root| display_path(root))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Resolve and authorize a local destination path for downloading a cloud file.
    ///
    /// - Rejects empty paths, disabled policies, and non-absolute paths (unless `base_dir` is set).
    /// - If `local_path` is an existing directory, appends a sanitized `fallback_name` (or
    ///   `"download"`).
    /// - Canonicalizes the containing directory and verifies it lies inside an allowed root.
    /// - Refuses symlink targets outright (even if `overwrite` is `true`).
    /// - Refuses existing files when `overwrite` is `false`.
    pub fn resolve_download_target(
        &self,
        local_path: &str,
        fallback_name: Option<&str>,
        overwrite: bool,
    ) -> Result<PathBuf, ToolError> {
        let absolute = self.resolve_absolute(local_path, "local_path")?;

        // Check whether `local_path` itself is an existing directory (note: if it's a symlink to a
        // directory, `canonicalize` resolves the real target and validates it against `self.roots`).
        let (dir, file_name) = if absolute.is_dir() {
            (absolute, safe_file_name(fallback_name))
        } else {
            let file_name = match absolute.components().next_back() {
                Some(Component::Normal(name)) => name.to_string_lossy().into_owned(),
                _ => {
                    return Err(ToolError::new(format!(
                        "`{local_path}` must end with a file name or be an existing directory"
                    )));
                }
            };
            let parent = absolute
                .parent()
                .ok_or_else(|| ToolError::new(format!("`{local_path}` has no parent directory")))?
                .to_path_buf();
            (parent, file_name)
        };

        let canonical_dir = dir
            .canonicalize()
            .map_err(|err| io_error(local_path, &err))?;
        if !self.is_inside_roots(&canonical_dir) {
            return Err(self.outside_roots_error(local_path));
        }

        let target = canonical_dir.join(&file_name);
        if let Ok(meta) = std::fs::symlink_metadata(&target) {
            if meta.file_type().is_symlink() {
                return Err(ToolError::new(format!(
                    "`{}` is a symbolic link; refusing to write through symlinks for safety",
                    display_path(&target)
                )));
            }
            if meta.is_dir() {
                return Err(ToolError::new(format!(
                    "`{}` is a directory; choose a file path",
                    display_path(&target)
                )));
            }
            if !overwrite {
                return Err(ToolError::new(format!(
                    "`{}` already exists; pass `overwrite: true` or choose a different file name",
                    display_path(&target)
                )));
            }
        }
        Ok(target)
    }

    /// Resolve and authorize a local source file for uploading to cloud storage.
    ///
    /// Canonicalizes `local_path` (following symlinks) and verifies the resolved regular file
    /// resides inside one of the allowed roots.
    pub fn resolve_upload_source(&self, local_path: &str) -> Result<PathBuf, ToolError> {
        let absolute = self.resolve_absolute(local_path, "local_path")?;
        let canonical = absolute
            .canonicalize()
            .map_err(|err| io_error(local_path, &err))?;
        if !self.is_inside_roots(&canonical) {
            return Err(self.outside_roots_error(local_path));
        }
        if !canonical.is_file() {
            return Err(ToolError::new(format!(
                "`{}` is not a regular file",
                display_path(&canonical)
            )));
        }
        Ok(canonical)
    }

    /// Write `bytes` to `path`.
    ///
    /// - When `overwrite` is `false`, uses `create_new(true)` (mode `0o600` on Unix) so existing
    ///   files or symlinks are never overwritten, and removes the partial file if writing fails.
    /// - When `overwrite` is `true`, refuses symlinks and replaces the destination via a private
    ///   sibling temporary file (mode `0o600` on Unix) to prevent symlink races and partial writes.
    pub async fn write_file(path: &Path, bytes: &[u8], overwrite: bool) -> Result<(), ToolError> {
        let shown = display_path(path);

        if let Ok(meta) = tokio::fs::symlink_metadata(path).await {
            if meta.file_type().is_symlink() {
                return Err(ToolError::new(format!(
                    "`{shown}` is a symbolic link; refusing to write through symlinks for safety"
                )));
            }
            if meta.is_dir() {
                return Err(ToolError::new(format!("`{shown}` is a directory")));
            }
        }

        if !overwrite {
            return write_new_file(path, bytes, &shown).await;
        }

        let parent = path
            .parent()
            .ok_or_else(|| ToolError::new(format!("`{shown}` has no parent directory")))?;
        let tmp_name = format!(".storage-mcp-tmp-{:016x}", rand::random::<u64>());
        let tmp_path = parent.join(tmp_name);

        write_new_file(&tmp_path, bytes, &display_path(&tmp_path)).await?;

        // Re-verify destination is not a symlink right before replacement.
        if let Ok(meta) = tokio::fs::symlink_metadata(path).await
            && meta.file_type().is_symlink()
        {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(ToolError::new(format!(
                "`{shown}` is a symbolic link; refusing to write through symlinks for safety"
            )));
        }

        #[cfg(unix)]
        let replace_res = tokio::fs::rename(&tmp_path, path).await;

        #[cfg(not(unix))]
        let replace_res = {
            if tokio::fs::symlink_metadata(path).await.is_ok() {
                let _ = tokio::fs::remove_file(path).await;
            }
            tokio::fs::rename(&tmp_path, path).await
        };

        if let Err(err) = replace_res {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(io_error(&shown, &err));
        }

        Ok(())
    }

    /// Read a local regular file while enforcing `max_bytes` both upfront (via metadata) and
    /// during reading (preventing unbounded memory allocation on growing/special files).
    pub async fn read_file_limited(path: &Path, max_bytes: u64) -> Result<Vec<u8>, ToolError> {
        let shown = display_path(path);
        let meta = tokio::fs::metadata(path)
            .await
            .map_err(|err| io_error(&shown, &err))?;
        if !meta.is_file() {
            return Err(ToolError::new(format!("`{shown}` is not a regular file")));
        }
        if meta.len() > max_bytes {
            return Err(ToolError::new(format!(
                "local file `{shown}` ({} bytes) exceeds maximum limit of {max_bytes} bytes",
                meta.len()
            )));
        }

        let file = tokio::fs::File::open(path)
            .await
            .map_err(|err| io_error(&shown, &err))?;
        let mut buf = Vec::with_capacity(meta.len().min(max_bytes) as usize);
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut buf)
            .await
            .map_err(|err| io_error(&shown, &err))?;
        if (buf.len() as u64) > max_bytes {
            return Err(ToolError::new(format!(
                "local file `{shown}` exceeds maximum limit of {max_bytes} bytes"
            )));
        }
        Ok(buf)
    }

    fn is_inside_roots(&self, canonical: &Path) -> bool {
        self.roots.iter().any(|root| canonical.starts_with(root))
    }

    fn outside_roots_error(&self, raw: &str) -> ToolError {
        ToolError::new(format!(
            "`{raw}` is outside the allowed local directories ({}); approve additional directories \
             in `storage-mcp ui`",
            self.describe()
        ))
    }

    fn resolve_absolute(&self, raw: &str, arg_name: &str) -> Result<PathBuf, ToolError> {
        if raw.trim().is_empty() {
            return Err(ToolError::new(format!("argument `{arg_name}` is empty")));
        }
        if self.is_disabled() {
            return Err(ToolError::new(
                "local filesystem exchange is disabled: no allowed local directories are \
                 configured; add and approve directories in `storage-mcp ui`",
            ));
        }
        #[cfg(windows)]
        let raw_path = raw.replace('/', "\\");
        #[cfg(not(windows))]
        let raw_path = raw;
        let path = Path::new(&raw_path);
        if path.is_absolute() {
            return Ok(path.to_path_buf());
        }
        match &self.base_dir {
            Some(base) => Ok(base.join(path)),
            None => Err(ToolError::new(format!("`{raw}` must be an absolute path"))),
        }
    }
}

async fn write_new_file(path: &Path, bytes: &[u8], shown: &str) -> Result<(), ToolError> {
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path).await.map_err(|err| {
        if err.kind() == io::ErrorKind::AlreadyExists {
            ToolError::new(format!(
                "`{shown}` already exists; pass `overwrite: true` or choose a different file name"
            ))
        } else {
            io_error(shown, &err)
        }
    })?;
    let written = async {
        file.write_all(bytes).await?;
        file.flush().await
    }
    .await;
    if let Err(err) = written {
        drop(file);
        let _ = tokio::fs::remove_file(path).await;
        return Err(io_error(shown, &err));
    }
    Ok(())
}

/// Sanitize an untrusted cloud entry name into a safe single-segment local filename.
pub fn safe_file_name(name: Option<&str>) -> String {
    const FALLBACK: &str = "download";
    let Some(name) = name else {
        return FALLBACK.to_owned();
    };
    let last = name.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = last
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .take(MAX_FILE_NAME_CHARS)
        .collect();
    let cleaned = cleaned
        .trim_start_matches(['.', ' '])
        .trim_end_matches(['.', ' '])
        .to_owned();
    if cleaned.is_empty() || is_reserved_windows_name(&cleaned) {
        return FALLBACK.to_owned();
    }
    cleaned
}

fn is_reserved_windows_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes().get(3).is_some_and(|b| b.is_ascii_digit()))
}

fn io_error(path: &str, err: &io::Error) -> ToolError {
    let reason = match err.kind() {
        io::ErrorKind::NotFound => "does not exist".to_owned(),
        io::ErrorKind::PermissionDenied => "is not accessible (permission denied)".to_owned(),
        _ => format!("is not accessible: {err}"),
    };
    ToolError::new(format!("`{path}` {reason}"))
}

/// Display path without the Windows verbatim prefix (`\\?\`).
pub fn display_path(path: &Path) -> String {
    let text = path.display().to_string();
    if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(local) = text.strip_prefix(r"\\?\") {
        local.to_owned()
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_when_empty_and_sanitizes_names() {
        let policy = LocalFilePolicy::new(&[]);
        assert!(policy.is_disabled());
        assert_eq!(policy.describe(), "none");
        let err = policy
            .resolve_download_target("/tmp/out.txt", None, false)
            .unwrap_err();
        assert!(err.message().contains("storage-mcp ui"));
        let err = policy.resolve_upload_source("/tmp/in.txt").unwrap_err();
        assert!(err.message().contains("storage-mcp ui"));

        assert_eq!(safe_file_name(Some("report.pdf")), "report.pdf");
        assert_eq!(safe_file_name(Some("../../etc/passwd")), "passwd");
        assert_eq!(safe_file_name(Some("..")), "download");
        assert_eq!(safe_file_name(Some(".env")), "env");
        assert_eq!(safe_file_name(Some("CON.txt")), "download");
        assert_eq!(safe_file_name(None), "download");
    }

    #[tokio::test]
    async fn enforces_roots_overwrite_and_size_limits() {
        let allowed = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let policy = LocalFilePolicy::new(&[allowed.path().to_path_buf()]);
        assert!(!policy.is_disabled());

        // Download into directory uses sanitized fallback name
        let target = policy
            .resolve_download_target(
                allowed.path().to_str().unwrap(),
                Some("../../evil/report.txt"),
                false,
            )
            .unwrap();
        assert_eq!(target.file_name().unwrap(), "report.txt");

        LocalFilePolicy::write_file(&target, b"hello", false)
            .await
            .unwrap();
        assert_eq!(
            LocalFilePolicy::read_file_limited(&target, 16)
                .await
                .unwrap(),
            b"hello"
        );
        assert!(
            LocalFilePolicy::read_file_limited(&target, 3)
                .await
                .is_err()
        );

        // Refuses overwrite when false
        assert!(
            policy
                .resolve_download_target(target.to_str().unwrap(), None, false)
                .is_err()
        );
        assert!(
            LocalFilePolicy::write_file(&target, b"new", false)
                .await
                .is_err()
        );

        // Allows overwrite when true
        let target2 = policy
            .resolve_download_target(target.to_str().unwrap(), None, true)
            .unwrap();
        LocalFilePolicy::write_file(&target2, b"updated", true)
            .await
            .unwrap();
        assert_eq!(
            LocalFilePolicy::read_file_limited(&target2, 16)
                .await
                .unwrap(),
            b"updated"
        );

        // Rejects paths outside allowed directory
        let outside_file = outside.path().join("secret.txt");
        std::fs::write(&outside_file, b"nope").unwrap();
        assert!(
            policy
                .resolve_upload_source(outside_file.to_str().unwrap())
                .is_err()
        );
        assert!(
            policy
                .resolve_download_target(
                    outside.path().join("x.txt").to_str().unwrap(),
                    None,
                    false
                )
                .is_err()
        );

        // Rejects relative paths when base_dir is None
        assert!(
            policy
                .resolve_download_target("relative.txt", None, false)
                .is_err()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn blocks_symlink_escape_for_upload_and_download() {
        use std::os::unix::fs::symlink;

        let allowed = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, b"top-secret").unwrap();

        let escape_link = allowed.path().join("escape.txt");
        symlink(&secret, &escape_link).unwrap();

        let escape_dir_link = allowed.path().join("escape_dir");
        symlink(outside.path(), &escape_dir_link).unwrap();

        let policy = LocalFilePolicy::new(&[allowed.path().to_path_buf()]);

        // Upload via symlink pointing outside allowed dir is blocked
        assert!(
            policy
                .resolve_upload_source(escape_link.to_str().unwrap())
                .is_err()
        );

        // Download to symlink target is blocked even with overwrite = true
        assert!(
            policy
                .resolve_download_target(escape_link.to_str().unwrap(), None, true)
                .is_err()
        );

        // Download inside symlinked directory pointing outside is blocked
        assert!(
            policy
                .resolve_download_target(
                    escape_dir_link.join("out.txt").to_str().unwrap(),
                    None,
                    false
                )
                .is_err()
        );
    }
}
