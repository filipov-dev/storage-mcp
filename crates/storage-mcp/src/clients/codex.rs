//! Codex registration in `$CODEX_HOME/config.toml` via `toml_edit`.

use std::ffi::OsString;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use toml_edit::{Array, DocumentMut, Item, Table, TableLike, Value};

use super::{Scope, ServerSpec, is_own_command};
use crate::ui::Ui;

pub const CODEX_HOME_ENV: &str = "CODEX_HOME";

pub fn codex_home(env_value: Option<OsString>, home: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    if let Some(dir) = env_value.filter(|dir| !dir.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    home.map(|home| home.join(".codex"))
        .context("cannot determine the home directory; set CODEX_HOME")
}

pub fn default_codex_home() -> anyhow::Result<PathBuf> {
    codex_home(std::env::var_os(CODEX_HOME_ENV), dirs::home_dir())
}

pub fn config_path(codex_home: &Path) -> PathBuf {
    codex_home.join("config.toml")
}

pub fn ensure_scope(scope: Scope) -> anyhow::Result<()> {
    if scope != Scope::User {
        bail!("Codex supports only `--scope user`");
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviousEntry {
    pub keys: Vec<String>,
    pub own: bool,
}

pub fn apply_entry(
    doc: &mut DocumentMut,
    spec: &ServerSpec,
) -> anyhow::Result<Option<PreviousEntry>> {
    let servers = doc
        .entry("mcp_servers")
        .or_insert_with(|| {
            let mut table = Table::new();
            table.set_implicit(true);
            Item::Table(table)
        })
        .as_table_mut()
        .context("`mcp_servers` in the Codex config is not a table")?;

    let Some(item) = servers.get_mut(&spec.name) else {
        servers.insert(&spec.name, new_entry(spec));
        return Ok(None);
    };
    let previous = match item.as_table_like_mut() {
        Some(entry) => {
            let previous = PreviousEntry {
                keys: entry.iter().map(|(key, _)| key.to_owned()).collect(),
                own: entry
                    .get("command")
                    .and_then(Item::as_str)
                    .is_some_and(is_own_command),
            };
            if !previous.own {
                entry.clear();
            }
            set_command(entry, spec);
            previous
        }
        None => {
            let keys = vec![format!("<{}>", item.type_name())];
            *item = new_entry(spec);
            PreviousEntry { keys, own: false }
        }
    };
    Ok(Some(previous))
}

fn new_entry(spec: &ServerSpec) -> Item {
    let mut table = Table::new();
    set_command(&mut table, spec);
    Item::Table(table)
}

fn set_command(entry: &mut dyn TableLike, spec: &ServerSpec) {
    if entry.get("command").and_then(Item::as_str) != Some(spec.command.as_str()) {
        set_value(entry, "command", spec.command.as_str().into());
    }
    let same_args = entry
        .get("args")
        .and_then(Item::as_array)
        .is_some_and(|args| {
            args.iter()
                .map(Value::as_str)
                .eq(spec.args.iter().map(|arg| Some(arg.as_str())))
        });
    if !same_args {
        set_value(entry, "args", Array::from_iter(&spec.args).into());
    }
}

fn set_value(entry: &mut dyn TableLike, key: &str, mut new: Value) {
    match entry.get_mut(key).and_then(Item::as_value_mut) {
        Some(old) => {
            *new.decor_mut() = old.decor().clone();
            *old = new;
        }
        None => {
            entry.insert(key, Item::Value(new));
        }
    }
}

pub fn render_entry(spec: &ServerSpec) -> anyhow::Result<String> {
    let mut doc = DocumentMut::new();
    apply_entry(&mut doc, spec)?;
    Ok(doc.to_string())
}

fn read_config(path: &Path) -> anyhow::Result<(String, DocumentMut)> {
    match fs::read_to_string(path) {
        Ok(text) => {
            let doc = text
                .parse::<DocumentMut>()
                .with_context(|| format!("failed to parse {}", path.display()))?;
            Ok((text, doc))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Ok((String::new(), DocumentMut::new()))
        }
        Err(err) => Err(err).with_context(|| format!("failed to read {}", path.display())),
    }
}

fn write_atomic(path: &Path, content: &str) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(content.as_bytes())?;
    tmp.persist(path)
        .map_err(|err| err.error)
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

pub fn register(
    ui: &mut dyn Ui,
    codex_home: &Path,
    spec: &ServerSpec,
    yes: bool,
) -> anyhow::Result<bool> {
    let path = config_path(codex_home);
    let (original, mut doc) = read_config(&path)?;
    let previous = apply_entry(&mut doc, spec)?;
    let updated = doc.to_string();
    if updated == original {
        ui.say(&format!(
            "Codex config {} already has `{}` with this command; nothing changed.",
            path.display(),
            spec.name
        ));
        return Ok(false);
    }
    let foreign = previous.as_ref().is_some_and(|p| !p.own);
    ui.say(&format!(
        "Codex config {} will get:\n\n{}",
        path.display(),
        render_entry(spec)?.trim_end()
    ));
    if foreign || !yes {
        let prompt = if foreign {
            format!(
                "Entry `{}` currently runs another server. Replace it?",
                spec.name
            )
        } else {
            "Write Codex config?".into()
        };
        if !ui.confirm(&prompt, !foreign)? {
            return Ok(false);
        }
    }
    write_atomic(&path, &updated)?;
    Ok(true)
}

pub fn repair(codex_home: &Path, spec: &ServerSpec) -> anyhow::Result<()> {
    let path = config_path(codex_home);
    let (_, mut doc) = read_config(&path)?;
    apply_entry(&mut doc, spec)?;
    write_atomic(&path, &doc.to_string())
}
