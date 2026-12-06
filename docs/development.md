# Разработка

## Структура workspace

- `crates/storage-api` — доменная модель, системное хранилище секретов, браузерный OAuth 2.0, редактирование секретов, TLS (`rustls` + `ring`) и 6 провайдеров (`webdav`, `mail_ru`, `yandex_disk`, `google_drive`, `onedrive`, `s3`).
- `crates/storage-mcp-core` — политика доступа по дереву, аудит-журнал и MCP-инструменты (`rmcp`).
- `crates/storage-mcp` — бинарник CLI/TUI (`serve`, `call`, `connect`, `ui`) на базе `mcp-kit`.

## Локальные проверки

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Все автотесты используют in-memory хранилище секретов, `MockStorageProvider` и локальный `wiremock` — настоящий Keychain, сеть и Touch ID в тестах не задействуются.
