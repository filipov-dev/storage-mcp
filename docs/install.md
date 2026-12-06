# Установка и обновление

## Установочный скрипт (Linux и macOS)

```bash
curl -fsSL https://codeload.github.com/filipov-dev/storage-mcp/tar.gz/refs/heads/install | tar -xzO | sh
```

По умолчанию бинарник ставится в `~/.local/bin/storage-mcp` и проверяется по `SHA256SUMS`. Повторный запуск обновляет версию.

## Homebrew (macOS и Linux)

```bash
brew tap filipov-dev/tap https://git.sourcecraft.dev/filipov-dev/homebrew-tap.git
brew install filipov-dev/tap/storage-mcp
```

Обновление:

```bash
brew update && brew upgrade filipov-dev/tap/storage-mcp
```

## Windows

Скачайте `storage-mcp-vX.Y.Z-windows-x86_64.zip` со [страницы релизов](https://github.com/filipov-dev/storage-mcp/releases), сверьте сумму с `SHA256SUMS` и распакуйте `storage-mcp.exe` в каталог из `PATH`. Архив для Windows не подписан сертификатом кода (SmartScreen может показать предупреждение при первом запуске).

## Сборка из исходников

Требуется Rust 1.88+ (указан в `rust-toolchain.toml`):

```bash
cargo build --release -p storage-mcp
```

Бинарник окажется в `target/release/storage-mcp`.
