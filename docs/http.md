# HTTP-режим (`serve --http-config`) и Docker

`storage-mcp` поддерживает Streamable HTTP транспорт (`POST /mcp`, `GET /health`) поверх `axum` и `rmcp` для запуска как локального HTTP-сервиса или в Docker-контейнере.

## Запуск на хосте (с профилем и keychain)

1. Настройте профиль и правила доступа по дереву в `storage-mcp ui`.
2. Сгенерируйте клиентский токен и его SHA-256 хеш (в конфиге хранится **только хеш**, никогда открытый токен):

   ```bash
   TOKEN=$(openssl rand -hex 32)
   printf %s "$TOKEN" | sha256sum
   ```

3. Создайте `http.toml`:

   ```toml
   listen = "127.0.0.1:8770"
   profile = "default"
   access = "read"

   [[tokens]]
   name = "agent-reader"
   sha256 = "<64 hex chars>"
   ```

4. Запустите сервер:

   ```bash
   storage-mcp serve --http-config ./http.toml
   ```

В режиме с `profile`:
- Учётные данные и одобренная политика дерева читаются из системного keychain (`storage-mcp ui`).
- Политика дерева перечитывается на каждый вызов инструмента без перезапуска сервера.
- Права `access` и `allow_path` в `http.toml` дополнительно ограничены одобренными настройками профиля (`limit_to_profile`), а уровень `access` токена (`read` / `write` / `destructive`) выступает верхним потолком поверх правил дерева:
  - `read` — разрешает только чтение (`list`, `meta`, `read`, `compute_hash`, `search_entries`, `list_trash`, `list_versions`, `read_version`, `list_shares`, `download_to_local`);
  - `write` — добавляет операции записи (`create_folder`, `write_file`, `move_entry`, `copy_entry`, `rename_entry`, `upload_from_local`, `restore_trash`, `create_share`, `revoke_share`);
  - `destructive` — добавляет операции удаления (`delete_entry`, `purge_trash`).
- При этом для каждого узла по-прежнему обязателен явный уровень доступа и (для ссылок) флаг `share` в политике дерева.

## Запуск в Docker / Compose

1. Экспортируйте политику дерева из `storage-mcp ui` (вкладка `2 Access` -> клавиша `e`) в `policy.json`.
2. Создайте файл секретов `secrets/credentials.toml` с правами `0600` (или `0400`) и владельцем uid `10001`:

   ```toml
   provider = "yandex_disk" # или google_drive, onedrive_personal, mail_ru, webdav, s3
   oauth_client_id = "..."
   oauth_refresh_token = "..."
   # Для WebDAV/Mail.ru: endpoint, username, password / bearer_token
   # Для S3: endpoint, s3_bucket, s3_region, s3_access_key, s3_secret_key
   ```

   ```bash
   chmod 600 secrets/credentials.toml
   ```

3. Скопируйте `http.example.toml` в `http.toml`, замените `sha256` на хеш вашего токена и запустите:

   ```bash
   docker compose up --build -d
   curl http://127.0.0.1:8770/health
   ```

Если `policy_file` не указан, контейнер стартует в режиме *fail-closed* (пустая политика дерева — ничего не видно).

## Безопасность HTTP-режима

- **Loopback по умолчанию:** `listen = "127.0.0.1:8770"`. При бинде на не-loopback адрес сервер выводит предупреждение — ставьте перед ним TLS reverse proxy.
- **Защита от DNS rebinding и CSRF:** заголовки `Host` и `Origin` строго проверяются по `allowed_hosts` и `allowed_origins`.
- **Постоянное время сравнения токенов:** клиентские bearer-токены проверяются по SHA-256 через `mcp-kit::http::AccessTokens`. Заголовок `Authorization` удаляется перед передачей запроса в MCP-обработчик.
- **Ограничение тела запроса:** `max_request_bytes` по умолчанию 1 MiB.
- **Безопасность контейнера:** `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, непривилегированный пользователь `10001:10001`, статический musl-бинарник.
