# Провайдеры и настройка входа

Один профиль `storage-mcp` — одно подключение к облачному или объектному хранилищу. Настройки подключения задаются на вкладке `1 Storage` в `storage-mcp ui`; все секреты (пароли, токены, ключи S3) сохраняются только в системном хранилище.

| Провайдер | Транспорт | Вход | Нативные хэши | Публичные ссылки (`share`) |
| --- | --- | --- | --- | --- |
| **Яндекс Диск** | REST API (`cloud-api.yandex.net/v1/disk`) | OAuth 2.0 (браузер) | `md5`, `sha256` | Да (`publish` / `unpublish`), корзина |
| **Google Drive** | Drive API v3 (+ Shared Drives) | OAuth 2.0 (браузер) | `md5`, `sha1`, `sha256` *(кроме Google Docs)* | Да (`anyone` / `reader`), поиск, корзина, версии |
| **OneDrive / M365** | Microsoft Graph API (`consumers` или свой tenant) | OAuth 2.0 (браузер, PKCE) | `quickXorHash`, `sha1`, `sha256` | Да (`createLink`), поиск, версии |
| **Облако Mail.ru** | WebDAV (`webdav.cloud.mail.ru`) | Логин + пароль приложения | `etag` (+ потоковый SHA-256) | Нет |
| **WebDAV / Nextcloud** | HTTPS WebDAV (+ `oc:checksums`, OCS Share API) | Basic (логин/пароль) или Bearer | `etag`, опц. `oc:checksums` (`sha256`/`sha1`/`md5`) | Да при включённом Nextcloud OCS |
| **S3-совместимое** | S3 REST + AWS SigV4 | Access Key ID + Secret Access Key | `etag`, опц. `sha256`/`sha1`/`crc32` | Да (временный Presigned GET URL), версии бакета |

Общее для всех провайдеров:
- Подключения идут только по HTTPS с проверкой сертификата сервера.
- При скачивании через редирект на CDN (OneDrive, Mail.ru, Яндекс Диск) заголовок `Authorization` никогда не пересылается на другой хост.

## Яндекс Диск (REST API)

1. Зарегистрируйте приложение на <https://oauth.yandex.ru/client/new>:
   - платформа: «Веб-сервисы»;
   - Redirect URI: оставьте стандартный `https://oauth.yandex.ru/verification_code` (Яндекс покажет код подтверждения прямо в браузере, его нужно вставить в TUI);
   - права доступа («Яндекс Диск REST API»): для чтения достаточно `cloud_api:disk.info` и `cloud_api:disk.read`, для записи/удаления/публикации добавьте `cloud_api:disk.write`.
2. В `storage-mcp ui` → `1 Storage`: выберите `Yandex Disk (REST API)`, укажите `OAuth client ID` и режим прав (`read_only` или `read_write`), сохраните (`s`).
3. При необходимости задайте Client secret через `[ Set OAuth client secret ]` (при входе с PKCE он опционален).
4. Нажмите `[ Sign in with browser ]`, разрешите доступ в браузере, скопируйте показанный код подтверждения и вставьте его в окно TUI.

> Если вы хотите подключить Яндекс Диск по WebDAV без регистрации OAuth-приложения, выберите провайдер `WebDAV (custom server)` с адресом `https://webdav.yandex.ru`, логином Яндекса и паролем приложения.

## Google Drive (API v3)

1. В [Google Cloud Console](https://console.cloud.google.com/) создайте проект и включите **Google Drive API**.
2. Настройте экран согласия (OAuth consent screen / Google Auth Platform):
   - тип External (или Internal для Workspace);
   - области: `https://www.googleapis.com/auth/drive.readonly` (для чтения) или `https://www.googleapis.com/auth/drive` (для записи, удаления и публичных ссылок).
3. Создайте OAuth-клиент типа **Desktop app** (Redirect URI настраивать не нужно: Google разрешает `http://127.0.0.1` на любом порту).
4. **Статус публикации.** В статусе *Testing* refresh-токен Google истекает через 7 дней. Для личного использования переведите приложение в статус **In production** («Publish app») — верификацию Google проходить не нужно; при входе выберите «Дополнительные настройки» → «Перейти на страницу».
5. В `storage-mcp ui` → `1 Storage`: выберите `Google Drive (API v3)`, введите `OAuth client ID`, сохраните (`s`), задайте `Client secret` и нажмите `[ Sign in with browser ]`.

Особенности Google Drive:
- Адресация и правила политики привязаны к стабильным `file_id`, а не к текстовым путям.
- Если в одной папке есть файлы с одинаковым именем, обращение по `path` возвращает список кандидатов с `id`, датой и размером.
- Виртуальные документы Google Docs / Sheets / Slides при чтении автоматически экспортируются (`text/markdown`, `text/csv`, `text/plain`).
- **Shared Drives (Google Workspace):** включите `Google Shared Drives` (`google_include_shared_drives = true`) и при необходимости укажите `Google Drive ID` (`google_drive_id`), чтобы работать с конкретным общим диском как с корнем.

## OneDrive Personal / Microsoft 365 (Microsoft Graph API)

По умолчанию используются личные аккаунты Microsoft (`@outlook.com`, `@hotmail.com`, `@live.com`, арендатор `consumers`). Для корпоративных аккаунтов Microsoft 365 / Entra ID задайте поле `OneDrive Entra tenant` (`onedrive_tenant`: `organizations`, `common`, GUID арендатора или домен вида `contoso.onmicrosoft.com`). Секрет клиента не требуется: используется публичный клиент с PKCE.

1. В [Microsoft Entra](https://entra.microsoft.com) → **App registrations** → **New registration**:
   - **Supported account types:** «Personal Microsoft accounts only» (или «Multitenant and personal Microsoft accounts»);
   - **Redirect URI:** платформа **Mobile and desktop applications**, адрес ровно `http://localhost` (не добавляйте его в платформу Web).
2. В **API permissions** добавьте Microsoft Graph → Delegated permissions: `Files.Read` (или `Files.ReadWrite`) и `offline_access`.
3. Скопируйте **Application (client) ID** со страницы Overview.
4. В `storage-mcp ui` → `1 Storage`: выберите `OneDrive Personal (Graph API)`, введите `OAuth client ID`, сохраните (`s`) и нажмите `[ Sign in with browser ]`.

## Облако Mail.ru (WebDAV)

Доступ по WebDAV в Облаке Mail.ru работает **только на платных тарифах (Mail Space)**.

1. В настройках безопасности аккаунта Mail.ru создайте пароль для внешнего приложения (раздел «Пароли для внешних приложений»).
2. В `storage-mcp ui` → `1 Storage`: выберите `Mail.ru Cloud (WebDAV)`, введите email в поле `Username`, сохраните (`s`), затем задайте пароль приложения через `[ Set password ]`.

## WebDAV (свой сервер)

Подходит для Nextcloud, ownCloud, Synology, Caddy, Яндекс Диск WebDAV (`https://webdav.yandex.ru`) и любого стандартного HTTPS WebDAV-сервера.

1. В `storage-mcp ui` → `1 Storage`: выберите `WebDAV (custom server)`.
2. Укажите `Endpoint` (например, `https://cloud.example.com/remote.php/dav/files/alice`), опциональный `Root path` и способ аутентификации (`Basic` или `Bearer`).
3. Для Nextcloud / ownCloud включите `Nextcloud OCS shares` (`webdav_nextcloud_ocs = true`), чтобы активировать `list_shares`, `create_share` и `revoke_share` через OCS Share API; контрольные суммы `oc:checksums` разбираются автоматически из `PROPFIND`.
4. Сохраните (`s`) и задайте пароль или Bearer-токен.

## S3-совместимые хранилища

Поддерживает AWS S3, Yandex Object Storage (`https://storage.yandexcloud.net`), Cloudflare R2, MinIO, Selectel, VK Cloud и другие S3 API с подписью AWS Signature Version 4.

1. В `storage-mcp ui` → `1 Storage`: выберите `S3-compatible storage`.
2. Укажите `Endpoint` (`https://...`), `Region` (например `ru-central1`, `us-east-1`, `auto`), `Bucket`, опциональный `Root path` (префикс), стиль адресации (`path_style` или `virtual_hosted`) и TTL для presigned URL (`s3_presign_ttl_secs`, по умолчанию 3600 с).
3. Сохраните (`s`), затем задайте `Access Key ID` и `Secret Access Key` — оба ключа хранятся только в системном хранилище.
