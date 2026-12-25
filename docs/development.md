# Локальный запуск Veil

[English](#local-setup) · [Архитектура](architecture.md) · [Проверки перед PR](../CONTRIBUTING.md) · [Рабочий сервер](../deploy/README.md)

Для проверки совместимости клиента и шлюза достаточно [двух тестов](../README.md#как-клиент-и-сервер-проверяют-смену-состава-группы).
Чтобы отправить сообщение между тестовыми аккаунтами, запустите локальный
узел и клиент. Команды ниже выполняются из корня репозитория в PowerShell.

## Узел для разработки

Понадобятся Docker Compose и OpenSSL. В [конфигурации Compose](../docker-compose.yml)
шлюз слушает `127.0.0.1:9080`, ntfy — `127.0.0.1:9081`. У PostgreSQL нет
опубликованного порта. Сервис `migrate` должен успешно завершиться до запуска шлюза.

1. Скопируйте [шаблон](../.env.example) в `.env`, если файла ещё нет.
   Действующую конфигурацию сохраните. Для нового окружения выполните
   `openssl rand -hex 32` и запишите результат в `VEIL_DB_PASSWORD`.
   Не меняйте пароль уже созданной базы простой правкой файла.
2. Для прямого подключения без прокси проверьте параметры в таблице.
   Удалите внешние адреса из `VEIL_CORS_ORIGINS`. Нативному клиенту CORS не требуется.
3. Для вложений создайте отдельный ключ командой `openssl rand -base64 32`
   и задайте `VEIL_UPLOAD_TOKEN_KEY`. Без этого ключа загрузки отключены.
   Храните `.env` вне Git и не прикладывайте вывод команд к отчётам.

| Параметр | Для локальной проверки | Назначение |
| --- | --- | --- |
| `VEIL_PUBLIC_ORIGIN` | `http://127.0.0.1:9080` | Адрес узла в протоколе, включая порт |
| `VEIL_WS_ORIGINS` | `http://127.0.0.1:9080` | Разрешённый браузерный Origin при открытии WebSocket |
| `VEIL_TRUST_PROXY_HEADERS` | `false` | При прямом подключении нет доверенного прокси |
| `VEIL_ALLOW_REGISTRATION` | `true` | Регистрация тестовых аккаунтов на локальном узле |

~~~powershell
docker compose config --quiet
docker compose up -d --build
docker compose ps -a
Invoke-RestMethod http://127.0.0.1:9080/readyz
~~~

Дождитесь `status = ready`. Если шлюз не запустился, проверьте код выхода
`migrate` и локально изучите `docker compose logs --tail 50 migrate gateway`.
Для остановки используйте `docker compose stop`. Именованные тома сохранятся.

**Push.** Для отдельной проверки уведомлений запустите
`go -C veil-server run ./cmd/vapid-keygen`. Укажите приватный ключ и контакт
оператора в `VEIL_PUSH_VAPID_PRIVATE_KEY` и `VEIL_PUSH_VAPID_SUBJECT`.
Повторите `docker compose up -d --build`. Не используйте ключ загрузок для push.

## Настольный клиент

Установите стабильный Rust, `protoc`, Node.js и pnpm. В CI используются
[protoc 34.1](../.github/workflows/rust.yml), [Node.js 22 и pnpm 10.29.2](../.github/workflows/desktop-ui.yml).
Для Windows нужны инструменты сборки MSVC, WebView2 и Perl для сборки OpenSSL.
Если путь проекта содержит кириллицу, задайте для `CARGO_TARGET_DIR` путь
из ASCII-символов, например `D:\veil-target`.

~~~powershell
Push-Location veil-desktop
pnpm install --frozen-lockfile
pnpm tauri dev
Pop-Location
~~~

В клиенте выберите тот же узел, который указан в `VEIL_PUBLIC_ORIGIN`.
Адрес интерфейса разработки `127.0.0.1:1420` обслуживает Vite. Для обмена
сообщениями используется шлюз на порту `9080`. Даже на одном компьютере
`localhost` и `127.0.0.1` задают разные идентификаторы узла.

### Локальные пакеты

Для формирования уведомлений о лицензиях нужен
[`cargo-about`](../THIRD_PARTY_NOTICES.md). Запускайте сборку на целевой платформе.

~~~sh
cargo install cargo-about --version 0.9.1 --locked --features cli
cd veil-desktop
pnpm install --frozen-lockfile
pnpm tauri build
~~~

Результат находится в `target/release/bundle/` или в соответствующем каталоге
`CARGO_TARGET_DIR`. На macOS для локальной проверки приложения и образа
используйте `pnpm tauri build --bundles app,dmg`. Сведения о тестовой сборке
x86_64 и её проверке приведены в [отчёте для macOS](reviews/beta-integration-macos-2026-08-04.md).

## Проверка сборки

### Desktop

В [выпуске Desktop](https://github.com/NaveLIL/veil/releases) выберите пакет
для своей платформы. Сверьте имя файла и найдите соответствующую строку
в `SHA256SUMS` из того же выпуска.

~~~powershell
Get-FileHash -Algorithm SHA256 -LiteralPath .\Veil-windows-x64-setup.exe
Get-AuthenticodeSignature -LiteralPath .\Veil-windows-x64-setup.exe
~~~

На Linux из каталога с загруженным пакетом выполните
`sha256sum Veil-linux-x86_64.AppImage` и сравните все 64 символа с записью
для этого файла. При расхождении остановите установку.

Совпадение с опубликованным хешем позволяет проверить целостность скачанного
файла. Личность издателя проверяется отдельно. Windows Preview может выйти
без подписи Authenticode. Сверьте статус подписи с описанием выпуска и
учитывайте предупреждения системы.

[Сборка Desktop](../.github/workflows/desktop-release.yml) начинается с тега
вида `vMAJOR.MINOR.PATCH`. CI сверяет версии, собирает Linux и Windows,
готовит манифест `latest.json`, контрольные суммы и исходники. Если настроена
только часть параметров подписи или подпись завершается ошибкой, публикация
останавливается. Для обязательной подписи предусмотрен
`VEIL_REQUIRE_WINDOWS_SIGNING=true`. Порядок публикации и смены активного
манифеста описан в [инструкции оператора](../deploy/README.md).

### Android

В выпуск Desktop файл APK не входит. Для Android важно различать три источника.

- [Тестовый выпуск Mobile 12.1](https://github.com/NaveLIL/veil/releases/tag/mobile-test-20261005-12-1)
  содержит два APK, `build-manifest.json` и `SHA256SUMS.txt`. В этой версии
  Design показывает интерфейс, а Account Tester работает с аккаунтом.
  Сравните хеш выбранного файла со строкой из этого же выпуска.
- [Сборка для внутренних тестов](../.github/workflows/mobile-tester.yml)
  проверяет сертификат, версию и коммит. Участники с доступом к запуску
  могут скачать `app-internalTester.apk` и `veil-android-tester-evidence.json`
  из раздела Artifacts в GitHub Actions в течение 14 дней.
- [Обычная проверка Android](../.github/workflows/mobile.yml) собирает
  отладочный APK для проверки сборки. У него другой тип подписи.

## За пределами локального компьютера

Локальный HTTP предназначен для обратной петли. Для публичного узла задайте
один канонический адрес с HTTPS и явным портом. Проверьте TLS, DNS и список
разрешённых источников. Не заменяйте его на `*`. В локальной сети можно
использовать внутреннюю DNS-запись с тем же именем и сертификатом.

Если порты 80 и 443 свободны и вы используете профиль Caddy, пример настроек
для своего домена выглядит так.

~~~powershell
$env:VEIL_PUBLIC_HOST = 'veil.example.com'
$env:VEIL_PUBLIC_ORIGIN = 'https://veil.example.com:443'
$env:VEIL_WS_ORIGINS = 'https://veil.example.com'
$env:VEIL_CORS_ORIGINS = 'https://veil.example.com'
$env:VEIL_TLS_EMAIL = 'admin@example.com'
$env:VEIL_ALLOW_REGISTRATION = 'false'
~~~

До запуска `docker compose --profile proxy up -d --build` проверьте доверие
к заголовкам прокси, настройки регистрации и резервное копирование.
Для узла с внешним Nginx используйте [отдельную схему развёртывания](../deploy/README.md).

## Local setup

Run the [protocol tests](../README.en.md#how-the-client-and-server-verify-a-membership-change)
with stable Rust and Go. The gateway's [Go module](../veil-server/go.mod)
specifies the toolchain. For a local node, install Docker Compose and OpenSSL.

1. Copy `.env.example` to `.env` only if there is no existing configuration.
   On first setup, use `openssl rand -hex 32` for `VEIL_DB_PASSWORD`.
   For uploads, generate a separate `VEIL_UPLOAD_TOKEN_KEY` with
   `openssl rand -base64 32`. Keep both values private.
2. For direct loopback access set both `VEIL_PUBLIC_ORIGIN` and
   `VEIL_WS_ORIGINS` to `http://127.0.0.1:9080`. Clear `VEIL_CORS_ORIGINS`
   and set `VEIL_TRUST_PROXY_HEADERS=false`.
3. Run `docker compose config --quiet`, then `docker compose up -d --build`.
   Check `docker compose ps -a` and wait for `curl -fsS http://127.0.0.1:9080/readyz`
   to return `{"status":"ready"}`. Use `docker compose stop` to stop the services.
4. For desktop development, install the Tauri v2 platform dependencies,
   stable Rust, protoc 34.1, Node.js 22 and pnpm 10.29.2. Run
   `pnpm install --frozen-lockfile` and `pnpm tauri dev` in `veil-desktop`.
   Use the exact origin configured above.

For public hosting, follow the [deployment guide](../deploy/README.md).
For desktop downloads, compare your file with the matching entry in
`SHA256SUMS`. Check the publisher signature separately. Windows previews
can be unsigned. Local builds carry no official release signature.
