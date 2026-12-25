<h1><img src="assets/brand/veil-header.svg" width="100%" alt="Veil"></h1>

**Русский** · [English](README.en.md)　 / 　[Скачать Preview](https://veil.erez.pro/#download) · [Запустить локально](docs/development.md) · [Архитектура](docs/architecture.md) · [Безопасность](SECURITY.md)

**Veil — мессенджер со сквозным шифрованием и сервером, который можно развернуть у себя.**
Протокол и хранилище клиента написаны на Rust, шлюз — на Go. Настольный клиент
собран на Tauri и SolidJS. На Android доступна тестовая версия для личной переписки.

> **Preview.** Форматы сообщений и локальных данных ещё меняются. Независимого
> криптографического аудита пока не было. Перед установкой проверьте
> [версию, контрольную сумму и статус подписи](docs/development.md#проверка-сборки).

## Что видит сервер

В **Direct** устройства устанавливают сеанс через X3DH и меняют ключи сообщений
с помощью Double Ratchet. В **Circle** и текстовых каналах **Space** ключ
отправителя связан с конкретным составом группы. Если участника исключили,
клиент приостанавливает отправку до смены ключей и их раздачи оставшимся устройствам.

| Данные | У клиента | На узле Veil |
| --- | --- | --- |
| Чат | Текст и состояние сеанса | Шифротекст, адресаты, размер и время доставки |
| Файл | Ключ, имя и тип файла | Шифротекст блоков и ключа, размер, ID файла, автор и время загрузки, связь с сообщением |
| Поиск | Индекс в памяти | Запрос по истории на узел не поступает |

По [записи о загрузке](veil-server/migrations/007_uploads.sql) и [связи с сообщением](veil-server/migrations/010_message_attachments.sql)
узел может сопоставить файл с отправителем и беседой. Чтобы открыть файл,
клиенту нужен [второй ключ](veil-client/src/attachments.rs). Он передаётся
внутри сообщения со сквозным шифрованием.

Оператор узла видит сетевые адреса и связи между участниками. Получатель может
сохранить прочитанное. Исключение из группы защищает последующую переписку
и не удаляет копии, которые участник уже получил.

[Границы доверия](docs/architecture.md) · [Решения по протоколу](docs/adr/) · [Сообщить об уязвимости приватно](https://github.com/NaveLIL/veil/security/advisories/new)

## Как клиент и сервер проверяют смену состава группы

Кто вправе утвердить новый состав? Это определяет **предыдущая** версия
группы. В [общем тестовом примере](test-vectors/membership/v1.json) записаны
две последовательные версии, их хеши и подписи. Rust и Go независимо вычисляют
оба хеша и проверяют, кто подписал переход.

Запустите оба теста из корня репозитория. Понадобятся Rust и Go.
Аккаунт и база данных не нужны.

~~~sh
cargo test --locked -p veil-crypto --lib shared_go_rust_membership_epoch_v1_vector_is_frozen
go -C veil-server test -count=1 -v -run '^TestCrossLanguageMembershipEpochV1Vector$' ./internal/membership
~~~

Каждая команда должна запустить один тест. [Клиент](veil-crypto/src/membership.rs)
дополнительно проверяет отказ при нехватке подписей или неверной ссылке на
предыдущую версию. [Серверный тест](veil-server/internal/membership/fixture_test.go)
читает тот же файл.

## Где искать код

| Задача | Исходники |
| --- | --- |
| Проследить путь сообщения | [Сеанс Direct](veil-client/src/direct_v2.rs) · [События](veil-client/src/connection.rs) · [Шлюз](veil-server/internal/gateway/) |
| Проверить протокол | [Криптография](veil-crypto/src/) · [Protobuf](veil-proto/) · [Тестовые данные](test-vectors/) |
| Разобраться с данными на устройстве | [SQLCipher](veil-store/) · [Поиск](veil-search/) · [Передача файлов](veil-uploads/) |
| Собрать клиент | [Desktop](veil-desktop/) · [Android](veil-mobile/) · [UniFFI](veil-ffi/) |
| Поднять свой узел | [Локальный запуск](docs/development.md) · [Развёртывание и резервные копии](deploy/README.md) |

## Разработка

[![Security Audit](https://github.com/NaveLIL/veil/actions/workflows/security.yml/badge.svg?branch=master)](https://github.com/NaveLIL/veil/actions/workflows/security.yml)
[![Rust CI](https://github.com/NaveLIL/veil/actions/workflows/rust.yml/badge.svg?branch=master)](https://github.com/NaveLIL/veil/actions/workflows/rust.yml)
[![Go CI](https://github.com/NaveLIL/veil/actions/workflows/go.yml/badge.svg?branch=master)](https://github.com/NaveLIL/veil/actions/workflows/go.yml)
[![Desktop UI CI](https://github.com/NaveLIL/veil/actions/workflows/desktop-ui.yml/badge.svg?branch=master)](https://github.com/NaveLIL/veil/actions/workflows/desktop-ui.yml)
[![Mobile CI](https://github.com/NaveLIL/veil/actions/workflows/mobile.yml/badge.svg?branch=master)](https://github.com/NaveLIL/veil/actions/workflows/mobile.yml)

[Документация](docs/README.md) · [Как внести изменения](CONTRIBUTING.md) · [Поддержка](SUPPORT.md) · [Сборки](https://github.com/NaveLIL/veil/releases) · [План работ](INTEGRATION_ROADMAP.md)

Проект ведёт [NaveLIL](https://github.com/NaveLIL). Код Veil распространяется
по [AGPL-3.0-or-later](LICENSE). [Условия распространения](LICENSING.md),
[лицензии зависимостей](THIRD_PARTY_NOTICES.md) и [использование имени и логотипа](TRADEMARKS.md).
