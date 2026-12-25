# Участие в разработке Veil

[English](#english) · [Локальный запуск](docs/development.md) · [Архитектура](docs/architecture.md) · [Правила общения](CODE_OF_CONDUCT.md)

Пишите по-русски или по-английски. Если ошибка позволяет прочитать чужие
данные или обойти проверку прав, [сообщите о ней приватно](SECURITY.md).
Остальные ошибки можно [описать в Issues](https://github.com/NaveLIL/veil/issues/new?template=bug_report.yml).

Перед крупным изменением [предложите сценарий](https://github.com/NaveLIL/veil/issues/new?template=feature_request.yml).
Для обсуждения протокола полезнее всего короткая последовательность событий
с ожидаемым результатом. Например, участник потерял связь, администратор
исключил его из группы, отправитель сменил ключ, участник вернулся в сеть.
Какие сообщения он должен увидеть?

## Перед началом

Выберите одну задачу для PR. Отделите обновление зависимостей от правки
поведения, сохраните файлы блокировки и укажите причину их изменения.
Для сгенерированных файлов приведите команду генерации.

## Принципы изменений

| Что меняется | Что проверить |
| --- | --- |
| Сеанс и ключи | При отсутствии сеанса, подтверждённого состава или ключа отправка блокируется. Закрытые ключи и состояние сеанса остаются в Rust |
| Адрес сервера | Переход на другой узел не переносит доверие, ключи и историю. Нет подстановки `*`, автоматического принятия сертификата или перехода на HTTP |
| История и поиск | После блокировки и смены аккаунта старые данные недоступны. На диске не появляется открытый поисковый индекс |
| Сеть и очередь | Что будет после обрыва до подтверждения, повтора команды и перезапуска процесса |
| Формат сообщений и база | Как обе стороны читают данные, какие изменения несовместимы, что произойдёт при откате |
| Интерфейс | Состояния ожидания, пустого результата и ошибки. Управление клавиатурой и поведение при узком окне |

Для изменений криптографии, Protobuf, прав доступа, журналирования,
миграций, сборки и развёртывания явно опишите влияние на безопасность,
приватность и совместимость. Новое решение по протоколу оформите
[отдельным документом](docs/adr/). Сохраните историю предыдущих решений.

## Локальная проверка

Начните с `git diff --check`. Для правки документации проверьте относительные
ссылки, примеры команд и отображение на GitHub. Для кода выполните относящиеся
к изменению проверки из корня репозитория. Версии инструментов и настройка
окружения приведены в [руководстве](docs/development.md).

### Rust

~~~sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
~~~

[CI](.github/workflows/rust.yml) проверяет настольный клиент на Linux и
Windows. На macOS для Clippy и тестов добавьте `--exclude veil-desktop`
сразу после `--workspace`.

### Шлюз

~~~sh
go -C veil-server test ./...
go -C veil-server vet ./...
go -C veil-server test -count=1 -tags=integration -timeout 15m ./internal/integration/...
~~~

Последняя команда использует Docker. Для изменений на границе Rust и Go
проверьте обе реализации на [общих тестовых данных](test-vectors/).

### Desktop

~~~sh
pnpm --dir veil-desktop install --frozen-lockfile
pnpm --dir veil-desktop test:run
pnpm --dir veil-desktop build
~~~

Перед визуальными тестами на чистой системе Linux установите Chromium
и системные библиотеки, как в [Desktop UI CI](.github/workflows/desktop-ui.yml).

~~~sh
pnpm --dir veil-desktop exec playwright install --with-deps chromium
~~~

На Windows и macOS достаточно `pnpm --dir veil-desktop exec playwright install chromium`.
Затем выполните `pnpm --dir veil-desktop test:visual`. Сравните снимки
вручную, прежде чем обновлять эталоны.

### Android

~~~sh
pnpm --dir veil-mobile install --frozen-lockfile
pnpm --dir veil-mobile lint
pnpm --dir veil-mobile exec tsc --noEmit
pnpm --dir veil-mobile test --runInBand
~~~

Для изменений Kotlin, UniFFI и состава APK сверяйтесь с
[проверками Android](.github/workflows/mobile.yml). Разделяйте результаты
модульных тестов, работы на эмуляторе и проверки на физическом устройстве.

## Pull Request

В [описании PR](.github/PULL_REQUEST_TEMPLATE.md) укажите, как воспроизвести
исходную проблему, что изменилось и какой тест отличает старое поведение
от нового. Приложите команды с результатами и назовите пропущенные проверки.
Для изменений хранилища и развёртывания опишите порядок обновления и отката.

Используйте вымышленные данные. Не публикуйте реальные переписки, идентификаторы
устройств, ключи, токены, фразы восстановления, `.env`, полные журналы и
артефакты сборки. Это касается тестов, скриншотов и истории коммитов.
Обновляйте документацию вместе с кодом. Не выдавайте внутренние проверки
Preview за независимый аудит.

## Лицензирование вклада

Отправляя изменения для включения в Veil, вы подтверждаете право предоставить
их на условиях [AGPL-3.0-or-later](LICENSE). Правообладатель исходных материалов
Veil — [NaveLIL](AUTHORS.md). Сохраните авторство и уведомления сторонних
компонентов. Проверьте [условия лицензирования](LICENSING.md) и
[правила использования названия и логотипа](TRADEMARKS.md).

## English

Issues and pull requests are welcome in English or Russian. [Report security
issues privately](SECURITY.md#english). Discuss large changes in an issue first.
Keep each PR focused and separate dependency updates from behavior changes.

Use the [setup guide](docs/development.md#local-setup) and the checks above.
Describe the failure, the change and how to verify it. Include commands,
results and skipped checks. Explain any impact on trust, privacy, compatibility,
migrations and rollback. Use synthetic data only. Keep secrets and personal
data out of commits, logs and screenshots.

By submitting a contribution for inclusion in Veil, you confirm you have the
right to provide it under [AGPL-3.0-or-later](LICENSE). Preserve third-party
attribution and notices. Follow the [code of conduct](CODE_OF_CONDUCT.md).
