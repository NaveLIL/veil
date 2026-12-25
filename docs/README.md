# Документация Veil

[Обзор проекта](../README.md) · [English](../README.en.md) · [Сообщить об уязвимости](../SECURITY.md)

## Начать отсюда

| Задача | Документ |
| --- | --- |
| Собрать клиент или запустить тестовый узел | [Среда разработки и проверка сборки](development.md) |
| Проследить сообщение от отправителя до получателя | [Архитектура и границы доверия](architecture.md) |
| Сверить поведение клиента и сервера | [Общий пример для Rust и Go](../README.md#как-клиент-и-сервер-проверяют-смену-состава-группы) |
| Подготовить сервер, резервную копию и откат | [Инструкция оператора](../deploy/README.md) |
| Предложить исправление | [Участие в разработке](../CONTRIBUTING.md) |
| Сообщить об ошибке | [Поддержка и диагностика](../SUPPORT.md) |

## Architecture Decision Records

- [ADR-0001: Authenticated Sender Keys v5 for server channels](adr/0001-authenticated-sender-keys-v5-for-server-channels.md)
- [ADR-0002: Origin-bound one-time Node Access Passes](adr/0002-origin-bound-node-access-passes.md)
- [ADR-0003: Origin-bound transport authentication](adr/0003-origin-bound-transport-authentication.md)
- [ADR-0004: Clean Slate v0.3 and open-source protocol preference](adr/0004-clean-slate-v0.3-and-open-source-crypto.md)
- [ADR: Witnessed key transparency and authorized membership epochs](adr/0002-witnessed-key-transparency-and-membership-epochs.md)

В ADR описаны причины решения и его последствия. Если решение меняется,
добавьте новую запись со ссылкой на предыдущую.

## Operations

- [Cryptographic identity rotation](operations/cryptographic-identity-rotation.md)
- [Sender-Key device-routing cutover](operations/sender-key-device-routing-cutover.md)
- [Identity transparency witness rollout](operations/transparency-witness-rollout.md)
- [Production deployment](../deploy/README.md)

Перед развёртыванием проверьте резервную копию, порядок отката и готовность
сервисов. В примерах используйте тестовые адреса и данные.

## Product/security contracts

- [Node administration, moderation and reports](product/node-administration-and-reports.md)
- [Secure Share for guests](product/secure-share-for-guests.md)

Это проекты функций. В них описаны требования и критерии приёмки.
Статус реализации сверяйте с исходным кодом и планом интеграции.

## Reviews и completion gates

Ниже собраны отчёты о конкретных проверках. Область каждого отчёта ограничена
указанной в нём версией. Независимого аудита проекта пока не было.

- [Security hardening audit handoff — 2026-08-05](reviews/security-hardening-audit-handoff-2026-08-05.md)
- [Mobile image-size audit exception — 2026-08-30](reviews/mobile-image-size-audit-exception-2026-08-30.md)
- [Security hardening checkpoint — 2026-08-04](reviews/security-hardening-checkpoint-2026-08-04.md)
- [Beta integration and macOS checkpoint — 2026-08-04](reviews/beta-integration-macos-2026-08-04.md)
- [Phase 1–4C completion gate](reviews/phase-1-4c-completion-gate.md)
- [Phase 2 search product gate](reviews/phase-2-search-product-gate.md)
- [Phase 3B attachment security review](reviews/phase-3b-attachment-security-review.md)
- [Phase 4D avatar security review](reviews/phase-4d-avatar-security-review.md)
- [Phase 4D completion gate](reviews/phase-4d-completion-gate.md)
- [Phase 4D text profile security review](reviews/phase-4d-text-profile-security-review.md)
- [Phase 4E completion gate](reviews/phase-4e-completion-gate.md)
- [Phase 4E Veil Link schema/security review](reviews/phase-4e-veil-link-schema-security-review.md)
- [Phase 4P device push client review](reviews/phase-4p-device-push-client-review.md)
- [Phase 6 OpenMLS foundation hardening](reviews/phase-6-openmls-foundation-hardening-2026-08-31.md)
- [Phase 6 OpenMLS durable boundary](reviews/phase-6-openmls-durable-boundary-2026-08-31.md)
- [Android runtime terminal failure review](reviews/android-runtime-terminal-failure-review.md)
- [Android identity setup reconciliation review](reviews/android-identity-setup-reconciliation-review.md)
- [Android Direct public-failure action contract](reviews/android-direct-public-failure-action-contract.md)
- [Android native contacts and Direct initiation contract](reviews/android-native-contacts-direct-initiation-contract.md)
- [Android tester artifact contract](reviews/android-tester-artifact-contract.md)
- [Android Direct Preview physical test plan](reviews/android-direct-preview-physical-test-plan.md)
- [Phase 5S Direct-v1 transcript checkpoint](reviews/phase-5s-direct-v1-transcript-checkpoint.md)
- [Phase 5S Direct-v1 key-validation checkpoint](reviews/phase-5s-direct-v1-key-validation-checkpoint.md)
- [Phase 5S Direct-v1 skipped-key/state checkpoint](reviews/phase-5s-direct-v1-skipped-key-state-checkpoint.md)
- [Phase 5S isolated libsignal source/build spike](reviews/phase-5s-libsignal-isolated-spike.md)
- [Phase 5S exact-origin transport-auth contract checkpoint](reviews/phase-5s-hostile-node-auth-contract-checkpoint.md)
- [Phase 5S configured-origin foundation checkpoint](reviews/phase-5s-configured-origin-foundation-checkpoint.md)
- [Phase 5S WebSocket auth v3 foundation checkpoint](reviews/phase-5s-ws-auth-v3-foundation-checkpoint.md)
- [Phase 5S REST auth v2 foundation checkpoint](reviews/phase-5s-rest-auth-v2-foundation-checkpoint.md)
- [Phase 5S WebSocket auth v3 verifier/admission checkpoint](reviews/phase-5s-ws-auth-v3-verifier-admission-checkpoint.md)
- [Phase 5S live transport cutover checkpoint](reviews/phase-5s-live-transport-cutover-2026-08-04.md)
- [Phase 5S REST auth v2 HTTP boundary checkpoint](reviews/phase-5s-rest-auth-v2-http-boundary-checkpoint.md)
- [Phase 5S 2026-07-20 end-of-day report](reviews/phase-5s-2026-07-20-end-of-day-report.md)

Эти документы являются внутренними инженерными review и evidence, а не
заключением независимого внешнего аудитора.

## Источники статуса

[План интеграции](../INTEGRATION_ROADMAP.md) перечисляет критерии готовности.
[VEIL_DESIGN.md](../VEIL_DESIGN.md) раскрывает замысел проекта.
[ROADMAP.md](../ROADMAP.md) сохраняет историю работ над инфраструктурой.

При расхождении описаний сначала сверьте код, миграции и тесты выбранного
коммита. Затем проверьте относящиеся к нему решения и результаты испытаний.
У ранних выпусков могли быть другие правила совместимости.

## Правила документации

- Отделяйте работающие функции от экспериментов и планов.
- Привязывайте результаты проверки к версии или коммиту.
- Указывайте, кто проводил проверку и что осталось за её пределами.
- Используйте вымышленные данные. Удаляйте секреты до публикации.
- Меняйте документацию вместе с поведением программы.
- Проверяйте относительные ссылки в той же ветке.

Оригинальные материалы документации распространяются по
[AGPL-3.0-or-later](../LICENSE). Сторонние материалы сохраняют свои лицензии.
