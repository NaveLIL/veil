# Безопасность Veil · Security policy

**[Сообщить приватно · Report privately](https://github.com/NaveLIL/veil/security/advisories/new)**　·　[English](#english)　·　[security.txt](https://veil.erez.pro/.well-known/security.txt)

Если есть риск раскрытия переписки, подмены устройства или обхода прав
доступа, начните с приватного сообщения. Публичные Issues, обсуждения и PR
не подходят для деталей неисправленной уязвимости.

## Русский

### Как сообщить об уязвимости

Предпочтительный канал — [приватный отчёт GitHub](https://github.com/NaveLIL/veil/security/advisories/new).
Если GitHub недоступен, напишите на **security@erez.pro** с темой
**[Veil Security]**. Почта не гарантирует сквозное шифрование. Начните
с краткого описания и согласуйте способ передачи чувствительных материалов
до отправки вложений.

Для первичной оценки нужны четыре детали.

- Версии клиента и сервера, платформа и по возможности хеш коммита.
- Исходные права участника и доступ, который он получает.
- Шаги воспроизведения на своём узле с вымышленными данными.
- Ожидаемый результат, фактическое поведение и возможные последствия.

Для ошибок доставки полезно указать, что произошло раньше — смена устройства,
изменение состава группы или восстановление связи. Замените реальные имена
и адреса обозначениями `A`, `B`, `node.example`.

**Не отправляйте** фразы восстановления, PIN-коды, закрытые ключи, пароли,
токены, cookie, тексты переписок, контакты, рабочие базы, дампы памяти,
полные журналы или готовый код атаки на чужой аккаунт либо публичный узел.

### Поддерживаемые версии

| Версия | Поддержка |
| --- | --- |
| Текущая ветка `master` | Здесь обычно появляются первые исправления. Приоритет зависит от риска |
| Последняя опубликованная Preview | Может потребоваться обновление до следующей сборки |
| Ранние Preview и неофициальные сборки | Не поддерживаются |
| Сторонние узлы и форки | За установку отвечает оператор. Общие ошибки Veil можно сообщать сюда |

Veil пока не имеет стабильного выпуска и независимого криптографического
или комплексного аудита. Автоматические проверки и внутренние отчёты
описывают только проверенные сценарии. Сроки исправления и перенос изменений
в старые версии не гарантируются.

### Безопасное исследование

Используйте свои устройства, аккаунты и инфраструктуру либо получите явное
разрешение их владельца. Не читайте и не меняйте чужие данные, не сохраняйте
доступ к системе, не нарушайте работу сервиса. Фишинг, социальная инженерия,
массовое сканирование и отказ в обслуживании выходят за рамки этой политики.
Для обычных сбоев, вопросов установки и предложений есть [поддержка](SUPPORT.md).

### Координация раскрытия

Постараемся подтвердить получение отчёта, оценить риск и согласовать дальнейшие
действия. Просим оставить время для исправления до публичного раскрытия,
обычно до **90 дней**. При активной эксплуатации или высоком риске согласуем
срок отдельно. Гарантированного срока ответа и обещанного вознаграждения нет.

## English

### Reporting a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/NaveLIL/veil/security/advisories/new).
If GitHub is unavailable, email **security@erez.pro** with the subject
**[Veil Security]**. Keep unpatched issues out of public issues, discussions
and pull requests. Email offers no assurance of end-to-end encryption.
Start with a short description and agree on a suitable channel before sending
sensitive attachments.

Include the client and node versions, platform, commit if known, starting
privileges, expected and observed behavior, and impact. Describe the smallest
reproduction using synthetic data on a node you control. For delivery bugs,
include the order of device, membership and network changes.

Never send recovery phrases, PINs, private keys, credentials, cookies, tokens,
real messages or contacts, production databases, memory dumps, raw logs
or working exploits against other accounts or public nodes.

### Supported versions

Fixes normally land on `master` first. We assess reports against the current
branch and the latest published preview on a best-effort basis. A new build
may be required. Old previews and unofficial builds are unsupported. Operators
maintain their own deployments and forks. Reports of shared upstream defects
are welcome.

Veil has no stable release and has not undergone an independent cryptographic
or comprehensive security audit. There is no SLA or guarantee of backports.

### Research boundaries

Test only systems, accounts and devices you own or have explicit permission
to test. Respect privacy and availability. Do not access other people's data,
modify their accounts, establish persistence, use social engineering or phishing,
scan at scale or attempt denial of service. See [support](SUPPORT.md#english-summary)
for routine outages, setup questions and feature requests.

### Coordinated disclosure

We aim to acknowledge reports, assess impact and agree on next steps.
Please allow time for remediation, normally up to **90 days**, before public
disclosure. Active exploitation or high risk may call for a different timeline.
We cannot guarantee a response time or reward.
