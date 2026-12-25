# Поддержка Veil

[English](#english-summary) · [Настройка](docs/development.md) · [Выпуски](https://github.com/NaveLIL/veil/releases)

## Куда обращаться

| Что произошло | Куда написать |
| --- | --- |
| Ошибка установки, отправки или синхронизации | [Сообщить об ошибке](https://github.com/NaveLIL/veil/issues/new?template=bug_report.yml) |
| Есть предложение по клиенту, протоколу или документации | [Предложить изменение](https://github.com/NaveLIL/veil/issues/new?template=feature_request.yml) |
| Не запускается собственный узел | [Локальный запуск](docs/development.md) или [инструкция оператора](deploy/README.md), затем отчёт об ошибке |
| Возможен доступ к чужим данным или обход проверки прав | [Приватный отчёт](https://github.com/NaveLIL/veil/security/advisories/new) по [политике безопасности](SECURITY.md) |
| Нарушены правила общения | [Конфиденциальное обращение](CODE_OF_CONDUCT.md) |

## Что приложить к обычному Issue

Сначала проверьте [открытые обращения](https://github.com/NaveLIL/veil/issues)
и [контрольную сумму сборки](docs/development.md#проверка-сборки). Укажите версию,
способ установки, ОС и архитектуру. Если собирали из исходников, добавьте
результат `git rev-parse --short HEAD`.

Пример отчёта о сбое доставки на вымышленных аккаунтах

> Windows 11 x64, два клиента одной версии, локальный узел.
> Отключил сеть на A, отправил одно сообщение в Direct и перезапустил клиент.
> Вернул сеть. На B сообщение появилось один раз, на A осталось в очереди.
> Ожидал, что после синхронизации очередь опустеет.

Оставьте только относящиеся к ошибке строки журнала, предварительно удалив
адреса, имена и идентификаторы. Не прикладывайте реальные переписки, фразы
восстановления, PIN-коды, ключи, токены, базы данных и полные журналы.
Для снимков экрана используйте тестовые аккаунты.

## Границы поддержки

У Preview нет гарантированных сроков ответа и обратной совместимости.
Сопровождающий проекта не может восстановить ключи, фразу восстановления,
удалённые сообщения или содержимое стороннего узла. За резервные копии,
сертификаты, обновления и сроки хранения данных отвечает оператор узла.

## English summary

Use the [bug form](https://github.com/NaveLIL/veil/issues/new?template=bug_report.yml)
or [feature form](https://github.com/NaveLIL/veil/issues/new?template=feature_request.yml)
for public issues. Report suspected vulnerabilities [privately](SECURITY.md#english).

Include versions, platform, installation method and a minimal reproduction
using test accounts. Remove personal data and secrets. Never share raw logs,
private messages, tokens, recovery phrases or databases. Support is best effort.
The maintainer cannot restore encryption keys or recover data from other nodes.
