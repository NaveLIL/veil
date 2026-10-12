/** Product copy for the exact native contact flow; never formats raw exceptions. */
import { translations } from '../../interfacePreview/localization';
export const contactsCopy = {
  resultHint: 'Личный чат · проверка личности отдельно',
  title: 'Новый личный чат', subtitle: 'Найти пользователя на текущем Node', username: 'Точное имя пользователя', submit: 'Найти пользователя',
  hint: 'Введите точный username. Имя не подтверждает личность — ключи проверяются отдельно.',
  empty: 'Кого найдём?', emptyDetail: 'Введите username собеседника на этом сервере.',
  missing: 'Пользователь не найден', missingDetail: 'Проверьте точное написание username и повторите поиск.',
  loading: 'Ищем пользователя', loadingDetail: 'Проверяем результат через защищённую сессию.',
  creating: 'Открываем личный чат', creatingDetail: 'Ожидаем подтверждение native runtime.',
  unavailable: 'Поиск сейчас недоступен', unavailableDetail: 'Для поиска нужна открытая сессия текущего аккаунта.',
  error: 'Не удалось завершить действие', errorDetail: 'Результат операции не подтверждён. Проверьте соединение и повторите поиск.',
  retry: 'Повторить поиск', open: (username: string) => `Открыть личный чат с ${username}`,
};
export const contactsTranslations = translations(contactsCopy, {
  resultHint: 'Direct · verify identity separately',
  title: 'New Direct', subtitle: 'Find someone on the current Node', username: 'Exact username', submit: 'Find user',
  hint: 'Enter the exact username. A name is not identity verification; keys are checked separately.',
  empty: 'Who are you looking for?', emptyDetail: 'Enter the username of someone on this server.',
  missing: 'User not found', missingDetail: 'Check the exact username and try again.',
  loading: 'Finding user', loadingDetail: 'The native client is checking the current Node.',
  creating: 'Opening Direct', creatingDetail: 'The native runtime confirms this conversation.',
  unavailable: 'Search temporarily unavailable', unavailableDetail: 'This account needs a ready native session to search.',
  error: 'Could not complete the action', errorDetail: 'The native operation was not confirmed. Check the connection and try again.',
  retry: 'Try again', open: (username: string) => `Open Direct with ${username}`,
});
