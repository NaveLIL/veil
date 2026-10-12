/** Shared conversation copy. No account facts, native commands or demo implementation. */
import { translations } from './localization';
export const historySearchCopy = {
  selfAuthor: 'Вы',
  unknownAuthor: 'Собеседник',
  title: 'Поиск в чате',
  close: 'Закрыть поиск в доступной истории',
  input: 'Поиск в доступной истории',
  placeholder: 'Текст сообщения',
  coverage: 'Только доступные сообщения на этом устройстве. Поиск не загружает более раннюю историю.',
  unavailable: 'История сейчас недоступна',
  prompt: 'Введите текст для поиска',
  empty: 'Совпадений в доступной истории нет',
  missingTarget: 'Сообщение больше не доступно в этой истории',
  failedSeek: 'Не удалось показать сообщение. Попробуйте ещё раз.',
  count: (count: number) => `Найдено сообщений: ${count}`,
  showMessage: (author: string, text: string, time: string) =>
    `Показать сообщение: ${author}. ${text}. ${time}`,
};

export const webLinkCopy = {
  failed: 'Не удалось открыть ссылку',
  recorded: 'Демо: открытие ссылки записано. Браузер не запускается.',
  open: (number: number, url: string) => `Открыть ссылку ${number}: ${url}`,
};
export const historySearchTranslations = translations(historySearchCopy, {
  selfAuthor: 'You', unknownAuthor: 'Conversation partner',
  title: 'Search in chat', close: 'Close available-history search', input: 'Search available history', placeholder: 'Message text',
  coverage: 'Only messages available on this device. Search does not load earlier history.',
  unavailable: 'History is currently unavailable', prompt: 'Enter text to search', empty: 'No matches in available history',
  missingTarget: 'This message is no longer available in this history', failedSeek: 'Could not show the message. Try again.',
  count: (count: number) => `Messages found: ${count}`,
  showMessage: (author: string, text: string, time: string) => `Show message: ${author}. ${text}. ${time}`,
});
export const webLinkTranslations = translations(webLinkCopy, {
  failed: 'Could not open the link', recorded: 'Demo: link opening recorded. The browser is not launched.',
  open: (number: number, url: string) => `Open link ${number}: ${url}`,
});
