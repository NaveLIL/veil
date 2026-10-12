/** Presentation copy only; no receipt or transport semantics are added here. */
import { translations } from '../../interfacePreview/localization';
export const directCopy = {
  choose: ['Выберите личный чат', 'Зашифрованная история открывается после выбора диалога.'],
  unavailable: ['Сообщения недоступны', 'Veil скрыл всю историю, потому что её не удалось проверить.'],
  delayed: ['История пока не получена', 'Проверка занимает больше времени, чем обычно. Можно проверить снова или вернуться к списку чатов.'],
  empty: ['Пока нет сообщений', 'Доступная история Direct проверена и синхронизирована.'],
  loading: ['Открываем зашифрованную историю…', 'Проверяем этот диалог через native runtime.'],
} as const;
export const directTranslations = translations(directCopy, {
  choose: ['Choose a Direct conversation', 'Select a conversation to open its encrypted history.'],
  unavailable: ['Messages unavailable', 'Veil hid the entire history because it could not be verified.'],
  delayed: ['History is not available yet', 'Verification is taking longer than usual. Try again or return to the chat list.'],
  empty: ['No messages yet', 'The available Direct history is verified and synchronized.'],
  loading: ['Opening encrypted history…', 'The native runtime is checking this conversation.'],
});
