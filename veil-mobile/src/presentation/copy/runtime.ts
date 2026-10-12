/** Bundled product copy; identifiers, fingerprints and native values are never translated. */
import { useCallback } from 'react';
import { useLanguage, type Locale } from '../../interfacePreview/localization';
const text: Record<string, string> = {
  'Unlock required': 'Нужно открыть аккаунт',
  'Veil locked this account when the app left the foreground. Reopen it explicitly to continue.': 'Для продолжения разблокируйте Veil.',
  'Local account locked': 'Локальный аккаунт заблокирован',
  'Your recovery material remains inside the encrypted native vault.': 'Откройте свой аккаунт на этом устройстве.',
  'Securing local account': 'Защищаем локальный аккаунт',
  'Waiting for the native encrypted session to settle.': 'Подготавливаем защищённое хранилище.',
  'Authenticating Veil Node': 'Подключаемся к Node',
  'Establishing the native encrypted transport and account binding.': 'Проверяем защищённое соединение и привязку аккаунта.',
  'Publishing device keys': 'Публикуем ключи устройства',
  'Preparing this device for authenticated encrypted conversations.': 'Готовим устройство к аутентифицированной зашифрованной переписке.',
  'Verifying conversations': 'Проверяем диалоги',
  'Loading the authenticated conversation directory into encrypted local storage.': 'Загружаем подтверждённый список диалогов в зашифрованное локальное хранилище.',
  'Restoring encrypted history': 'Восстанавливаем зашифрованную историю',
  'Validating and storing supported Direct messages before live chat can open.': 'Проверяем и сохраняем доступные сообщения Direct перед открытием переписки.',
  'Reconciling live messages': 'Согласуем новые сообщения',
  'History is synchronized. Veil is still waiting for safe live-message reconciliation.': 'История синхронизирована. Ожидаем безопасного согласования новых сообщений.',
  'Secure sync is not ready': 'Защищённая синхронизация не готова',
  'The account is authenticated, but native secure synchronization is still incomplete.': 'Вход выполнен. Завершаем проверку переписки.',
  'Connect to your Veil Node': 'Подключитесь к Node Veil',
  'Only the canonical server origin crosses this UI boundary. Authentication remains native.': 'Укажите HTTPS-адрес вашего сервера Veil.',
  'Native secure session': 'Защищённая сессия', 'NODE ACCESS PASS': 'БИЛЕТ ДОСТУПА К NODE',
  'Review invitation': 'Проверьте приглашение',
  'This pass can register one account. Its bearer never enters JavaScript.': 'Одно приглашение — один новый аккаунт. Проверьте адрес сервера.',
  'Origin': 'Сервер', 'Reference': 'Номер приглашения', 'Expires in': 'Осталось времени',
  'Opening securely...': 'Открываем защищённую сессию...', 'Use access pass': 'Использовать билет', 'Discard invitation': 'Отменить приглашение',
  'Have a Node invitation?': 'Есть приглашение на Node?',
  'Copy the HTTPS invitation link from your Node, then import it here to review the origin before registration.': 'Скопируйте HTTPS-ссылку приглашения и импортируйте её здесь. Перед регистрацией проверьте адрес Node.',
  'Importing securely...': 'Импортируем приглашение...', 'Import invitation from clipboard': 'Импортировать приглашение из буфера',
  'The link stays in the clipboard until you replace or clear it.': 'Ссылка останется в буфере, пока вы не замените или не очистите её.',
  'Unlocking...': 'Открываем аккаунт...', 'Unlock local account': 'Открыть локальный аккаунт',
  'Canonical Veil Node origin': 'HTTPS-адрес сервера',
  'Connecting...': 'Подключаемся...', 'Connect securely': 'Подключиться защищённо',
  'Authenticated binding verified': 'Привязка аккаунта подтверждена', 'Binding verification unavailable': 'Проверка привязки недоступна',
  'Refreshing...': 'Обновляем состояние...', 'Refresh secure state': 'Проверить защищённое состояние',
  'Secure action in progress': 'Выполняется защищённое действие',
  'Messages stay hidden until the native session, exact account binding, and verified directory are all ready.': 'Переписка скрыта до готовности native-сессии, точной привязки аккаунта и проверенного списка диалогов.',
  'Veil is securing and locking the local account': 'Veil защищает и блокирует локальный аккаунт',
  'Veil is locked': 'Veil заблокирован',
  'Securing the local session before this screen can be shown again.': 'Защищаем локальную сессию перед повторным открытием интерфейса.',
};
const english: Record<string, string> = {
  'Veil locked this account when the app left the foreground. Reopen it explicitly to continue.': 'Unlock Veil to continue.',
  'Your recovery material remains inside the encrypted native vault.': 'Open your account on this device.',
  'Waiting for the native encrypted session to settle.': 'Preparing your secure storage.',
  'Establishing the native encrypted transport and account binding.': 'Verifying your connection and account.',
  'Loading the authenticated conversation directory into encrypted local storage.': 'Loading your conversations.',
  'Validating and storing supported Direct messages before live chat can open.': 'Checking your available messages.',
  'History is synchronized. Veil is still waiting for safe live-message reconciliation.': 'History is ready. Checking for new messages.',
  'The account is authenticated, but native secure synchronization is still incomplete.': 'You are signed in. Finishing the conversation check.',
  'Only the canonical server origin crosses this UI boundary. Authentication remains native.': 'Enter the HTTPS address of your Veil server.',
  'This pass can register one account. Its bearer never enters JavaScript.': 'One invitation, one new account. Check the server address.',
  'Canonical Veil Node origin': 'Veil server address', 'Reference': 'Invitation reference',
};
export function runtimeCopy(key: string, locale: Locale = 'ru'): string { return locale === 'en' ? english[key] ?? key : text[key] ?? key; }
export function useRuntimeCopy() {
  const { locale } = useLanguage();
  return useCallback((key: string) => runtimeCopy(key, locale), [locale]);
}
