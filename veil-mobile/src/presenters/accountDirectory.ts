import type { Locale } from '../interfacePreview/localization';
import { productTranslations } from '../interfacePreview/productCopy';
import type { DmConversation } from '../stores/chat';

export type DirectoryEntry = { id: string; name: string; preview: string; time?: string;
  hasDraft: boolean; avatarIdentity: DmConversation['avatarIdentity'] };
/** Projection facts cannot supply unread, mute, pin or receipt semantics. */
export function directoryEntry(dm: DmConversation, draft?: string, locale: Locale = 'ru'): DirectoryEntry {
  const copy = productTranslations[locale];
  return { id: dm.id, name: dm.name, time: dm.lastAt, avatarIdentity: dm.avatarIdentity,
    hasDraft: !!draft, preview: draft ? `${copy.draft}: ${draft}` : dm.lastMessage !== undefined
      ? `${dm.lastDirection === 'outgoing' ? `${copy.you}: ` : ''}${dm.lastMessage}`
      : copy.historyAfterSelection };
}
