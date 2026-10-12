import type { TimelineMessage } from './conversationContract';

/** Literal search of the supplied projection, never a promise of complete history. */
export function searchAvailableMessages(messages: TimelineMessage[], query: string): TimelineMessage[] {
  const needle = query.trim().toLowerCase();
  if (!needle) return [];
  return messages.filter(message => !message.deleted && message.text.toLowerCase().includes(needle));
}
