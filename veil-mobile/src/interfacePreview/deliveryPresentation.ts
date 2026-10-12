import type { Locale } from './localization';
import { messageTranslations } from './productCopy';
import type {
  TimelineMessage as DemoMessage,
  Delivery,
} from './conversationContract';
import { canGroup } from './messageGrouping';

/** MobileDirectMessageDelivery exposes sent, never delivered/read (veil-ffi). */
export function deliveryLabel(delivery?: Delivery, locale: Locale = 'ru'): string {
  const copy = messageTranslations[locale];
  switch (delivery) {
    case 'accepted':
      return copy.sent;
    case 'queued':
      return copy.queued;
    case 'failed':
      return copy.failed;
    case 'unknown':
      return copy.unknown;
    default:
      return '';
  }
}

/** Collapse only equal, ordinary facts within an existing author/time group.
 * Attention states, deleted rows, absent facts and different states break it.
 * Look ahead in the full source, not the virtualized/rendered window.
 */
export function showDelivery(
  current: DemoMessage,
  next?: DemoMessage,
): boolean {
  if (!current.own || current.deleted || !current.delivery) return false;
  if (current.delivery !== 'accepted') return true;
  return (
    !next ||
    next.deleted === true ||
    !canGroup(current, next) ||
    next.delivery !== current.delivery
  );
}
