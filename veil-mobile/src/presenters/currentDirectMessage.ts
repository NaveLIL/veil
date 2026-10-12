import type { TimelineMessage } from '../interfacePreview/conversationContract';
import { directDraftScope, useChatStore } from '../stores/chat';

/** Recheck synchronous native invalidation before a plaintext UI command. */
export function isCurrentDirectMessage(scope: string | null, message: TimelineMessage): boolean {
  const state = useChatStore.getState();
  const conversationId = state.selectedDmId;
  if (!scope || !conversationId || message.deleted || directDraftScope(state) !== scope
    || state.projectionStateByConversation[conversationId] !== 'available') return false;
  return (state.messagesByChannel[conversationId] ?? []).some(current =>
    current.stableUiId === message.id && current.text === message.text
    && (current.direction === 'outgoing') === message.own,
  );
}
