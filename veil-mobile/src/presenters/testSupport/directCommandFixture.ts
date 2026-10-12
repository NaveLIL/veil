import type { TimelineMessage } from '../../interfacePreview/conversationContract';
import { useChatStore } from '../../stores/chat';

/** Synthetic store rows for command-boundary tests; never imported by app code. */
export function installCommandProjection(conversationId: string, message: TimelineMessage) {
  useChatStore.setState(state => ({
    projectionStateByConversation: { ...state.projectionStateByConversation, [conversationId]: 'available' },
    messagesByChannel: {
      ...state.messagesByChannel,
      [conversationId]: [{
        id: message.id,
        stableUiId: message.id,
        clientMessageId: null,
        serverMessageId: message.id,
        author: {
          id: 'fixture-peer',
          canonicalServerOrigin: 'https://veil.example:443',
          userId: '44444444-4444-4444-8444-444444444444',
          identityKey: '11'.repeat(32),
          identityAuthority: 'authenticated-directory',
          username: 'fixture.peer',
          name: 'Fixture peer',
          status: 'offline',
          color: '#7866AB',
        },
        text: message.text,
        ts: message.time,
        timestampMs: null,
        direction: message.own ? 'outgoing' : 'incoming',
        delivery: 'sent',
      }],
    },
  }));
}
