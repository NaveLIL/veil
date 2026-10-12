import { beforeEach, expect, test } from '@jest/globals';
import { directDraftScope, resetChatStoreForTests, useChatStore } from '../../stores/chat';
import { isCurrentDirectMessage } from '../currentDirectMessage';
import { installCommandProjection } from '../testSupport/directCommandFixture';

const conversationId = '22222222-2222-4222-8222-222222222222';
const originalId = '33333333-3333-4333-8333-333333333333';
const serverId = '44444444-4444-4444-8444-444444444444';
const message = { id: originalId, own: true, text: 'same text', time: '12:00' };
const scope = () => directDraftScope(useChatStore.getState());

beforeEach(() => {
  resetChatStoreForTests();
  useChatStore.setState({
    runtimeBinding: {
      canonicalServerOrigin: 'https://veil.example:443',
      userId: '11111111-1111-4111-8111-111111111111',
    },
    directGeneration: 1,
    selectedDmId: conversationId,
  });
  installCommandProjection(conversationId, message);
});

test('server ACK identity does not replace the original stable UI command identity', () => {
  const current = useChatStore.getState().messagesByChannel[conversationId][0];
  useChatStore.setState({ messagesByChannel: {
    [conversationId]: [{ ...current, id: serverId, serverMessageId: serverId, clientMessageId: originalId }],
  } });
  expect(isCurrentDirectMessage(scope(), message)).toBe(true);
  expect(isCurrentDirectMessage(scope(), { ...message, id: serverId })).toBe(false);
});

test('matching text does not authorize another identity, direction, edited value or deleted row', () => {
  expect(isCurrentDirectMessage(scope(), { ...message, id: serverId })).toBe(false);
  expect(isCurrentDirectMessage(scope(), { ...message, own: false })).toBe(false);
  expect(isCurrentDirectMessage(scope(), { ...message, text: 'changed' })).toBe(false);
  expect(isCurrentDirectMessage(scope(), { ...message, deleted: true })).toBe(false);
});

test('native loading invalidation and generation replacement revoke old command authority', () => {
  const originalScope = scope();
  useChatStore.setState({ projectionStateByConversation: { [conversationId]: 'loading' } });
  expect(isCurrentDirectMessage(originalScope, message)).toBe(false);
  installCommandProjection(conversationId, message);
  useChatStore.setState({ directGeneration: 2 });
  expect(isCurrentDirectMessage(originalScope, message)).toBe(false);
  expect(isCurrentDirectMessage(scope(), message)).toBe(true);
});
