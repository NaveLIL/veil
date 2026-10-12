import { act, cleanup, renderHook } from '@testing-library/react-native';
import { afterEach, beforeEach, expect, jest, test } from '@jest/globals';
import { AppState, Linking } from 'react-native';
import { directDraftScope, resetChatStoreForTests, useChatStore } from '../../stores/chat';
import { useRuntimeGateStore } from '../../stores/runtime';
import { openAccountWebLink } from '../../presentation/account/webLinkCommand';
import { useNativeWebLinks } from '../useNativeWebLinks';
import type { TimelineMessage } from '../../interfacePreview/conversationContract';
import { installCommandProjection } from '../testSupport/directCommandFixture';
jest.mock('../../stores/runtime', () => ({
  canRenderChat: jest.fn(() => true),
  useRuntimeGateStore: {getState:jest.fn(() => ({epoch:1, phase:'ready', curtainVisible:false, snapshot:{}, requiresExplicitReopen:false, publicFailureCode:null}))},
}));
const gate = useRuntimeGateStore.getState as jest.MockedFunction<typeof useRuntimeGateStore.getState>;
const a = '22222222-2222-4222-8222-222222222222', b = '33333333-3333-4333-8333-333333333333';
const message = {id:'message', text:'https://example.org/private', own:false, time:'12:00'};
const scope = () => directDraftScope(useChatStore.getState());
beforeEach(() => {
  jest.clearAllMocks();
  resetChatStoreForTests();
  useChatStore.setState({runtimeBinding:{canonicalServerOrigin:'https://veil.example:443',userId:'11111111-1111-4111-8111-111111111111'},directGeneration:1,selectedDmId:a});
  installCommandProjection(a, message);
  installCommandProjection(b, message);
  Object.defineProperty(AppState, 'currentState', {configurable:true, value:'active'});
  jest.spyOn(Linking, 'openURL').mockResolvedValue(undefined);
});
afterEach(() => {cleanup(); jest.restoreAllMocks();});
test('command accepts only explicit web schemes and never opens automatically', async () => {
  const ui = renderHook(() => useNativeWebLinks(scope(), [message]));
  expect(Linking.openURL).not.toHaveBeenCalled();
  for (const url of ['file:///a','intent://a','https://someone-else.example','javascript:https://example.org']) {
    await act(async () => {await ui.result.current.open(message,url);});
  }
  expect(Linking.openURL).not.toHaveBeenCalled();
  await act(async () => {await ui.result.current.open(message,'https://example.org/private');});
  expect(Linking.openURL).toHaveBeenCalledTimes(1);
  await expect(openAccountWebLink('file:///a')).rejects.toThrow('Unsupported web link');
  await openAccountWebLink('http://example.org');
  expect(Linking.openURL).toHaveBeenLastCalledWith('http://example.org');
});
test('repeated activation is single-flight and raw handler errors never become UI text', async () => {
  let reject!: (value:unknown) => void;
  jest.mocked(Linking.openURL).mockImplementation(() => new Promise((_,no) => {reject=no;}));
  const ui = renderHook(() => useNativeWebLinks(scope(), [message]));
  let pending!: Promise<void>;
  act(() => {pending=ui.result.current.open(message,'https://example.org/private');});
  await act(async () => {await ui.result.current.open(message,'https://example.org/private');});
  expect(Linking.openURL).toHaveBeenCalledTimes(1);
  await act(async () => {reject(new Error('secret private URL'));await pending;});
  expect(ui.result.current.notice).toBe('Не удалось открыть ссылку');
});
test('A -> B -> A and privacy clearing invalidate both old commands and their late results', async () => {
  let reject!: (value:unknown) => void;
  jest.mocked(Linking.openURL).mockImplementation(() => new Promise((_,no) => {reject=no;}));
  const ui = renderHook(() => useNativeWebLinks(scope(), [message]));
  const old = ui.result.current.open;
  let pending!: Promise<void>;
  act(() => {pending=old(message,'https://example.org/private');});
  act(() => useChatStore.setState({selectedDmId:b}));ui.rerender(undefined);
  act(() => useChatStore.setState({selectedDmId:a}));ui.rerender(undefined);
  await act(async () => {reject(new Error('sensitive'));await pending;await old(message,'https://example.org/private');});
  expect(ui.result.current.notice).toBe('');
  expect(Linking.openURL).toHaveBeenCalledTimes(1);
  act(() => useChatStore.getState().clearRenderableChat());
  await act(async () => {await ui.result.current.open(message,'https://example.org/private');});
  expect(Linking.openURL).toHaveBeenCalledTimes(1);
});
test('background, unavailable gate, revoked message and destroyed visit reject opening', async () => {
  const ui = renderHook(({messages}: {messages:TimelineMessage[]}) => useNativeWebLinks(scope(), messages),{initialProps:{messages:[message]}});
  Object.defineProperty(AppState,'currentState',{configurable:true,value:'background'});
  await act(async () => {await ui.result.current.open(message,'https://example.org/private');});
  Object.defineProperty(AppState,'currentState',{configurable:true,value:'active'});
  gate.mockReturnValueOnce({...gate(),phase:'privacy'});
  await act(async () => {await ui.result.current.open(message,'https://example.org/private');});
  ui.rerender({messages:[]});
  await act(async () => {await ui.result.current.open(message,'https://example.org/private');});
  const old = ui.result.current.open; ui.unmount();
  await old(message,'https://example.org/private');
  expect(Linking.openURL).not.toHaveBeenCalled();
});

test('an unresolved old visit does not block a new visit or release its single-flight command', async () => {
  const completions: (() => void)[] = [];
  jest.mocked(Linking.openURL).mockImplementation(() => new Promise<void>(resolve => {
    completions.push(resolve);
  }));
  const ui = renderHook(() => useNativeWebLinks(scope(), [message]));
  let first!: Promise<void>, second!: Promise<void>;
  act(() => { first = ui.result.current.open(message, 'https://example.org/private'); });
  act(() => useChatStore.setState({ selectedDmId: b }));
  ui.rerender(undefined);
  act(() => { second = ui.result.current.open(message, 'https://example.org/private'); });
  expect(Linking.openURL).toHaveBeenCalledTimes(2);
  await act(async () => { completions[0](); await first; });
  await act(async () => { await ui.result.current.open(message, 'https://example.org/private'); });
  expect(Linking.openURL).toHaveBeenCalledTimes(2);
  await act(async () => { completions[1](); await second; });
});

test('synchronous native projection invalidation rejects an old handler before React rerenders', async () => {
  const ui = renderHook(() => useNativeWebLinks(scope(), [message]));
  const old = ui.result.current.open;
  act(() => useChatStore.setState({ messagesByChannel: {}, projectionStateByConversation: { [a]: 'loading' } }));
  await act(async () => { await old(message, 'https://example.org/private'); });
  expect(Linking.openURL).not.toHaveBeenCalled();
});
