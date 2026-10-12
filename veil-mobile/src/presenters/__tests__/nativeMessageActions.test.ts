import { act, cleanup, renderHook } from '@testing-library/react-native';
import { afterEach, beforeEach, expect, jest, test } from '@jest/globals';
import { directDraftScope, resetChatStoreForTests, useChatStore } from '../../stores/chat';
import { copyAccountText } from '../../presentation/account/clipboard';
import { useNativeMessageActions } from '../useNativeMessageActions';
import { installCommandProjection } from '../testSupport/directCommandFixture';
jest.mock('../../presentation/account/clipboard',()=>({copyAccountText:jest.fn(async()=>{})}));
const a='22222222-2222-4222-8222-222222222222', b='33333333-3333-4333-8333-333333333333';
const message={id:'message',own:false,text:'fixture',time:'12:00'};
const scope=()=>directDraftScope(useChatStore.getState());
beforeEach(()=>{jest.clearAllMocks();resetChatStoreForTests();useChatStore.setState({runtimeBinding:{canonicalServerOrigin:'https://veil.example:443',userId:'11111111-1111-4111-8111-111111111111'},directGeneration:1,selectedDmId:a});installCommandProjection(a,message);});
afterEach(cleanup);
test('an action from an earlier visit cannot copy plaintext or close new actions in A -> B -> A',async()=>{
  const ui=renderHook(()=>useNativeMessageActions(scope(),[message]));
  act(()=>ui.result.current.open(message));const old=ui.result.current;
  act(()=>useChatStore.setState({selectedDmId:b}));ui.rerender(undefined);
  act(()=>useChatStore.setState({selectedDmId:a}));ui.rerender(undefined);
  act(()=>ui.result.current.open(message));
  await act(async()=>{old.close();await old.copy();});
  expect(copyAccountText).not.toHaveBeenCalled();expect(ui.result.current.selected).toEqual(message);
  await act(async()=>{await ui.result.current.copy();});
  expect(copyAccountText).toHaveBeenCalledWith('fixture');expect(ui.result.current.notice).toBe('Текст скопирован');
});
test('privacy invalidation prevents a queued copy before it reaches the platform bridge',async()=>{
  const ui=renderHook(()=>useNativeMessageActions(scope(),[message]));
  act(()=>ui.result.current.open(message));const old=ui.result.current;
  act(()=>useChatStore.getState().clearRenderableChat());
  await act(async()=>{await old.copy();old.open(message);});
  expect(copyAccountText).not.toHaveBeenCalled();
});

test('native content invalidation rejects queued Copy even before a new render replaces the old message', async () => {
  const ui = renderHook(() => useNativeMessageActions(scope(), [message]));
  act(() => ui.result.current.open(message));
  const old = ui.result.current;
  act(() => useChatStore.setState({ messagesByChannel: {}, projectionStateByConversation: { [a]: 'unavailable' } }));
  await act(async () => { await old.copy(); old.open(message); });
  expect(copyAccountText).not.toHaveBeenCalled();
});
