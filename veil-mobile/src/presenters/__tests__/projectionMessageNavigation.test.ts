import { act, cleanup, renderHook } from '@testing-library/react-native';
import { afterEach, beforeEach, expect, jest, test } from '@jest/globals';
import { FlatList, type ViewToken } from 'react-native';
import type { TimelineMessage } from '../../interfacePreview/conversationContract';
import { directDraftScope, resetChatStoreForTests, useChatStore } from '../../stores/chat';
import { useProjectionMessageNavigation } from '../useProjectionMessageNavigation';
const a='22222222-2222-4222-8222-222222222222', b='33333333-3333-4333-8333-333333333333';
const messages:TimelineMessage[]=Array.from({length:100},(_,i)=>({id:`message-${i}`,own:false,text:`Текст ${i}`,time:'12:00'}));
const index=jest.fn(),offset=jest.fn();
const list={current:{scrollToIndex:index,scrollToOffset:offset} as unknown as FlatList<TimelineMessage>};
const props=()=>({scope:directDraftScope(useChatStore.getState()),messages,available:true,list});
beforeEach(()=>{jest.useFakeTimers();jest.clearAllMocks();resetChatStoreForTests();useChatStore.setState({runtimeBinding:{canonicalServerOrigin:'https://veil.example:443',userId:'11111111-1111-4111-8111-111111111111'},directGeneration:1,selectedDmId:a});});
afterEach(()=>{cleanup();jest.clearAllTimers();jest.useRealTimers();});
const token=(message:TimelineMessage)=>({item:message,isViewable:true,key:message.id,index:0}) as ViewToken<TimelineMessage>;
test('seeks by ID at loaded boundary, confirms visibility and uses one static highlight',()=>{
  const ui=renderHook(()=>useProjectionMessageNavigation(props()));
  act(()=>{ui.result.current.jump('message-0');jest.advanceTimersByTime(0);});
  expect(index).toHaveBeenCalledWith({index:0,viewPosition:0.35,animated:false});
  act(()=>ui.result.current.observe([token(messages[0])]));expect(ui.result.current.highlight).toBe('message-0');
  act(()=>{ui.result.current.jump('message-99');ui.result.current.jump('message-50');jest.advanceTimersByTime(0);});
  act(()=>ui.result.current.observe([token(messages[50])]));expect(ui.result.current.highlight).toBe('message-50');
  act(()=>jest.advanceTimersByTime(1800));expect(ui.result.current.highlight).toBeNull();expect(jest.getTimerCount()).toBe(0);
});
test('variable-height estimates only seek measurements; missing targets are honest and retries bounded',()=>{
  const ui=renderHook(()=>useProjectionMessageNavigation(props()));
  act(()=>{ui.result.current.jump('message-99');jest.advanceTimersByTime(0);ui.result.current.failed({index:99,averageItemLength:80});});
  expect(offset).toHaveBeenCalledWith({offset:7920,animated:false});
  act(()=>jest.advanceTimersByTime(2000));expect(index).toHaveBeenCalledTimes(6);expect(ui.result.current.notice).toMatch(/Не удалось/);
  act(()=>ui.result.current.jump('outside-projection'));expect(ui.result.current.notice).toMatch(/больше не доступно/);expect(jest.getTimerCount()).toBe(0);
});
test('privacy, unmount and A -> B -> A reject old seeks and observers',()=>{
  const ui=renderHook(()=>useProjectionMessageNavigation(props()));const old=ui.result.current;
  act(()=>old.jump('message-99'));
  act(()=>useChatStore.setState({selectedDmId:b}));ui.rerender(undefined);
  act(()=>useChatStore.setState({selectedDmId:a}));ui.rerender(undefined);
  act(()=>{old.jump('message-0');old.observe([token(messages[0])]);jest.advanceTimersByTime(2000);});
  expect(index).not.toHaveBeenCalled();expect(ui.result.current.highlight).toBeNull();
  act(()=>{ui.result.current.jump('message-99');useChatStore.getState().clearRenderableChat();jest.advanceTimersByTime(2000);});
  expect(index).not.toHaveBeenCalled();ui.unmount();expect(jest.getTimerCount()).toBe(0);
});

test('a late viewability callback cannot highlight a revoked or unavailable projection target', () => {
  const ui = renderHook(({ available, projected }: { available: boolean; projected: TimelineMessage[] }) =>
    useProjectionMessageNavigation({ ...props(), messages: projected, available }),
  { initialProps: { available: true, projected: messages } });
  act(() => ui.result.current.jump('message-0'));
  ui.rerender({ available: false, projected: [] });
  act(() => ui.result.current.observe([token(messages[0])]));
  expect(ui.result.current.highlight).toBeNull();
  expect(ui.result.current.notice).toBe('Сообщение больше не доступно в этой истории');
  expect(jest.getTimerCount()).toBe(0);
  ui.rerender({ available: true, projected: messages });
  act(() => ui.result.current.jump('message-99'));
  ui.rerender({ available: true, projected: messages.slice(0, 50) });
  act(() => ui.result.current.observe([token(messages[99])]));
  expect(ui.result.current.highlight).toBeNull();
  expect(jest.getTimerCount()).toBe(0);
});
