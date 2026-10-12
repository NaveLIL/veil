import { act, cleanup, renderHook } from '@testing-library/react-native';
import { afterEach, beforeEach, expect, test } from '@jest/globals';
import { directDraftScope, resetChatStoreForTests, useChatStore } from '../../stores/chat';
import { useDirectHistorySearch } from '../useDirectHistorySearch';
const a='22222222-2222-4222-8222-222222222222', b='33333333-3333-4333-8333-333333333333';
const messages=[{id:a,own:false,time:'12:00',text:'Привет'}];
const scope=()=>directDraftScope(useChatStore.getState());
beforeEach(() => {resetChatStoreForTests(); useChatStore.setState({runtimeBinding:{canonicalServerOrigin:'https://veil.example:443',userId:'11111111-1111-4111-8111-111111111111'},directGeneration:1,selectedDmId:a});});
afterEach(cleanup);
test('queries belong to chats, stale visits cannot change or close a new panel', () => {
  const ui=renderHook(()=>useDirectHistorySearch(scope(),messages,true));
  act(()=>{ui.result.current.open();ui.result.current.change('Привет');});
  const old=ui.result.current;
  expect(old.results).toEqual(messages);
  act(()=>useChatStore.setState({selectedDmId:b}));ui.rerender(undefined);
  expect(ui.result.current.query).toBe('');expect(ui.result.current.visible).toBe(false);
  act(()=>{ui.result.current.change('другой');});
  act(()=>useChatStore.setState({selectedDmId:a}));ui.rerender(undefined);
  expect(ui.result.current.query).toBe('Привет');expect(ui.result.current.visible).toBe(false);
  act(()=>{ui.result.current.open();old.close();old.change('stale');});
  expect(ui.result.current.visible).toBe(true);expect(ui.result.current.query).toBe('Привет');
  act(()=>ui.result.current.close());expect(ui.result.current.visible).toBe(false);
});
test('incoming projection updates results; unavailable history never exposes old matches', () => {
  const ui=renderHook(({rows,available}:{rows:typeof messages;available:boolean})=>useDirectHistorySearch(scope(),rows,available),{initialProps:{rows:messages,available:true}});
  act(()=>ui.result.current.change('привет'));
  ui.rerender({rows:[...messages,{...messages[0],id:b}],available:true});
  expect(ui.result.current.results).toHaveLength(2);
  ui.rerender({rows:messages,available:false});expect(ui.result.current.results).toEqual([]);
});
test('privacy clear destroys queries and rejects old writes without persistent plaintext', () => {
  const ui=renderHook(()=>useDirectHistorySearch(scope(),messages,true));
  act(()=>ui.result.current.change('sensitive query'));
  const old=ui.result.current;
  act(()=>useChatStore.getState().clearRenderableChat());ui.rerender(undefined);
  act(()=>old.change('must not survive'));
  expect(useChatStore.getState().directSearchQueries).toEqual({});expect(ui.result.current.query).toBe('');
});
