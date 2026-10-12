import { act, renderHook } from '@testing-library/react-native';
import { AppState, type AppStateStatus } from 'react-native';
import { afterEach, beforeEach, expect, jest, test } from '@jest/globals';
import VeilRuntime, { type VeilMobileRuntimeSnapshot } from '../native/runtime';
import { useVeilRuntimeLifecycle } from './useVeilRuntimeLifecycle';
import { resetRuntimeGateStoreForTests, useRuntimeGateStore } from '../stores/runtime';
import { resetChatStoreForTests, useChatStore } from '../stores/chat';

jest.mock('../native/runtime', () => {
  const actual=jest.requireActual('../native/runtime') as object;
  return {...actual,__esModule:true,default:{getSnapshot:jest.fn(),subscribe:jest.fn(),lock:jest.fn()}};
});
const snapshot:VeilMobileRuntimeSnapshot={identityExists:true,runtimeRevision:1,directGeneration:1,directContentRevision:0,
  sessionState:'open',connectionState:'connected',directoryReady:true,secureSyncState:'history_synchronized',
  binding:{canonicalServerOrigin:'https://veil.erez.pro:443',userId:'11111111-1111-4111-8111-111111111111'},
  pendingAccessPass:null,publicFailureCodeV1:null,directConversations:[]};
const runtime=VeilRuntime as unknown as {getSnapshot:jest.Mock<()=>Promise<VeilMobileRuntimeSnapshot>>;lock:jest.Mock<()=>Promise<void>>;
  subscribe:jest.Mock<(listener:(value:VeilMobileRuntimeSnapshot)=>void)=>{remove:()=>void}>};
let change:(state:AppStateStatus)=>void;
let callbacks:((value:VeilMobileRuntimeSnapshot)=>void)[], removed:ReturnType<typeof jest.fn>[];
const settle=()=>act(async()=>{for(let i=0;i<8;i++)await Promise.resolve();});
beforeEach(()=>{
  resetRuntimeGateStoreForTests();resetChatStoreForTests();callbacks=[];removed=[];
  Object.defineProperty(AppState,'currentState',{configurable:true,value:'active'});
  jest.spyOn(AppState,'addEventListener').mockImplementation((_event,listener)=>{change=listener;return {remove:jest.fn()};});
  runtime.getSnapshot.mockReset().mockResolvedValue(snapshot);runtime.lock.mockReset().mockResolvedValue(undefined);
  runtime.subscribe.mockReset().mockImplementation(listener=>{callbacks.push(listener);const remove=jest.fn();removed.push(remove);return {remove};});
});
afterEach(()=>{jest.restoreAllMocks();});

test('background removes listener once, foreground reattaches once, stale event cannot clear the new scope',async()=>{
  const clear=jest.spyOn(useChatStore.getState(),'clearRenderableChat');
  const ui=renderHook(useVeilRuntimeLifecycle);await settle();
  expect(callbacks).toHaveLength(1);
  act(()=>{change('inactive');change('background');});await settle();
  expect(removed[0]).toHaveBeenCalledTimes(1);expect(runtime.lock).toHaveBeenCalledTimes(1);
  act(()=>{change('active');change('active');});await settle();
  expect(callbacks).toHaveLength(2);
  const epoch=useRuntimeGateStore.getState().epoch, count=clear.mock.calls.length;
  act(()=>callbacks[0]({...snapshot,runtimeRevision:99,sessionState:'locked',connectionState:'disconnected'}));
  expect(useRuntimeGateStore.getState().epoch).toBe(epoch);
  expect(useRuntimeGateStore.getState().snapshot?.sessionState).toBe('open');
  expect(clear.mock.calls).toHaveLength(count);
  ui.unmount();expect(removed[1]).toHaveBeenCalledTimes(1);
});

test('late bootstrap result after unmount cannot attach an orphan listener',async()=>{
  let resolve!:(snapshot:VeilMobileRuntimeSnapshot)=>void;
  runtime.getSnapshot.mockImplementationOnce(()=>new Promise(r=>{resolve=r;}));
  const ui=renderHook(useVeilRuntimeLifecycle);await settle();ui.unmount();
  await act(async()=>resolve(snapshot));await settle();
  expect(runtime.subscribe).not.toHaveBeenCalled();
});

const lockedSnapshot: VeilMobileRuntimeSnapshot = { ...snapshot, runtimeRevision: 2,
  sessionState: 'locked', connectionState: 'disconnected', binding: null,
  directoryReady: false, directGeneration: null, directContentRevision: null };

test('explicit exit clears plaintext synchronously, waits for native lock, preserves identity and requires unlock', async () => {
  let finish!: () => void;
  runtime.lock.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
  const clear = jest.spyOn(useChatStore.getState(), 'clearRenderableChat');
  const ui = renderHook(useVeilRuntimeLifecycle); await settle();
  const epoch = useRuntimeGateStore.getState().epoch;
  const reads = runtime.getSnapshot.mock.calls.length;
  let exit!: Promise<void>;
  act(() => { exit = ui.result.current.endSession(epoch); });
  expect(clear).toHaveBeenCalled();
  expect(removed[0]).toHaveBeenCalledTimes(1);
  expect(useRuntimeGateStore.getState()).toMatchObject({ snapshot: null, curtainVisible: true, requiresExplicitReopen: true });
  await settle();
  expect(runtime.getSnapshot).toHaveBeenCalledTimes(reads);
  // Queued callbacks from the old listener cannot restore the account.
  act(() => callbacks[0]({ ...snapshot, runtimeRevision: 99 }));
  expect(useRuntimeGateStore.getState().snapshot).toBeNull();
  runtime.getSnapshot.mockResolvedValue(lockedSnapshot);
  await act(async () => { finish(); await exit; });
  expect(useRuntimeGateStore.getState()).toMatchObject({ phase: 'ready', curtainVisible: false,
    requiresExplicitReopen: true, snapshot: { identityExists: true, sessionState: 'locked', binding: null } });
  expect(callbacks).toHaveLength(2);
  ui.unmount();
});

test('rapid exit and background share one native lock, foreground waits for it', async () => {
  let finish!: () => void;
  runtime.lock.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
  const ui = renderHook(useVeilRuntimeLifecycle); await settle();
  const epoch = useRuntimeGateStore.getState().epoch;
  let first!: Promise<void>, second!: Promise<void>;
  act(() => { first = ui.result.current.endSession(epoch); second = ui.result.current.endSession(epoch); });
  expect(first).toBe(second);
  act(() => { change('background'); change('active'); }); await settle();
  expect(runtime.lock).toHaveBeenCalledTimes(1);
  runtime.getSnapshot.mockResolvedValue(lockedSnapshot);
  await act(async () => { finish(); await first; }); await settle();
  expect(callbacks).toHaveLength(2);
  expect(useRuntimeGateStore.getState().snapshot?.sessionState).toBe('locked');
  ui.unmount();
});

test('failed exit stays fail closed with a public error and no plaintext or new listener', async () => {
  runtime.lock.mockRejectedValueOnce(new Error('sensitive native details'));
  const ui = renderHook(useVeilRuntimeLifecycle); await settle();
  await act(async () => { await ui.result.current.endSession(useRuntimeGateStore.getState().epoch); });
  expect(useRuntimeGateStore.getState()).toMatchObject({ phase: 'error', snapshot: null,
    requiresExplicitReopen: true, publicFailureCode: 'VEIL-RUNTIME-999' });
  expect(callbacks).toHaveLength(1);
  ui.unmount();
});

test('explicit retry after a failed exit retries native close once and recovers to locked, never auto-sends', async () => {
  runtime.lock.mockRejectedValueOnce(new Error('native close unavailable'));
  const ui = renderHook(useVeilRuntimeLifecycle); await settle();
  await act(async () => { await ui.result.current.endSession(useRuntimeGateStore.getState().epoch); });
  expect(runtime.lock).toHaveBeenCalledTimes(1);
  runtime.getSnapshot.mockResolvedValue(lockedSnapshot);
  await act(async () => { await ui.result.current.retryBootstrap(); });
  expect(runtime.lock).toHaveBeenCalledTimes(2);
  expect(useRuntimeGateStore.getState()).toMatchObject({ phase: 'ready', requiresExplicitReopen: true,
    snapshot: { identityExists: true, sessionState: 'locked' } });
  ui.unmount();
});

test('a command captured in another epoch cannot end the current account session', async () => {
  const ui = renderHook(useVeilRuntimeLifecycle); await settle();
  const staleEpoch = useRuntimeGateStore.getState().epoch;
  act(() => { change('background'); change('active'); }); await settle();
  runtime.lock.mockClear();
  await act(async () => { await ui.result.current.endSession(staleEpoch); });
  expect(runtime.lock).not.toHaveBeenCalled();
  expect(useRuntimeGateStore.getState().snapshot?.sessionState).toBe('open');
  ui.unmount();
});

test('exit finishing after unmount cannot attach or publish an old account', async () => {
  let finish!: () => void;
  runtime.lock.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
  const ui = renderHook(useVeilRuntimeLifecycle); await settle();
  act(() => { void ui.result.current.endSession(useRuntimeGateStore.getState().epoch); }); await settle();
  ui.unmount();
  const epoch = useRuntimeGateStore.getState().epoch;
  await act(async () => finish()); await settle();
  expect(callbacks).toHaveLength(1);
  expect(useRuntimeGateStore.getState().epoch).toBe(epoch);
  expect(useRuntimeGateStore.getState().snapshot).toBeNull();
});
