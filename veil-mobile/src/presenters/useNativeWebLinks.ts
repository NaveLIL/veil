import { useCallback, useEffect, useRef, useState } from 'react';
import { AccessibilityInfo, AppState } from 'react-native';
import type { TimelineMessage } from '../interfacePreview/conversationContract';
import { messageWebLinks } from '../interfacePreview/webLinks';
import { useLocalizedCopy } from '../interfacePreview/localization';
import { webLinkTranslations } from '../interfacePreview/conversationCopy';
import { openAccountWebLink } from '../presentation/account/webLinkCommand';
import { useDirectViewportOwner } from './useDirectViewportOwner';
import { canRenderChat, useRuntimeGateStore } from '../stores/runtime';
import { isCurrentDirectMessage } from './currentDirectMessage';

/** No URL is retained in state. Privacy/lifecycle remains owned by the runtime gate. */
export function useNativeWebLinks(scope: string | null, messages: TimelineMessage[]) {
  const copy = useLocalizedCopy(webLinkTranslations);
  const currentCopy = useRef(copy); currentCopy.current = copy;
  const ownsVisit = useDirectViewportOwner(scope);
  const projection = useRef(messages); projection.current = messages;
  const pending = useRef<{ ownsVisit: () => boolean; epoch: number } | null>(null);
  const [failed, setFailed] = useState(false);
  const notice = failed ? copy.failed : '';
  useEffect(() => { setFailed(false); }, [scope]);
  useEffect(() => {
    if (!failed) return;
    const timer = setTimeout(() => setFailed(false), 3500);
    return () => clearTimeout(timer);
  }, [failed]);
  const open = useCallback(async (message: TimelineMessage, url: string) => {
    const gate = useRuntimeGateStore.getState();
    if (!ownsVisit() || (pending.current?.ownsVisit === ownsVisit && pending.current.epoch === gate.epoch)
      || AppState.currentState !== 'active'
      || gate.phase !== 'ready' || gate.curtainVisible
      || !canRenderChat(gate.snapshot, gate.requiresExplicitReopen, gate.publicFailureCode)) return;
    const current = projection.current.find(item => item.id === message.id);
    if (!current || !isCurrentDirectMessage(scope, current)
      || !messageWebLinks(current.text).some(link => link.url === url)) return;
    const epoch = gate.epoch;
    const operation = { ownsVisit, epoch };
    pending.current = operation;
    setFailed(false);
    try { await openAccountWebLink(url); }
    catch {
      const latest = useRuntimeGateStore.getState();
      if (ownsVisit() && isCurrentDirectMessage(scope, current)
        && AppState.currentState === 'active' && latest.epoch === epoch
        && latest.phase === 'ready' && !latest.curtainVisible
        && canRenderChat(latest.snapshot, latest.requiresExplicitReopen, latest.publicFailureCode)) {
        setFailed(true);
        AccessibilityInfo.announceForAccessibility(currentCopy.current.failed);
      }
    } finally {
      if (pending.current === operation) pending.current = null;
    }
  }, [ownsVisit, scope]);
  return { open, notice };
}
