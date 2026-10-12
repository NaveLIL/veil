import { useCallback, useEffect, useRef, useState } from 'react';
import { AccessibilityInfo } from 'react-native';
import type { TimelineMessage } from '../interfacePreview/conversationContract';
import { copyAccountText } from '../presentation/account/clipboard';
import { directDraftScope, useChatStore } from '../stores/chat';
import { useDirectViewportOwner } from './useDirectViewportOwner';
import { isCurrentDirectMessage } from './currentDirectMessage';
import { useLocalizedCopy } from '../interfacePreview/localization';
import { productTranslations } from '../interfacePreview/productCopy';

/** Read-only message UI commands, scoped to the current verified projection. */
export function useNativeMessageActions(scope: string | null, messages: TimelineMessage[]) {
  const copyText = useLocalizedCopy(productTranslations);
  const currentCopy = useRef(copyText); currentCopy.current = copyText;
  const ownsVisit = useDirectViewportOwner(scope);
  const [selection, setSelection] = useState<{scope:string;id:string} | null>(null);
  const [noticeKey, setNoticeKey] = useState<'copied' | 'copyFailed' | null>(null);
  const notice = noticeKey ? copyText[noticeKey] : '';
  const current = useRef(scope); current.current = scope;
  const alive = useRef(true), operation = useRef(0);
  useEffect(() => { alive.current = true; return () => { alive.current = false; operation.current += 1; }; }, []);
  useEffect(() => { operation.current += 1; setSelection(null); setNoticeKey(null); }, [scope]);
  useEffect(() => { if (!noticeKey) return; const timer = setTimeout(() => setNoticeKey(null),3500); return () => clearTimeout(timer); }, [noticeKey]);
  const selected = selection?.scope === scope ? messages.find(m => m.id === selection.id) : undefined;
  const open = useCallback((message: TimelineMessage) => {
    if (ownsVisit() && scope && isCurrentDirectMessage(scope, message)
      && messages.some(m => m.id === message.id)) setSelection({scope,id:message.id});
  }, [scope, messages, ownsVisit]);
  const close = useCallback(() => {if (ownsVisit()) setSelection(null);}, [ownsVisit]);
  const copy = async () => {
    if (!selected || !scope || !ownsVisit() || !isCurrentDirectMessage(scope, selected)) return;
    const origin = scope, revision = ++operation.current;
    close();
    let feedback: 'copied' | 'copyFailed';
    try { await copyAccountText(selected.text); feedback = 'copied'; }
    catch { feedback = 'copyFailed'; }
    const state = useChatStore.getState();
    const authority = directDraftScope(state);
    if (!alive.current || !ownsVisit() || !isCurrentDirectMessage(scope, selected)
      || current.current !== origin || authority !== origin || revision !== operation.current) return;
    setNoticeKey(feedback);
    AccessibilityInfo.announceForAccessibility(currentCopy.current[feedback]);
  };
  return { selected, notice, open, close, copy };
}
