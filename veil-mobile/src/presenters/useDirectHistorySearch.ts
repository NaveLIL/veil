import { useCallback, useMemo, useRef, useState } from 'react';
import type { TimelineMessage } from '../interfacePreview/conversationContract';
import { searchAvailableMessages } from '../interfacePreview/availableHistorySearch';
import { useChatStore } from '../stores/chat';
import { useDirectViewportOwner } from './useDirectViewportOwner';

/** Memory-only, authority-scoped query; the existing privacy clear destroys it. */
export function useDirectHistorySearch(scope: string | null, messages: TimelineMessage[], available: boolean) {
  const ownsVisit = useDirectViewportOwner(scope);
  const queries = useChatStore(state => state.directSearchQueries);
  const query = scope ? queries[scope] ?? '' : '';
  const [panelVisit, setPanelVisit] = useState<(() => boolean) | null>(null);
  const returnFocus = useRef<number | undefined>(undefined);
  const results = useMemo(() => available ? searchAvailableMessages(messages, query) : [], [available,messages,query]);
  const open = useCallback((handle?:number) => {
    if (!ownsVisit()) return;
    returnFocus.current = handle;
    setPanelVisit(() => ownsVisit);
  }, [ownsVisit]);
  const close = useCallback(() => {
    if (ownsVisit()) setPanelVisit(current => current === ownsVisit ? null : current);
  }, [ownsVisit]);
  const change = useCallback((value:string) => {
    if (scope && ownsVisit()) useChatStore.getState().setDirectSearchQuery(scope,value);
  }, [scope,ownsVisit]);
  return {query, results, visible: panelVisit === ownsVisit && ownsVisit(), open, close, change, returnFocus};
}
