import { useCallback, useEffect, useRef, useState, type RefObject } from 'react';
import { FlatList, type ViewToken } from 'react-native';
import type { TimelineMessage } from '../interfacePreview/conversationContract';
import { useLocalizedCopy } from '../interfacePreview/localization';
import { historySearchTranslations } from '../interfacePreview/conversationCopy';
import { useDirectViewportOwner } from './useDirectViewportOwner';

/** Bounded ID seek within one existing projection. No pagination or native commands. */
export function useProjectionMessageNavigation({scope, messages, available, list}: {
  scope:string | null; messages:TimelineMessage[]; available:boolean;
  list:RefObject<FlatList<TimelineMessage> | null>;
}) {
  const copy = useLocalizedCopy(historySearchTranslations);
  const owns = useDirectViewportOwner(scope);
  const projection = useRef({messages,available}); projection.current = {messages,available};
  const visible = useRef(new Set<string>());
  const pending = useRef<{id:string;owns:()=>boolean;attempts:number} | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const flash = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [highlight, setHighlight] = useState<string | null>(null);
  const [noticeKey, setNoticeKey] = useState<'missingTarget' | 'failedSeek' | null>(null);
  const notice = noticeKey ? copy[noticeKey] : '';
  const clearTimers = useCallback(() => {
    if (timer.current) clearTimeout(timer.current);
    if (flash.current) clearTimeout(flash.current);
    timer.current = null; flash.current = null; pending.current = null;
  }, []);
  useEffect(() => {
    clearTimers(); visible.current.clear(); setHighlight(null); setNoticeKey(null);
    return clearTimers;
  }, [scope,clearTimers]);
  const confirm = useCallback(() => {
    const target = pending.current;
    if (!target || !target.owns() || !visible.current.has(target.id)) return false;
    const current = projection.current;
    if (!current.available || !current.messages.some(message => message.id === target.id)) {
      clearTimers();
      setNoticeKey('missingTarget');
      return false;
    }
    clearTimers(); setHighlight(target.id);
    flash.current = setTimeout(() => {if (target.owns()) setHighlight(null);},1800);
    return true;
  }, [clearTimers]);
  const seek = useCallback(function attempt() {
    const target = pending.current, current = projection.current;
    if (!target || !target.owns()) { clearTimers(); return; }
    const index = current.available ? current.messages.findIndex(message => message.id === target.id) : -1;
    if (index < 0) {clearTimers(); setNoticeKey('missingTarget'); return;}
    if (confirm()) return;
    if (++target.attempts > 6) {clearTimers(); setNoticeKey('failedSeek'); return;}
    list.current?.scrollToIndex({index,viewPosition:0.35,animated:false});
    if (pending.current === target) timer.current = setTimeout(attempt,180);
  }, [clearTimers,confirm,list]);
  const jump = useCallback((id:string) => {
    if (!owns()) return false;
    clearTimers(); setHighlight(null); setNoticeKey(null);
    if (!projection.current.available || !projection.current.messages.some(message => message.id === id)) {
      setNoticeKey('missingTarget'); return false;
    }
    pending.current = {id,owns,attempts:0};
    timer.current = setTimeout(seek,0);
    return true;
  }, [owns,clearTimers,seek]);
  const observe = useCallback((items:ViewToken<TimelineMessage>[]) => {
    if (!owns()) return;
    visible.current = new Set(items.filter(item => item.isViewable).map(item => item.item.id));
    confirm();
  }, [owns,confirm]);
  const failed = useCallback(({index,averageItemLength}:{index:number;averageItemLength:number}) => {
    const target = pending.current;
    if (!target || !target.owns()) return false;
    const currentIndex = projection.current.messages.findIndex(message => message.id === target.id);
    if (currentIndex === index) list.current?.scrollToOffset({offset:index * averageItemLength,animated:false});
    return true;
  }, [list]);
  return {jump,observe,failed,highlight,notice};
}
