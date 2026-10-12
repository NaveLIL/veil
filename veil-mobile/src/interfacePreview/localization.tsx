import React, { createContext, useContext, useEffect, useRef, useState } from 'react';

export type Locale = 'ru' | 'en';
export const supportedLocales: readonly Locale[] = ['ru', 'en'];
export function normalizeLocale(value: unknown): Locale { return value === 'en' ? 'en' : 'ru'; }
export type Translation<T> = T extends (...args: infer A) => infer R
  ? (...args: A) => R : T extends string ? string : { [K in keyof T]: Translation<T[K]> };
export function translations<T>(ru: T, en: Translation<T>): Record<Locale, Translation<T>> {
  return { ru: ru as Translation<T>, en };
}
export type LanguageStorage = { load: () => Promise<unknown>; save: (locale: Locale) => Promise<void> };
type LanguageState = { locale: Locale; ready: boolean; error: 'load' | 'save' | null; select: (locale: Locale) => void };
const Context = createContext<LanguageState>({ locale: 'ru', ready: true, error: null, select: () => {} });

/** Public device-local UI preference. Never contains identity or conversation state. */
export function LanguageProvider({ storage, children }: { storage?: LanguageStorage; children: React.ReactNode }) {
  const [locale, setLocale] = useState<Locale>('ru');
  const [ready, setReady] = useState(!storage);
  const [error, setError] = useState<LanguageState['error']>(null);
  const mounted = useRef(true), revision = useRef(0);
  const storageRef = useRef(storage); storageRef.current = storage;
  const pending = useRef<Locale | null>(null), saving = useRef(false);
  useEffect(() => {
    mounted.current = true;
    const request = ++revision.current;
    let settled = false;
    const current = () => mounted.current && revision.current === request && !settled;
    if (!storage) { setReady(true); return () => { mounted.current = false; }; }
    setReady(false);
    const deadline = setTimeout(() => {
      if (!current()) return;
      settled = true; setError('load'); setReady(true);
    }, 5000);
    void Promise.resolve().then(() => storage.load()).then(value => {
      if (current()) setLocale(normalizeLocale(value));
    }).catch(() => { if (current()) setError('load'); }).finally(() => {
      if (current()) setReady(true);
      settled = true; clearTimeout(deadline);
    });
    return () => { mounted.current = false; clearTimeout(deadline); pending.current = null; };
  }, [storage]);
  const select = (value: Locale) => {
    if (!mounted.current || storageRef.current !== storage || !ready || !supportedLocales.includes(value)) return;
    const selected = normalizeLocale(value);
    setLocale(selected); revision.current++;
    if (!storage) return;
    pending.current = selected;
    const flush = async () => {
      if (saving.current) return;
      saving.current = true;
      try {
        while (mounted.current && pending.current !== null) {
          const next = pending.current, request = revision.current;
          pending.current = null;
          try { await storageRef.current?.save(next); if (mounted.current && request === revision.current) setError(null); }
          catch { if (mounted.current && request === revision.current) setError('save'); }
        }
      } finally { saving.current = false; }
    };
    void flush();
  };
  return <Context.Provider value={{ locale, ready, error, select }}>{children}</Context.Provider>;
}
export function useLanguage() { return useContext(Context); }
export function useLocalizedCopy<T>(catalog: Record<Locale, T>): T { return catalog[useLanguage().locale]; }
