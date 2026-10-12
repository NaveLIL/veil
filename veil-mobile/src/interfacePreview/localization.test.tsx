import React from 'react';
import { expect, it, jest } from '@jest/globals';
import { Text } from 'react-native';
import { act, fireEvent, render, waitFor } from '@testing-library/react-native';
import { LanguageProvider, normalizeLocale, useLanguage, useLocalizedCopy, type LanguageStorage } from './localization';
import { LanguagePicker } from './LanguagePicker';
import { productTranslations } from './productCopy';
import { palettes } from './appearance';

function Probe() {
  const state = useLanguage(), copy = useLocalizedCopy(productTranslations);
  return <><Text testID="language-state">{`${state.locale}/${state.ready}/${state.error}`}</Text>
    <Text>{copy.messages}</Text><LanguagePicker c={palettes.OLED} /></>;
}
const deferred = <T,>() => { let resolve!: (value: T) => void; let reject!: () => void;
  const promise = new Promise<T>((yes,no) => { resolve=yes; reject=no; }); return {promise,resolve,reject}; };

it('restores English before enabling selection; native/account facts are not a language source', async () => {
  const load = deferred<unknown>(), save = jest.fn(async () => {});
  const view = render(<LanguageProvider storage={{load: () => load.promise, save}}><Probe /></LanguageProvider>);
  expect(view.getByTestId('language-en').props.accessibilityState.disabled).toBe(true);
  await act(async () => { load.resolve('en'); });
  expect(view.getByText('Messages')).toBeTruthy();
  expect(view.getByTestId('language-en').props.accessibilityState).toEqual({checked:true,disabled:false});
  expect(save).not.toHaveBeenCalled();
});

it('uses a safe Russian fallback for missing/corrupt values and rejects unsupported selections', async () => {
  expect([null,undefined,'de',{},'EN'].map(normalizeLocale)).toEqual(['ru','ru','ru','ru','ru']);
  const view = render(<LanguageProvider storage={{load: async () => ({locale:'en'}), save: async () => {}}}><Probe /></LanguageProvider>);
  await waitFor(() => expect(view.getByTestId('language-state').props.children).toBe('ru/true/null'));
  expect(view.getByText('Сообщения')).toBeTruthy();
});

it('serializes rapid changes and ignores an older save failure', async () => {
  const first = deferred<void>(), save = jest.fn<LanguageStorage['save']>().mockReturnValueOnce(first.promise).mockResolvedValue(undefined);
  const storage: LanguageStorage = {load: async () => 'ru', save};
  const view = render(<LanguageProvider storage={storage}><Probe /></LanguageProvider>);
  await waitFor(() => expect(view.getByTestId('language-en').props.accessibilityState.disabled).toBe(false));
  fireEvent.press(view.getByTestId('language-en'));
  fireEvent.press(view.getByTestId('language-ru'));
  expect(save.mock.calls).toEqual([['en']]);
  await act(async () => { first.reject(); });
  expect(save.mock.calls).toEqual([['en'],['ru']]);
  expect(view.getByTestId('language-state').props.children).toBe('ru/true/null');
});

it('restores the last saved language on a fresh provider and reports persistence failure honestly', async () => {
  let persisted: unknown = null;
  const storage: LanguageStorage = {load: async () => persisted, save: async value => { persisted=value; }};
  const view = render(<LanguageProvider storage={storage}><Probe /></LanguageProvider>);
  await waitFor(() => expect(view.getByTestId('language-en').props.accessibilityState.disabled).toBe(false));
  fireEvent.press(view.getByTestId('language-en'));
  await act(async () => {}); view.unmount();
  const fresh = render(<LanguageProvider storage={storage}><Probe /></LanguageProvider>);
  await waitFor(() => expect(fresh.getByText('Messages')).toBeTruthy()); fresh.unmount();
  const failed = render(<LanguageProvider storage={{load: async () => 'ru', save: async () => {throw Error('synthetic');}}}><Probe /></LanguageProvider>);
  await waitFor(() => expect(failed.getByTestId('language-en').props.accessibilityState.disabled).toBe(false));
  fireEvent.press(failed.getByTestId('language-en'));
  await waitFor(() => expect(failed.getByText('Language is in memory only: local storage is unavailable.')).toBeTruthy());
  expect(failed.getByText('Messages')).toBeTruthy();
});

it('bounds hydration and rejects a late load after the user selects a language', async () => {
  jest.useFakeTimers();
  try {
    const load = deferred<unknown>();
    const view = render(<LanguageProvider storage={{load: () => load.promise, save: async () => {}}}><Probe /></LanguageProvider>);
    act(() => jest.advanceTimersByTime(5000));
    fireEvent.press(view.getByTestId('language-en'));
    await act(async () => {load.resolve('ru');});
    expect(view.getByText('Messages')).toBeTruthy(); view.unmount();
    act(() => jest.runOnlyPendingTimers());
    expect(jest.getTimerCount()).toBe(0);
  } finally { jest.useRealTimers(); }
});

it('does not perform queued writes after its owner unmounts', async () => {
  const first = deferred<void>(), save = jest.fn<LanguageStorage['save']>().mockReturnValue(first.promise);
  const view = render(<LanguageProvider storage={{load: async () => 'ru', save}}><Probe /></LanguageProvider>);
  await waitFor(() => expect(view.getByTestId('language-en').props.accessibilityState.disabled).toBe(false));
  fireEvent.press(view.getByTestId('language-en')); fireEvent.press(view.getByTestId('language-ru')); view.unmount();
  await act(async () => {first.resolve();});
  expect(save).toHaveBeenCalledTimes(1);
});

it('does not publish old storage results or write new selections to the previous owner', async () => {
  const oldLoad = deferred<unknown>(), oldWrite = deferred<void>();
  const oldStorage: LanguageStorage = {load: () => oldLoad.promise, save: jest.fn<LanguageStorage['save']>().mockReturnValue(oldWrite.promise)};
  const newStorage: LanguageStorage = {load: async () => 'en', save: jest.fn<LanguageStorage['save']>().mockResolvedValue(undefined)};
  const view = render(<LanguageProvider storage={oldStorage}><Probe /></LanguageProvider>);
  view.rerender(<LanguageProvider storage={newStorage}><Probe /></LanguageProvider>);
  await waitFor(() => expect(view.getByText('Messages')).toBeTruthy());
  await act(async () => {oldLoad.resolve('ru');});
  expect(view.getByText('Messages')).toBeTruthy();
  fireEvent.press(view.getByTestId('language-ru'));
  await act(async () => {});
  expect(oldStorage.save).not.toHaveBeenCalled();
  expect(newStorage.save).toHaveBeenCalledWith('ru');
});
