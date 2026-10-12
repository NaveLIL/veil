import React from 'react';
import { afterEach, beforeEach, expect, it, jest } from '@jest/globals';
import { act, fireEvent, render } from '@testing-library/react-native';
import { AccessibilityInfo, Animated, Text } from 'react-native';
import { ReadyEntrance } from './ReadyEntrance';
import { IdentityWelcomeSurface } from './IdentityWelcomeSurface';
import { palettes } from '../../interfacePreview/appearance';

beforeEach(() => { jest.useFakeTimers(); });
afterEach(() => { jest.useRealTimers(); jest.restoreAllMocks(); });
const content = <Text testID="actual-directory">Actual ready directory</Text>;
const mount = (reduce = false, callback = jest.fn()) => {
  const view = render(<ReadyEntrance c={palettes.OLED} reducedMotion={reduce} showIntro onEntered={callback}>{content}</ReadyEntrance>);
  return { ...view, callback };
};

it('keeps create/restore outside the scrolling body, without a JS secret field', () => {
  const create = jest.fn(), restore = jest.fn();
  const view = render(<IdentityWelcomeSurface c={palettes.OLED} reducedMotion activeMode={null} disabled={false}
    onCreate={create} onRestore={restore} notice={<Text>Long warning remains in the body</Text>} />);
  const body = view.getByTestId('native-identity-welcome-body');
  const actions = view.getByTestId('native-identity-welcome-actions');
  expect(body.findAllByProps({testID:'brand-phase-shift-mark'}).length).toBeGreaterThan(0);
  expect(view.getByTestId('brand-phase-shift-mark', {includeHiddenElements: true})).toBeTruthy();
  expect(body.findAllByProps({testID: 'identity-setup-create'})).toHaveLength(0);
  expect(actions.findAllByProps({testID: 'identity-setup-create'}).length).toBeGreaterThan(0);
  fireEvent.press(view.getByTestId('identity-setup-create'));
  expect(create).toHaveBeenCalledTimes(1); expect(restore).not.toHaveBeenCalled();
});

it('skips decorative intro and animations with Reduce Motion', () => {
  const timing = jest.spyOn(Animated, 'timing');
  const view = mount(true);
  expect(view.getByTestId('actual-directory')).toBeTruthy();
  expect(view.queryByTestId('account-ready-intro')).toBeNull();
  expect(view.callback).toHaveBeenCalledTimes(1);
  expect(timing).not.toHaveBeenCalled();
});

it('keeps the single unframed desktop quote until the screen reader user continues', async () => {
  jest.spyOn(AccessibilityInfo, 'isScreenReaderEnabled').mockResolvedValue(true);
  jest.spyOn(Animated, 'timing').mockImplementation(() => ({start: callback => callback?.({finished:true}), stop: jest.fn(), reset: jest.fn()}));
  const view = mount();
  await act(async () => {});
  act(() => jest.advanceTimersByTime(20000));
  expect(view.queryByTestId('actual-directory')).toBeNull();
  expect(view.getByTestId('account-security-quote')).toBeTruthy();
  expect(view.queryByTestId('brand-phase-shift-mark')).toBeNull();
  fireEvent.press(view.getByTestId('account-intro-continue'));
  expect(view.getByTestId('actual-directory')).toBeTruthy();
  expect(view.callback).toHaveBeenCalledTimes(1);
});

it('does not replay the ready interface when the screen reader result arrives late', async () => {
  let resolve!: (enabled: boolean) => void;
  let changed!: (enabled: boolean) => void;
  const events = AccessibilityInfo as unknown as {
    addEventListener: (name: string, handler: (enabled: boolean) => void) => { remove: () => void };
  };
  jest.spyOn(events, 'addEventListener').mockImplementation((_name, handler) => {
    changed = handler; return {remove: jest.fn()};
  });
  jest.spyOn(AccessibilityInfo, 'isScreenReaderEnabled').mockReturnValue(new Promise<boolean>(yes => { resolve = yes; }));
  const timing = jest.spyOn(Animated, 'timing').mockImplementation(() => ({start: callback => callback?.({finished:true}), stop: jest.fn(), reset: jest.fn()}));
  const view = mount();
  expect(view.queryByTestId('account-intro-continue')).toBeNull();
  act(() => changed(true));
  fireEvent.press(view.getByTestId('account-intro-continue'));
  expect(view.getByTestId('actual-directory')).toBeTruthy();
  const calls = timing.mock.calls.length;
  await act(async () => { resolve(false); });
  expect(timing).toHaveBeenCalledTimes(calls);
  expect(view.callback).toHaveBeenCalledTimes(1);
});

it('rejects animation completions belonging to a dismissed old entrance', async () => {
  jest.spyOn(AccessibilityInfo, 'isScreenReaderEnabled').mockResolvedValue(false);
  const completions: ((result: {finished: boolean}) => void)[] = [];
  jest.spyOn(Animated, 'timing').mockImplementation(() => ({
    start: callback => { if (callback) completions.push(callback); }, stop: jest.fn(), reset: jest.fn(),
  }));
  const old = mount(); await act(async () => {});
  act(() => jest.advanceTimersByTime(4000));
  old.unmount();
  const current = mount(); await act(async () => {});
  act(() => { completions.forEach(callback => callback({finished:true})); });
  expect(old.callback).not.toHaveBeenCalled(); expect(current.callback).not.toHaveBeenCalled();
  expect(current.getByTestId('account-ready-intro')).toBeTruthy();
});

it('cancels pending intro work when Reduce Motion changes and notifies only once', async () => {
  jest.spyOn(AccessibilityInfo, 'isScreenReaderEnabled').mockResolvedValue(false);
  const view = mount(); await act(async () => {});
  view.rerender(<ReadyEntrance c={palettes.OLED} reducedMotion showIntro onEntered={view.callback}>{content}</ReadyEntrance>);
  act(() => jest.advanceTimersByTime(20000));
  expect(view.getByTestId('actual-directory')).toBeTruthy();
  expect(view.callback).toHaveBeenCalledTimes(1);
});

it('provides accessible Continue if the platform accessibility read fails or hangs', async () => {
  jest.spyOn(AccessibilityInfo, 'isScreenReaderEnabled').mockRejectedValueOnce(new Error('platform unavailable'))
    .mockReturnValueOnce(new Promise<boolean>(() => {}));
  const failed = mount(); await act(async () => {});
  expect(failed.getByTestId('account-intro-continue')).toBeTruthy(); failed.unmount();
  const pending = mount(); act(() => jest.advanceTimersByTime(2000));
  expect(pending.getByTestId('account-intro-continue')).toBeTruthy();
  pending.unmount();
});
