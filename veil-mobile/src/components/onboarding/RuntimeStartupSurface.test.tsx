import React from 'react';
import { afterEach, beforeEach, expect, it, jest } from '@jest/globals';
import { act, fireEvent, render } from '@testing-library/react-native';
import { Animated } from 'react-native';
import { RuntimeBootstrap } from './RuntimeStartupSurface';
import { StartupEmblem, StartupStatus } from './StartupVisuals';
import { IdentityWelcomeSurface } from './IdentityWelcomeSurface';
import { palettes } from '../../interfacePreview/appearance';
import { LanguageProvider } from '../../interfacePreview/localization';

beforeEach(() => { jest.useFakeTimers(); });
afterEach(() => { jest.useRealTimers(); jest.restoreAllMocks(); });

it('waits for real bootstrap, offers manual recovery at ten seconds, and never reports timer success', () => {
  const retry = jest.fn();
  const ui = render(<RuntimeBootstrap reducedMotion onRetry={retry} />);
  expect(ui.getByTestId('startup-waiting-island')).toBeTruthy();
  expect(ui.queryAllByRole('button')).toHaveLength(0);
  act(() => jest.advanceTimersByTime(9999));
  expect(ui.queryAllByRole('button')).toHaveLength(0);
  act(() => jest.advanceTimersByTime(1));
  expect(ui.queryByTestId('startup-waiting-island')).toBeNull();
  expect(retry).not.toHaveBeenCalled();
  fireEvent.press(ui.getByRole('button'));
  expect(retry).toHaveBeenCalledTimes(1);
  act(() => jest.advanceTimersByTime(60000));
  expect(retry).toHaveBeenCalledTimes(1);
  expect(ui.queryByTestId('account-directory')).toBeNull();
});

it('clears the bootstrap deadline when its runtime scope disappears', () => {
  const clear = jest.spyOn(global, 'clearTimeout');
  const retry = jest.fn();
  const ui = render(<RuntimeBootstrap reducedMotion onRetry={retry} />);
  ui.unmount();
  expect(clear).toHaveBeenCalled();
  act(() => jest.advanceTimersByTime(20000));
  expect(retry).not.toHaveBeenCalled();
});

it('keeps waiting copy centered in the common island without a decorative bullet', () => {
  const ui = render(<StartupStatus c={palettes.OLED} label="Waiting for account state" />);
  expect(ui.getByTestId('startup-waiting-island')).toHaveStyle({minHeight:64, borderRadius:16, alignItems:'center'});
  expect(ui.getByText('Waiting for account state')).toHaveStyle({fontSize:16, textAlign:'center'});
  expect(ui.getAllByText(/Waiting/)).toHaveLength(1);
});

it('stops the pending arc when Reduce Motion is enabled and exposes no decorative accessibility nodes', () => {
  const stop = jest.fn(), start = jest.fn();
  const loop = jest.spyOn(Animated, 'loop').mockReturnValue({start, stop, reset:jest.fn()});
  const ui = render(<StartupEmblem c={palettes.OLED} pending reducedMotion={false} testID="pending-mark" />);
  expect(start).toHaveBeenCalledTimes(1);
  expect(ui.queryByTestId('pending-mark')).toBeNull();
  ui.rerender(<StartupEmblem c={palettes.OLED} pending reducedMotion testID="pending-mark" />);
  expect(stop).toHaveBeenCalledTimes(1);
  expect(loop).toHaveBeenCalledTimes(1);
  expect(ui.getByTestId('pending-mark', {includeHiddenElements:true})).toBeTruthy();
});

it('switches welcome language through the compact selector without launching identity setup', () => {
  const create = jest.fn(), restore = jest.fn();
  const ui = render(<LanguageProvider><IdentityWelcomeSurface c={palettes.OLED} reducedMotion activeMode={null}
    disabled={false} onCreate={create} onRestore={restore} /></LanguageProvider>);
  expect(ui.queryByTestId('language-en')).toBeNull();
  fireEvent.press(ui.getByTestId('startup-language-menu'));
  fireEvent.press(ui.getByTestId('language-en'));
  expect(ui.getByText('Your conversations.\nYour privacy.')).toBeTruthy();
  expect(ui.queryByTestId('language-en')).toBeNull();
  expect(create).not.toHaveBeenCalled(); expect(restore).not.toHaveBeenCalled();
});
