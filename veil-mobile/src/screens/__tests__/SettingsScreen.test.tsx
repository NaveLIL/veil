import React from "react";
import { beforeEach, describe, expect, it, jest } from "@jest/globals";
import { LanguageProvider } from '../../interfacePreview/localization';
import { settingsDefinition, settingsSections } from '../../presentation/settings/definitions';
import { fireEvent, render, waitFor } from "@testing-library/react-native";
import { StyleSheet } from "react-native";
import { SafeAreaProvider } from "react-native-safe-area-context";

import {
  resetMobileSettingsStoreForTests,
  useMobileSettingsStore,
} from "../../stores/settings";
import SettingsScreen, { SettingsDetailScreen } from "../SettingsScreen";
import { ROCKET_CHAT_MIT_NOTICE } from "../../presentation/rocketChat/notice";
import { AccountSessionCommandsProvider } from '../../presentation/account/AccountSessionCommands';
import { resetRuntimeGateStoreForTests, useRuntimeGateStore } from '../../stores/runtime';
import { settingsTranslations } from '../../presentation/copy/settings';


jest.mock('../../presentation/appearance/AccountAppearance', () => ({
  useAccountAppearance: () => ({ready:true, showWallpaper:false, wallpaper:null, dim:20, blur:4}),
}));

const metrics = {
  frame: { x: 0, y: 0, width: 390, height: 844 },
  insets: { top: 47, right: 20, bottom: 34, left: 44 },
};

describe("SettingsScreen", () => {
  beforeEach(() => { resetMobileSettingsStoreForTests(); resetRuntimeGateStoreForTests(); });

  it('account settings invoke the lifecycle-owned exit command, not identity deletion', () => {
    useRuntimeGateStore.setState({ snapshot: { sessionState: 'open', identityExists: true } as never });
    const endSession = jest.fn<() => Promise<void>>().mockResolvedValue(undefined);
    const props = { navigation: { goBack: jest.fn() }, route: {
      key: 'account', name: 'SettingsDetail', params: { section: 'account' },
    } } as unknown as React.ComponentProps<typeof SettingsDetailScreen>;
    const view = render(<AccountSessionCommandsProvider endSession={endSession}>
      <SafeAreaProvider initialMetrics={metrics}><SettingsDetailScreen {...props} /></SafeAreaProvider>
    </AccountSessionCommandsProvider>);
    const row = view.getByRole('button', { name: settingsTranslations.ru.endSession });
    expect(row.props.accessibilityHint).toBe(settingsTranslations.ru.endSessionNote);
    fireEvent.press(row);
    expect(endSession).toHaveBeenCalledTimes(1);
  });

  it('never offers a fake exit without an account command owner or an open native session', () => {
    const actions = { allowReadyScreenshots: false, setAllowReadyScreenshots: jest.fn(),
      openAndroidSettings: jest.fn(), openProjectWebsite: jest.fn() };
    const noOwner = settingsDefinition('account', null, actions);
    const locked = settingsDefinition('account', null, { ...actions, endSession: jest.fn() });
    for (const definition of [noOwner, locked]) {
      expect(definition.groups.flatMap(group => group.rows).some(row => row.label === settingsTranslations.ru.endSession)).toBe(false);
    }
  });

  it("opens every root category as a real navigation action", () => {
    const push = jest.fn();
    const props = {
      navigation: { push, goBack: jest.fn() },
      route: { key: "settings", name: "Settings" },
    } as unknown as React.ComponentProps<typeof SettingsScreen>;
    const view = render(
      <SafeAreaProvider initialMetrics={metrics}>
        <SettingsScreen {...props} />
      </SafeAreaProvider>,
    );

    const sections = [
      ["Аккаунт и восстановление. Идентичность и защищённое восстановление", "account"],
      ["Устройства. Этот телефон и доступ других устройств", "devices"],
      ["Конфиденциальность и безопасность. Блокировка, защита экрана и доверие", "privacy"],
      ["Уведомления. Доступные настройки уведомлений", "notifications"],
      ["Внешний вид. Тема, подложка и движение", "appearance"],
      ["Node и соединение. Адрес сервера и состояние связи", "node"],
      ["Хранилище. Локальные зашифрованные данные", "storage"],
      ["О Veil и диагностика. Версия, лицензии и состояние клиента", "about"],
    ] as const;

    for (const [label, section] of sections) {
      fireEvent.press(view.getByLabelText(label));
      expect(push).toHaveBeenCalledWith("SettingsDetail", { section });
    }
    expect(push).toHaveBeenCalledTimes(sections.length);
    expect(StyleSheet.flatten(
      view.getByTestId("settings-root-scroll").props.contentContainerStyle,
    )).toMatchObject({ paddingBottom: 24, padding: 12 });
  });

  it('English settings use the same real routes and preserve legal attribution', async () => {
    const push = jest.fn();
    const props = {navigation: {push, goBack: jest.fn()}, route: {key: 'settings', name: 'Settings'}} as unknown as React.ComponentProps<typeof SettingsScreen>;
    const storage = {load: async () => 'en', save: async () => {}};
    const view = render(<LanguageProvider storage={storage}><SafeAreaProvider initialMetrics={metrics}><SettingsScreen {...props} /></SafeAreaProvider></LanguageProvider>);
    await waitFor(() => expect(view.getByText('Settings')).toBeTruthy());
    for (const section of settingsSections('en')) {
      fireEvent.press(view.getByLabelText(`${section.title}. ${section.summary}`));
      expect(push).toHaveBeenLastCalledWith('SettingsDetail', {section: section.key});
    }
    expect(settingsSections('en').map(section => section.key)).toEqual(settingsSections('ru').map(section => section.key));
    view.unmount();
    const detailProps = {navigation: {goBack: jest.fn()}, route: {key: 'about', name: 'SettingsDetail', params: {section: 'about'}}} as unknown as React.ComponentProps<typeof SettingsDetailScreen>;
    const about = render(<LanguageProvider storage={storage}><SafeAreaProvider initialMetrics={metrics}><SettingsDetailScreen {...detailProps} /></SafeAreaProvider></LanguageProvider>);
    await waitFor(() => expect(about.getByText('Development build')).toBeTruthy());
    expect(about.getByText(ROCKET_CHAT_MIT_NOTICE)).toBeTruthy();
    expect(about.getByText('0.1.0')).toBeTruthy();
  });

  it("toggles the debug visual-QA capture preference from the whole row", () => {
    const props = {
      navigation: { goBack: jest.fn() },
      route: {
        key: "privacy",
        name: "SettingsDetail",
        params: { section: "privacy" },
      },
    } as unknown as React.ComponentProps<typeof SettingsDetailScreen>;
    const view = render(
      <SafeAreaProvider initialMetrics={metrics}>
        <SettingsDetailScreen {...props} />
      </SafeAreaProvider>,
    );
    const captureRow = view.getByRole("switch", { name: "Снимки экрана для тестирования" });

    expect(StyleSheet.flatten(
      view.getByTestId("settings-detail-scroll").props.contentContainerStyle,
    )).toMatchObject({ paddingBottom: 24, padding: 12 });

    expect(captureRow.props.accessibilityState).toEqual({
      checked: true,
      disabled: false,
    });
    fireEvent.press(captureRow);
    expect(useMobileSettingsStore.getState().allowReadyScreenshots).toBe(false);
  });

  it("reads the version from app metadata and labels a development build honestly", () => {
    const props = {
      navigation: { goBack: jest.fn() },
      route: {
        key: "about",
        name: "SettingsDetail",
        params: { section: "about" },
      },
    } as unknown as React.ComponentProps<typeof SettingsDetailScreen>;
    const view = render(
      <SafeAreaProvider initialMetrics={metrics}>
        <SettingsDetailScreen {...props} />
      </SafeAreaProvider>,
    );

    expect(view.getByText("0.1.0")).toBeTruthy();
    expect(view.getByText("Сборка для разработки")).toBeTruthy();
    expect(view.getByText("Rocket.Chat React Native")).toBeTruthy();
    expect(view.getByText("4.77.0 · MIT")).toBeTruthy();
    expect(view.getByText(ROCKET_CHAT_MIT_NOTICE)).toBeTruthy();
  });
});
