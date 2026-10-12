import type { Locale } from '../../interfacePreview/localization';
import { settingsTranslations } from '../copy/settings';
import appConfig from '../../../app.json';
import { Bell, Database, Info, KeyRound, Palette, Server, ShieldCheck, Smartphone, type LucideIcon } from 'lucide-react-native';
import type { SettingsSectionKey } from '../account/routes';
import type { VeilMobileRuntimeSnapshot } from '../../native/runtime';
import { ROCKET_CHAT_MIT_NOTICE } from '../rocketChat/notice';
type Tone = 'normal' | 'positive' | 'warning' | 'muted';

/** Existing native-backed settings facts, with centralized Russian product copy. */


export function settingsSections(locale: Locale = 'ru'): {
  key: SettingsSectionKey;
  icon: LucideIcon;
  title: string;
  summary: string;
}[] {
  const copy = settingsTranslations[locale];
  return [
  { key: "account", icon: KeyRound, title: copy.account, summary: copy.accountSummary },
  { key: "devices", icon: Smartphone, title: copy.devices, summary: copy.devicesSummary },
  { key: "privacy", icon: ShieldCheck, title: copy.privacy, summary: copy.privacySummary },
  { key: "notifications", icon: Bell, title: copy.notifications, summary: copy.notificationsSummary },
  { key: "appearance", icon: Palette, title: copy.appearance, summary: copy.appearanceSummary },
  { key: "node", icon: Server, title: copy.node, summary: copy.nodeSummary },
  { key: "storage", icon: Database, title: copy.storage, summary: copy.storageSummary },
  { key: "about", icon: Info, title: copy.about, summary: copy.aboutSummary },
];
}
export const SETTINGS_SECTIONS = settingsSections();

export interface DetailDefinition {
  title: string;
  subtitle: string;
  groups: {
    title: string;
    rows: DetailRowProps[];
    note?: string;
  }[];
}

export interface DetailRowProps {
  label: string;
  value?: string;
  detail?: string;
  tone?: Tone;
  mono?: boolean;
  selectable?: boolean;
  onPress?: () => void;
  switchValue?: boolean;
  onSwitchChange?: (value: boolean) => void;
  switchDisabled?: boolean;
}

export interface SettingsActions {
  allowReadyScreenshots: boolean;
  setAllowReadyScreenshots: (allowed: boolean) => void;
  openAndroidSettings: () => void;
  openProjectWebsite: () => void;
  endSession?: () => void;
}

export function settingsDefinition(
  section: SettingsSectionKey,
  snapshot: VeilMobileRuntimeSnapshot | null,
  actions: SettingsActions,
  locale: Locale = 'ru',
): DetailDefinition {
  const copy = settingsTranslations[locale];
  const BUILD_CHANNEL = __DEV__ ? copy.development : copy.tester;
  const connected = snapshot?.connectionState === "connected";
  const origin = snapshot?.binding?.canonicalServerOrigin ?? copy.unavailable;

  switch (section) {
    case "account":
      return {
        title: copy.account,
        subtitle: copy.secretsNative,
        groups: [
          {
            title: copy.deviceAccount,
            rows: [
              { label: copy.identity, value: snapshot?.identityExists ? copy.available : copy.unavailable, tone: snapshot?.identityExists ? "positive" : "warning" },
              { label: copy.session, value: snapshot?.sessionState === "open" ? copy.openHere : copy.locked, tone: snapshot?.sessionState === "open" ? "positive" : "muted" },
              { label: copy.recovery, value: copy.protectedScreen, detail: copy.recoveryNoJs, tone: "positive" },
              ...(actions.endSession && snapshot?.sessionState === "open"
                ? [{ label: copy.endSession, detail: copy.endSessionNote, onPress: actions.endSession }]
                : []),
            ],
            note: copy.recoveryCeremony,
          },
          {
            title: copy.identityTrust,
            rows: [
              { label: copy.compare, value: copy.peerProfile, detail: copy.compareIndependent, tone: "warning" },
              { label: copy.keyChanges, value: copy.accessClosed, detail: copy.keyNoSilent, tone: "positive" },
            ],
          },
        ],
      };
    case "devices":
      return {
        title: copy.devices,
        subtitle: copy.explicitDevices,
        groups: [
          {
            title: copy.thisDevice,
            rows: [
              { label: copy.androidPhone, value: connected ? copy.active : copy.localOnly, tone: connected ? "positive" : "muted" },
              { label: copy.appRestart, value: copy.reopen, detail: copy.restartNote, tone: "muted" },
            ],
          },
          {
            title: copy.deviceManagement,
            rows: [
              { label: copy.addDevice, value: copy.notYet, detail: copy.linkContract, tone: "warning" },
              { label: copy.revoke, value: copy.notYet, tone: "muted" },
            ],
            note: copy.linkNoSecrets,
          },
        ],
      };
    case "privacy":
      return {
        title: copy.privacy,
        subtitle: copy.screenAccess,
        groups: [
          {
            title: copy.screen,
            rows: [
              { label: copy.recents, value: copy.alwaysHidden, tone: "positive" },
              {
                label: copy.screenshots,
                detail: __DEV__
                  ? copy.developmentCapture
                  : copy.releaseCapture,
                switchValue: __DEV__ && actions.allowReadyScreenshots,
                onSwitchChange: actions.setAllowReadyScreenshots,
                switchDisabled: !__DEV__,
              },
              { label: copy.recoveryEnrollment, value: copy.alwaysProtected, tone: "positive" },
            ],
            note: copy.captureRestore,
          },
          {
            title: copy.appAccess,
            rows: [
              { label: copy.backgroundLock, value: copy.immediate, tone: "positive" },
              { label: copy.pin, value: copy.notYet, tone: "warning" },
              { label: copy.overlay, value: copy.setupRecovery, tone: "positive" },
            ],
          },
        ],
      };
    case "notifications":
      return {
        title: copy.notifications,
        subtitle: copy.noContents,
        groups: [
          {
            title: copy.delivery,
            rows: [
              { label: "Push", value: copy.notYet, tone: "muted" },
              { label: copy.foregroundSync, value: connected ? copy.connected : copy.unavailable, tone: connected ? "positive" : "muted" },
              { label: copy.lockContents, value: copy.pushAbsent, tone: "muted" },
              { label: copy.androidSettings, value: copy.open, detail: copy.androidNote, onPress: actions.openAndroidSettings },
            ],
            note: copy.pushNote,
          },
          {
            title: copy.attention,
            rows: [
              { label: copy.unread, value: copy.contractAbsent, tone: "muted" },
              { label: copy.mentions, value: copy.contractAbsent, tone: "muted" },
              { label: copy.chatSettings, value: copy.notYet, tone: "muted" },
            ],
          },
        ],
      };
    case "appearance":
      return {
        title: copy.appearance,
        subtitle: copy.localAppearance,
        groups: [
          {
            title: copy.design,
            rows: [
              { label: copy.theme, value: copy.fiveThemes },
              { label: copy.surfaces, value: copy.islands },
              { label: copy.wallpaper, value: copy.localImage },
            ],
          },
          {
            title: copy.accessibility,
            rows: [
              { label: copy.reduceMotion, value: copy.androidPreference, tone: "positive" },
              { label: copy.textSize, value: copy.androidPreference },
              { label: copy.contrast, value: copy.deviceCheck, tone: "warning" },
            ],
            note: copy.sharedDesign,
          },
        ],
      };
    case "node":
      return {
        title: copy.node,
        subtitle: copy.trustScope,
        groups: [
          {
            title: copy.currentNode,
            rows: [
              { label: copy.connection, value: connected ? copy.connected : copy.unavailable, tone: connected ? "positive" : "warning" },
              { label: copy.origin, value: origin, mono: true, selectable: true },
              { label: copy.secureSync, value: snapshot?.secureSyncState === "history_synchronized" ? copy.ready : copy.notReady, tone: snapshot?.secureSyncState === "history_synchronized" ? "positive" : "warning" },
            ],
            note: copy.nodeNote,
          },
          {
            title: copy.connectionManagement,
            rows: [
              { label: copy.reconnect, value: copy.nativeManaged, tone: "positive" },
              { label: copy.privateCa, value: copy.contractAbsent, tone: "muted" },
              { label: copy.forgetNode, value: copy.notYet, tone: "muted" },
            ],
          },
        ],
      };
    case "storage":
      return {
        title: copy.storage,
        subtitle: copy.encryptedDevice,
        groups: [
          {
            title: copy.localData,
            rows: [
              { label: copy.database, value: "SQLCipher", tone: "positive" },
              { label: copy.androidBackup, value: copy.disabled, tone: "positive" },
              { label: copy.plaintextUi, value: copy.clearedLock, tone: "positive" },
            ],
          },
          {
            title: copy.mediaSearch,
            rows: [
              { label: copy.attachmentCache, value: copy.contractAbsent, tone: "muted" },
              { label: copy.mediaLimit, value: copy.notYet, tone: "muted" },
              { label: copy.searchIndex, value: copy.notYetMasculine, tone: "muted" },
            ],
            note: copy.mediaClearNote,
          },
        ],
      };
    case "about":
      return {
        title: copy.about,
        subtitle: copy.versionNoSecrets,
        groups: [
          {
            title: copy.build,
            rows: [
              { label: copy.version, value: appConfig.expo.version, mono: true },
              { label: copy.channel, value: BUILD_CHANNEL },
              { label: copy.cryptoAudit, value: copy.incomplete, tone: "warning" },
            ],
          },
          {
            title: copy.support,
            rows: [
              {
                label: copy.publicCodes,
                value: copy.registry,
                detail: copy.codesNote,
                tone: "warning",
              },
              { label: copy.copyDiagnostics, value: copy.notYet, tone: "muted" },
              { label: copy.website, value: copy.open, onPress: actions.openProjectWebsite },
              { label: copy.license, value: "AGPL-3.0-or-later" },
            ],
            note: copy.diagnosticsNote,
          },
          {
            title: copy.openComponents,
            rows: [{ label: "Rocket.Chat React Native", value: "4.77.0 · MIT", detail: copy.rocketNote }],
            note: ROCKET_CHAT_MIT_NOTICE,
          },
        ],
      };
  }
}
