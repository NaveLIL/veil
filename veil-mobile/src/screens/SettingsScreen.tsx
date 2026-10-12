import React from 'react';
import type { NativeStackScreenProps } from '@react-navigation/native-stack';
import { AccountRouteSurface } from '../presentation/account/AccountRouteSurface';
import type { AuthenticatedStackParamList } from '../presentation/account/routes';
import { SettingsContent } from '../presentation/settings/SettingsContent';
import { settingsSections } from '../presentation/settings/definitions';
import { useLanguage, useLocalizedCopy } from '../interfacePreview/localization';
import { productTranslations } from '../interfacePreview/productCopy';

export default function SettingsScreen({ navigation }: NativeStackScreenProps<AuthenticatedStackParamList, 'Settings'>) {
  const copy = useLocalizedCopy(productTranslations);
  return <AccountRouteSurface testID="settings-screen" title={copy.settings} subtitle={copy.thisDevice} onBack={() => navigation.goBack()}>
    <SettingsContent testID="settings-root-scroll" onSection={section => navigation.push('SettingsDetail', { section })} />
  </AccountRouteSurface>;
}
export function SettingsDetailScreen({ navigation, route }: NativeStackScreenProps<AuthenticatedStackParamList, 'SettingsDetail'>) {
  const { locale } = useLanguage();
  const item = settingsSections(locale).find(s => s.key === route.params.section)!;
  return <AccountRouteSurface testID={`settings-${item.key}`} title={item.title} subtitle={item.summary} onBack={() => navigation.goBack()}>
    <SettingsContent testID="settings-detail-scroll" section={item.key} onSection={section => navigation.push('SettingsDetail', { section })} />
  </AccountRouteSurface>;
}
