import React from 'react';
import * as SecureStore from 'expo-secure-store';
import { Text, View } from 'react-native';
import { LanguageProvider, useLanguage, type LanguageStorage } from '../../interfacePreview/localization';
import { usePresentation } from '../../interfacePreview/PresentationContext';

const key = 'veil.ui.language.v1';
const storage: LanguageStorage = {
  load: () => SecureStore.getItemAsync(key),
  save: locale => SecureStore.setItemAsync(key, locale),
};
function HydratedLanguage({ children }: { children: React.ReactNode }) {
  const { ready } = useLanguage();
  const { c } = usePresentation();
  return ready ? children : <View style={{ flex: 1, alignItems: 'center', justifyContent: 'center', backgroundColor: c.bg }}>
    <Text accessibilityLabel="Veil" style={{ color: c.text }}>VEIL</Text>
  </View>;
}
/** Existing Expo storage API, one public preference; no Veil native export or vault format change. */
export function AccountLanguageProvider({ children }: { children: React.ReactNode }) {
  return <LanguageProvider storage={storage}><HydratedLanguage>{children}</HydratedLanguage></LanguageProvider>;
}
