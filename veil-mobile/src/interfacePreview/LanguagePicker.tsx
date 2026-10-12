import React, { useEffect, useState } from 'react';
import { BackHandler, Pressable, StyleSheet, Text, View } from 'react-native';
import { geometry, typography, type Palette } from './appearance';
import { supportedLocales, useLanguage } from './localization';

export function LanguagePicker({ c, compact = false }: { c: Palette; compact?: boolean }) {
  const { locale, select, ready, error } = useLanguage();
  const [expanded, setExpanded] = useState(false);
  useEffect(() => {
    if (!compact || !expanded) return;
    const listener = BackHandler.addEventListener('hardwareBackPress', () => { setExpanded(false); return true; });
    return () => listener.remove();
  }, [compact, expanded]);
  return <View style={[styles.group, compact && styles.compactGroup]}>
    {compact && <Pressable testID="startup-language-menu" accessibilityRole="button"
      accessibilityLabel={locale === 'ru' ? 'Выбрать язык' : 'Choose language'} accessibilityState={{expanded, disabled: !ready}}
      disabled={!ready} onPress={() => setExpanded(value => !value)} style={[styles.option, styles.compactTrigger, {borderColor:c.line}]}>
      <Text style={[styles.label, {color:c.text}]}>{locale.toUpperCase()}⌄</Text>
    </Pressable>}
    {!compact && <Text accessibilityRole="header" style={[styles.title, { color: c.text }]}>{locale === 'ru' ? 'Язык / Language' : 'Language / Язык'}</Text>}
    {(!compact || expanded) && <View style={[styles.options, compact && styles.compactOptions]}>
      {supportedLocales.map(value => <Pressable key={value} testID={`language-${value}`} accessibilityRole="radio"
        accessibilityLabel={value === 'ru' ? 'Русский' : 'English'} accessibilityLanguage={value === 'ru' ? 'ru-RU' : 'en-US'}
        accessibilityState={{ checked: value === locale, disabled: !ready }} disabled={!ready} onPress={() => { select(value); setExpanded(false); }}
        style={[styles.option, { borderColor: value === locale ? c.accent : c.line, backgroundColor: value === locale ? c.tint : c.surface }]}>
        <Text style={[styles.label, { color: c.text }]}>{value === 'ru' ? 'Русский' : 'English'}</Text>
      </Pressable>)}
    </View>}
    {error && <Text accessibilityRole="alert" style={[styles.note, { color: c.muted }]}>{locale === 'ru'
      ? 'Язык пока только в памяти: локальное сохранение недоступно.'
      : 'Language is in memory only: local storage is unavailable.'}</Text>}
  </View>;
}
const styles = StyleSheet.create({
  group: { gap: 10, marginVertical: 12 }, title: { ...typography.caption, fontWeight: '600' },
  compactGroup: { marginVertical: 0, flexShrink: 1, alignItems: 'flex-end' },
  compactTrigger: {minWidth:76, borderRadius:16, alignItems:'center'},
  compactOptions: {flexDirection:'column'},
  options: { flexDirection: 'row', flexWrap: 'wrap', gap: 8 },
  option: { minHeight: geometry.touchTarget, minWidth: geometry.touchTarget, borderWidth: 1, borderRadius: geometry.radius, paddingHorizontal: 18, paddingVertical: 12, justifyContent: 'center' },
  label: { ...typography.body }, note: { ...typography.caption },
});
