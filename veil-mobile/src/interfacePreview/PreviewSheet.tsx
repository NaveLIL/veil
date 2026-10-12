import { useLocalizedCopy } from './localization';
import { demoTranslations } from './demoCopy';
import React, { useEffect, useRef } from 'react';
import { welcomeTranslations } from '../presentation/copy/welcome';
import type { VeilSheetControls } from './VeilSheet';
import { VeilSheet } from './VeilSheet';
import { Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { Check, Shield } from 'lucide-react-native';
import { geometry, Palette, typography } from './appearance';
import { DemoChat, Scenario } from './model';
import { ROCKET_CHAT_MIT_NOTICE } from '../presentation/rocketChat/notice';
import { Avatar, Button, Label } from './Primitives';
import { useModalAccessibility } from './useModalAccessibility';
export type Sheet = 'profile' | 'scenarios' | 'about' | null;
type Props = {
  sheet: Sheet;
  chat?: DemoChat;
  scenario: Scenario;
  c: Palette;
  reduceMotion: boolean;
  onClose: () => void;
  onScenario: (scenario: Scenario) => void;
  addIncoming: (count: number) => void;
  returnFocus?: number;
  onStartup?: () => void;
};
export function PreviewSheet({
  sheet,
  chat,
  scenario,
  c,
  reduceMotion,
  onClose,
  onScenario,
  addIncoming,
  returnFocus,
  onStartup,
}: Props) {
  const copy = useLocalizedCopy(demoTranslations);
  const startupCopy = useLocalizedCopy(welcomeTranslations);
  const startupRequested = useRef(false), dismiss = useRef<VeilSheetControls>(null);
  useEffect(() => { startupRequested.current = false; return () => { startupRequested.current = false; }; }, [sheet]);
  const focus = useModalAccessibility(sheet !== null, returnFocus);
  return (
    <VeilSheet visible={sheet !== null} c={c} reduceMotion={reduceMotion} dismissRef={dismiss} onClose={() => {
      const requested = startupRequested.current; startupRequested.current = false;
      onClose(); if (requested) onStartup?.();
    }}
      onShow={focus.onShow} closeLabel={copy.close} style={{ maxHeight: '88%' }}>
        <SafeAreaView
          edges={['bottom']}
          style={[styles.sheet, { backgroundColor: c.surface }]}
        >
          <View style={styles.sheetHeading}>
            <Text ref={focus.heading} accessible accessibilityRole="header" style={[styles.cardTitle, styles.flex, {color:c.text}]}>
              {sheet === 'profile'
                ? copy.conversationInfo
                : sheet === 'scenarios'
                  ? copy.scenarios
                  : 'Veil Design'}
            </Text>
          </View>
          <ScrollView contentContainerStyle={styles.sheetContent}>
            {sheet === 'scenarios' ? (
              <>
                <ScenarioPicker value={scenario} onChange={onScenario} c={c} />
                {onStartup && <Button label={startupCopy.preview} c={c} onPress={() => { startupRequested.current = true; dismiss.current?.dismiss(); }} />}
                {chat && (
                  <>
                    <Label color={c.muted} style={styles.sectionLabel}>
                      {copy.historyCheck}</Label>
                    <Button
                      label={copy.addIncoming}
                      onPress={() => addIncoming(1)}
                      c={c}
                    />
                    <Button
                      label={copy.addThree}
                      onPress={() => addIncoming(3)}
                      c={c}
                    />
                    <Label color={c.muted} style={styles.caption}>
                      {copy.incomingNote}</Label>
                  </>
                )}
              </>
            ) : sheet === 'profile' && chat ? (
              <>
                <View style={styles.empty}>
                  <Avatar chat={chat} />
                  <Label color={c.text} style={styles.cardTitle}>
                    {chat.name}
                  </Label>
                </View>
                {!chat.kind || chat.kind === 'direct' ? (
                  <>
                    <Shield size={24} color={c.accent} />
                    <Label color={c.text} style={styles.cardTitle}>
                      {copy.unverified}</Label>
                    <Label color={c.muted} style={styles.body}>
                      {copy.trustNote}</Label>
                  </>
                ) : (
                  <Label color={c.muted} style={styles.body}>
                    {copy.demo}{' '}
                    {chat.kind === 'group'
                      ? copy.groupGenitive
                      : copy.channelGenitive}
                    {copy.spaceNote}</Label>
                )}
              </>
            ) : (
              <>
                <Label color={c.text} style={styles.cardTitle}>
                  {copy.smallScreen}</Label>
                <Label color={c.muted} style={styles.body}>
                  {copy.previewNote}</Label>
                <Label color={c.muted} style={styles.body}>
                  {copy.previewStorage}</Label>
                <Label color={c.muted} style={styles.body}>
                  Veil © NaveLIL · AGPL-3.0-or-later. Composer pattern adapted
                  from Rocket.Chat.ReactNative 4.77.0.
                </Label>
                <Label color={c.muted} style={styles.license}>
                  {ROCKET_CHAT_MIT_NOTICE}
                </Label>
              </>
            )}
          </ScrollView>
        </SafeAreaView>
    </VeilSheet>
  );
}
function ScenarioPicker({
  value,
  onChange,
  c,
}: {
  value: Scenario;
  onChange: (scenario: Scenario) => void;
  c: Palette;
}) {
  const copy = useLocalizedCopy(demoTranslations);
  const scenarioNames: Record<Scenario, string> = {
  normal: copy.normal,
  offline: copy.offline,
  failure: copy.failure,
  unknown: copy.unknown,
  identityChanged: copy.identityChanged,
};

  return (
    <View>
      {(Object.keys(scenarioNames) as Scenario[]).map((scenario) => (
        <Pressable
          key={scenario}
          onPress={() => onChange(scenario)}
          accessibilityRole="radio"
          accessibilityLabel={scenarioNames[scenario]}
          accessibilityState={{ checked: value === scenario }}
          style={[styles.settingRow, { borderBottomColor: c.line }]}
        >
          <Label color={c.text} style={styles.flex}>
            {scenarioNames[scenario]}
          </Label>
          {value === scenario && <Check size={20} color={c.accent} />}
        </Pressable>
      ))}
      <Label color={c.muted} style={styles.body}>
        {copy.scenarioNote}</Label>
    </View>
  );
}

const styles = StyleSheet.create({
  modalRoot: { flex: 1, justifyContent: 'flex-end' },
  sheet: {
    borderTopLeftRadius: geometry.radius,
    borderTopRightRadius: geometry.radius,
    flexShrink: 1,
  },
  sheetHeading: {
    flexDirection: 'row',
    alignItems: 'center',
    paddingLeft: 20,
    paddingRight: 10,
    paddingTop: 12,
  },
  cardTitle: { fontSize: 18, lineHeight: 26, fontWeight: '600' },
  flex: { flex: 1, minWidth: 0 },
  sheetContent: { paddingHorizontal: 20, paddingBottom: 24 },
  sectionLabel: {
    ...typography.micro,
    fontWeight: '600',
    letterSpacing: 1.2,
    marginTop: 24,
    marginBottom: 12,
  },
  caption: { ...typography.caption },
  empty: { alignItems: 'center', paddingVertical: 28, gap: 12 },
  body: { fontSize: 14, lineHeight: 23, marginVertical: 10 },
  license: { fontSize: 11, lineHeight: 17, marginTop: 20 },
  settingRow: {
    minHeight: 60,
    paddingVertical: 8,
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
});
