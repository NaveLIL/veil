import React, { useEffect, useRef } from 'react';
import { Animated, Easing, KeyboardAvoidingView, Platform, ScrollView, StyleSheet, Text, View } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { LanguagePicker } from '../../interfacePreview/LanguagePicker';
import type { Palette } from '../../interfacePreview/appearance';
import { startup } from './startupTokens';

/** Public presentation. Header/footer stay fixed; large content can scroll. */
export function StartupFrame({ c, reducedMotion, testID, children, actions, title, welcome = false, centered = false }: {
  c: Palette; reducedMotion: boolean; testID: string;
  children: React.ReactNode; actions?: React.ReactNode; title?: string; welcome?: boolean; centered?: boolean;
}) {
  const entrance = useRef(new Animated.Value(reducedMotion ? 1 : 0)).current;
  useEffect(() => {
    entrance.stopAnimation();
    if (reducedMotion) { entrance.setValue(1); return; }
    entrance.setValue(0);
    const animation = Animated.timing(entrance, { toValue: 1, duration: startup.transition,
      easing: Easing.bezier(0.22, 1, 0.36, 1), useNativeDriver: true });
    animation.start();
    return () => animation.stop();
  }, [entrance, reducedMotion]);
  return <SafeAreaView testID={testID} edges={['top', 'bottom', 'left', 'right']} style={[styles.root, { backgroundColor: c.bg }]}>
    <KeyboardAvoidingView style={styles.flex} behavior={Platform.OS === 'ios' ? 'padding' : undefined}>
      <View style={[styles.header, welcome && styles.welcomeHeader]}>
        {!welcome && <Text accessibilityRole="header" style={[styles.headerTitle, { color: c.text }, centered && styles.center]}>{title ?? 'Veil'}</Text>}
        {welcome && <LanguagePicker c={c} compact />}
      </View>
      <Animated.View testID={`${testID}-island`} style={[styles.flex, { opacity: entrance,
        transform: [{ translateX: entrance.interpolate({ inputRange: [0, 1], outputRange: [24, 0] }) }] }]}>
        <ScrollView testID={`${testID}-body`} style={styles.flex} contentContainerStyle={styles.body}
          keyboardShouldPersistTaps="handled" showsVerticalScrollIndicator={false} alwaysBounceVertical={false}>
          <View style={styles.content}>{children}</View>
        </ScrollView>
      </Animated.View>
      {actions && <View testID={`${testID}-actions`} style={styles.actions}>{actions}</View>}
    </KeyboardAvoidingView>
  </SafeAreaView>;
}
const styles = StyleSheet.create({
  root: { flex: 1, overflow: 'hidden', paddingHorizontal: startup.inset }, flex: { flex: 1, minHeight: 0 },
  header: { minHeight: 56, justifyContent: 'center', paddingVertical: 4 }, welcomeHeader: { alignItems: 'flex-end' },
  headerTitle: { fontSize: 14, lineHeight: 21 }, center: { textAlign: 'center' },
  body: { flexGrow: 1, justifyContent: 'center', paddingVertical: 24 },
  content: { width: '100%', maxWidth: 520, alignSelf: 'center', gap: 24 },
  actions: { width: '100%', maxWidth: 520, alignSelf: 'center', paddingTop: 12, paddingBottom: 8, gap: 8 },
});
