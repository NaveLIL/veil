import React, { useEffect, useRef } from 'react';
import { Animated, Easing, Pressable, StyleSheet, Text, View } from 'react-native';
import Svg, { Circle, Path } from 'react-native-svg';
import type { Palette } from '../../interfacePreview/appearance';
import { PhaseShiftMark } from '../brand/PhaseShiftMark';
import { startup } from './startupTokens';

export function StartupEmblem({ c, pending = false, reducedMotion, size = 84, testID }: {
  c: Palette; pending?: boolean; reducedMotion: boolean; size?: number; testID?: string;
}) {
  const rotation = useRef(new Animated.Value(0)).current;
  useEffect(() => {
    rotation.stopAnimation(); rotation.setValue(0);
    if (!pending || reducedMotion) return;
    const loop = Animated.loop(Animated.timing(rotation, { toValue: 1, duration: 1400, easing: Easing.linear, useNativeDriver: true }));
    loop.start(); return () => loop.stop();
  }, [pending, reducedMotion, rotation]);
  return <View testID={testID} accessibilityElementsHidden importantForAccessibility="no-hide-descendants" style={[styles.emblem, { width: size, height: size }]}>
    {pending && <Animated.View style={[StyleSheet.absoluteFill, { transform: [{ rotate: rotation.interpolate({ inputRange: [0, 1], outputRange: ['0deg', '360deg'] }) }] }]}>
      <Svg width={size} height={size} viewBox="0 0 100 100"><Circle cx="50" cy="50" r="47" fill="none" stroke={c.line} strokeWidth="2" />
        <Path d="M20 14 A47 47 0 0 1 95 36" stroke={c.accent} strokeWidth="2" strokeLinecap="round" fill="none" /></Svg>
    </Animated.View>}
    <PhaseShiftMark size={pending ? size * 0.59 : size} />
  </View>;
}
export function StartupStatus({ c, label }: { c: Palette; label: string }) {
  return <View testID="startup-waiting-island" accessibilityLiveRegion="polite" style={[styles.status, { backgroundColor: c.surface }]}>
    <Text style={[styles.statusText, { color: c.muted }]}>{label}</Text>
  </View>;
}
export function StartupHeading({ c, title, body, eyebrow, centered = false }: { c: Palette; title: string; body: string; eyebrow?: string; centered?: boolean }) {
  return <View style={styles.heading}>
    {eyebrow && <Text style={[styles.eyebrow, { color: c.accent }, centered && styles.center]}>{eyebrow}</Text>}
    <Text accessibilityRole="header" style={[styles.title, { color: c.text }, centered && styles.center]}>{title}</Text>
    <Text style={[styles.body, { color: c.muted }, centered && styles.center]}>{body}</Text>
  </View>;
}
export function StartupAction({ c, label, onPress, disabled = false, busy = false, secondary = false, testID }: {
  c: Palette; label: string; onPress: () => void; disabled?: boolean; busy?: boolean; secondary?: boolean; testID?: string;
}) {
  return <Pressable testID={testID} accessibilityRole="button" accessibilityState={{ disabled, busy }} disabled={disabled} onPress={onPress}
    style={({ pressed }) => [styles.action, { backgroundColor: secondary ? 'transparent' : c.accent, opacity: disabled ? 0.45 : pressed ? 0.75 : 1 }]}>
    <Text style={[styles.actionText, { color: secondary ? c.muted : '#19142F' }]}>{label}</Text>
  </Pressable>;
}
const styles = StyleSheet.create({
  emblem: { alignSelf: 'center', alignItems: 'center', justifyContent: 'center' },
  status: { minHeight: startup.statusHeight, borderRadius: startup.radius, padding: 16, justifyContent: 'center', alignItems: 'center', width: '100%' },
  statusText: { fontSize: 16, lineHeight: 24, fontWeight: '500', textAlign: 'center' },
  heading: { gap: 16 }, eyebrow: { fontSize: 11, lineHeight: 18, fontWeight: '600', letterSpacing: 1.6 },
  title: { fontSize: 28, lineHeight: 35, fontWeight: '600' }, body: { fontSize: 15, lineHeight: 22 }, center: { textAlign: 'center' },
  action: { minHeight: startup.actionHeight, borderRadius: startup.radius, paddingHorizontal: 16, paddingVertical: 12, alignItems: 'center', justifyContent: 'center' },
  actionText: { fontSize: 16, lineHeight: 24, fontWeight: '600', textAlign: 'center', alignSelf: 'stretch' },
});
