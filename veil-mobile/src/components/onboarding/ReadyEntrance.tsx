import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AccessibilityInfo, Animated, Easing, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { Shield } from 'lucide-react-native';
import { StartupGlow } from './StartupGlow';
import { geometry, motion, typography, type Palette } from '../../interfacePreview/appearance';
import { useLocalizedCopy } from '../../interfacePreview/localization';
import { welcomeTranslations } from '../../presentation/copy/welcome';

const quoteFade = 800, quoteHold = 4000; // Desktop philosophical bridge, not runtime progress.
/** One unframed desktop security quote, ONLY after native readiness. */
export function ReadyEntrance({ c, reducedMotion, showIntro, onEntered, children }: {
  c: Palette; reducedMotion: boolean; showIntro: boolean; onEntered: () => void; children: React.ReactNode;
}) {
  const copy = useLocalizedCopy(welcomeTranslations);
  const [entered, setEntered] = useState(!showIntro || reducedMotion);
  const [screenReader, setScreenReader] = useState<boolean | null>(null);
  const opacity = useRef(new Animated.Value(reducedMotion ? 1 : 0)).current;
  const drift = useRef(new Animated.Value(20)).current;
  const alive = useRef(true), notified = useRef(false), callback = useRef(onEntered), revision = useRef(0);
  callback.current = onEntered;
  const animation = useRef<Animated.CompositeAnimation | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const stop = useCallback(() => { revision.current++; if (timer.current) clearTimeout(timer.current); animation.current?.stop(); }, []);
  const leave = useCallback(() => {
    stop(); const owner = revision.current;
    animation.current = Animated.parallel([
      Animated.timing(opacity, { toValue: 0, duration: quoteFade, easing: Easing.inOut(Easing.cubic), useNativeDriver: true }),
      Animated.timing(drift, { toValue: -12, duration: quoteFade, easing: Easing.inOut(Easing.cubic), useNativeDriver: true }),
    ]);
    animation.current.start(({ finished }) => { if (finished && alive.current && owner === revision.current) setEntered(true); });
  }, [drift, opacity, stop]);
  useEffect(() => { alive.current = true; return () => { alive.current = false; stop(); }; }, [stop]);
  useEffect(() => {
    if (reducedMotion || !showIntro) return;
    let current = true, changed = false;
    const subscription = AccessibilityInfo.addEventListener('screenReaderChanged', enabled => {
      changed = true; if (current) setScreenReader(enabled);
    });
    // An unavailable platform accessibility read must not trap a ready account
    // in decoration. Fall back to an explicit accessible Continue action.
    const fallback = setTimeout(() => { if (current && !changed) setScreenReader(true); }, 2000);
    AccessibilityInfo.isScreenReaderEnabled().then(enabled => {
      clearTimeout(fallback); if (current && !changed) setScreenReader(enabled);
    }).catch(() => { clearTimeout(fallback); if (current && !changed) setScreenReader(true); });
    return () => { current = false; clearTimeout(fallback); subscription.remove(); };
  }, [reducedMotion, showIntro]);
  useEffect(() => {
    if (entered && notified.current) { stop(); opacity.setValue(1); drift.setValue(0); return; }
    stop(); const owner = revision.current;
    if (reducedMotion && !entered) { setEntered(true); return; }
    if (entered && !notified.current) { notified.current = true; callback.current(); }
    if (reducedMotion) { opacity.setValue(1); drift.setValue(0); return; }
    opacity.setValue(0); drift.setValue(entered ? 10 : 20);
    const duration = entered ? motion.transitionDuration : quoteFade;
    animation.current = Animated.parallel([
      Animated.timing(opacity, { toValue: 1, duration, easing: Easing.out(Easing.cubic), useNativeDriver: true }),
      Animated.timing(drift, { toValue: 0, duration, easing: Easing.out(Easing.cubic), useNativeDriver: true }),
    ]);
    animation.current.start();
    if (!entered && screenReader === false) timer.current = setTimeout(() => {
      if (alive.current && owner === revision.current) leave();
    }, quoteHold);
    return stop;
  }, [entered, reducedMotion, screenReader, opacity, drift, leave, stop]);
  if (entered) return <Animated.View testID="account-entrance-content" style={[styles.flex, { opacity, transform: [{ translateY: drift }] }]}>{children}</Animated.View>;
  return <SafeAreaView testID="account-ready-intro" style={[styles.flex, { backgroundColor: c.bg }]} edges={['top', 'bottom', 'left', 'right']}>
    <Animated.View pointerEvents="none" accessible={false} importantForAccessibility="no-hide-descendants"
      style={[StyleSheet.absoluteFill, { opacity, transform: [{ scale: opacity.interpolate({ inputRange: [0, 1], outputRange: [0.9, 1.05] }) }] }]}>
      <StartupGlow color={c.accent} />
    </Animated.View>
    <ScrollView style={styles.flex} contentContainerStyle={styles.hero} alwaysBounceVertical={false}>
      <Animated.View testID="account-security-quote" style={[styles.quote, { opacity, transform: [{ translateY: drift }] }]}>
        <View accessible={false} importantForAccessibility="no-hide-descendants" style={styles.icon}><Shield size={28} color={c.accent} strokeWidth={1.5} /></View>
        <Text style={[styles.title, { color: c.text }]}>{copy.arrivalQuote}</Text>
        <Text style={[styles.note, { color: c.muted }]}>{copy.arrivalNote}</Text>
        <View accessible={false} style={[styles.line, {backgroundColor: c.accent}]} />
      </Animated.View>
    </ScrollView>
    {screenReader === true && <Pressable testID="account-intro-continue" accessibilityRole="button" onPress={leave} style={styles.continue}>
      <Text style={[styles.note, {color:c.muted}]}>{copy.continue}</Text>
    </Pressable>}
  </SafeAreaView>;
}
const styles = StyleSheet.create({
  flex: {flex:1, minHeight:0}, hero: {flexGrow:1, justifyContent:'center', padding:28},
  quote: {width:'100%', maxWidth:520, alignSelf:'center', gap:18}, icon: {alignItems:'center', marginBottom:10},
  title: {fontSize:20, lineHeight:32, fontStyle:'italic', textAlign:'center'}, note: {...typography.caption, textAlign:'center'},
  line: {width:40, height:2, opacity:0.3, alignSelf:'center', marginTop:12},
  continue: {minHeight:geometry.touchTarget, alignItems:'center', justifyContent:'center', padding:14, margin:12},
});
