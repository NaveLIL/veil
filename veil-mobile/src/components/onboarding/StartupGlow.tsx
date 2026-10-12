import React from 'react';
import { StyleSheet, View } from 'react-native';
import Svg, { Defs, RadialGradient, Rect, Stop } from 'react-native-svg';
/** Code-native, public decoration. No wallpaper capture, bitmap blur or network. */
export function StartupGlow({ color }: { color: string }) {
  return <View pointerEvents="none" accessible={false} importantForAccessibility="no-hide-descendants" style={styles.glow}>
    <Svg width="100%" height="100%" viewBox="0 0 400 400" accessible={false}>
      <Defs><RadialGradient id="veil-startup-glow" cx="50%" cy="50%" rx="50%" ry="50%">
        <Stop offset="0" stopColor={color} stopOpacity="0.13" />
        <Stop offset="0.48" stopColor={color} stopOpacity="0.045" />
        <Stop offset="1" stopColor={color} stopOpacity="0" />
      </RadialGradient></Defs>
      <Rect width="400" height="400" fill="url(#veil-startup-glow)" />
    </Svg>
  </View>;
}
const styles = StyleSheet.create({glow: {position: 'absolute', width: '120%', aspectRatio: 1, maxWidth: 600, alignSelf: 'center', top: '12%'}});
