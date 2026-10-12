import React from 'react';
import { StyleSheet, Text, View, useWindowDimensions } from 'react-native';
import { StartupFrame } from './StartupFrame';
import { StartupAction, StartupEmblem, StartupHeading, StartupStatus } from './StartupVisuals';
import type { Palette } from '../../interfacePreview/appearance';
import { useLocalizedCopy } from '../../interfacePreview/localization';
import { welcomeTranslations } from '../../presentation/copy/welcome';

/** No secrets, storage or setup implementation. Native ownership stays in the host. */
export function IdentityWelcomeSurface({ c, reducedMotion, activeMode, disabled, onCreate, onRestore, notice, footer }: {
  c: Palette; reducedMotion: boolean; activeMode: 'create' | 'restore' | null; disabled: boolean;
  onCreate: () => void; onRestore: () => void; notice?: React.ReactNode; footer?: string;
}) {
  const copy = useLocalizedCopy(welcomeTranslations);
  const { height } = useWindowDimensions();
  const size = Math.max(96, Math.min(144, height * 0.17));
  return <StartupFrame c={c} reducedMotion={reducedMotion} testID="native-identity-welcome" welcome actions={<>
    <StartupAction testID="identity-setup-create" c={c} label={copy.create} disabled={disabled} busy={activeMode === 'create'} onPress={onCreate} />
    <StartupAction testID="identity-setup-restore" c={c} label={copy.restore} disabled={disabled} busy={activeMode === 'restore'} secondary onPress={onRestore} />
    <Text style={[styles.footer, { color: c.muted }]}>{footer ?? copy.footer}</Text>
  </>}>
    <View style={styles.hero}>
      <StartupEmblem testID="brand-phase-shift-mark" c={c} reducedMotion={reducedMotion} size={notice ? 96 : size} />
      <Text style={[styles.brand, { color: c.accent }]}>VEIL</Text>
      <StartupHeading c={c} title={copy.title} body={copy.description} centered />
    </View>
    {notice}
    {activeMode && <View testID="identity-setup-loading"><StartupStatus c={c} label={copy.busy} /></View>}
  </StartupFrame>;
}
const styles = StyleSheet.create({ hero: { gap: 24 }, brand: { fontSize: 28, lineHeight: 35, fontWeight: '600', letterSpacing: 7, textAlign: 'center' }, footer: { fontSize: 12, lineHeight: 18, textAlign: 'center' } });
