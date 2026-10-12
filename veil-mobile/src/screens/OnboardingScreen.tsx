import React from 'react';
import { StyleSheet, Text, View } from 'react-native';
import { PublicFailureCard } from '../components/runtime/PublicFailureCard';
import { IdentityWelcomeSurface } from '../components/onboarding/IdentityWelcomeSurface';
import { StartupFrame } from '../components/onboarding/StartupFrame';
import { StartupAction, StartupHeading, StartupStatus } from '../components/onboarding/StartupVisuals';
import { startupTranslations } from '../components/onboarding/startupCopy';
import { startup } from '../components/onboarding/startupTokens';
import { usePresentation } from '../interfacePreview/PresentationContext';
import { useLanguage, useLocalizedCopy } from '../interfacePreview/localization';
import { typography } from '../interfacePreview/appearance';
import { welcomeTranslations } from '../presentation/copy/welcome';
import { recoveryNoticeCopy } from '../presentation/copy/recovery';
import { beginIdentitySetup, useIdentitySetupStore } from '../stores/identitySetup';

export default function OnboardingScreen({ reducedMotion }: { reducedMotion: boolean }) {
  const { c } = usePresentation(), { locale } = useLanguage();
  const copy = useLocalizedCopy(welcomeTranslations);
  const startupCopy = useLocalizedCopy(startupTranslations);
  const activeMode = useIdentitySetupStore(s => s.activeMode);
  const publicFailureCode = useIdentitySetupStore(s => s.publicFailureCode);
  const recoveryNotice = useIdentitySetupStore(s => s.recoveryNotice);
  const restartBlocked = useIdentitySetupStore(s => s.restartBlocked);
  const disabled = activeMode !== null || restartBlocked;
  const create = () => beginIdentitySetup('create'), restore = () => beginIdentitySetup('restore');
  if (publicFailureCode || recoveryNotice) return <StartupFrame c={c} reducedMotion={reducedMotion} title={startupCopy.opening} testID="identity-setup-review"
    actions={<>
      <StartupAction c={c} label={copy.create} testID="identity-setup-create" onPress={create} disabled={disabled} />
      <StartupAction c={c} label={copy.restore} testID="identity-setup-restore" onPress={restore} disabled={disabled} secondary />
    </>}>
    <StartupHeading c={c} title={startupCopy.reviewSetup} body={startupCopy.reviewSetupBody} />
    <View testID="identity-setup-error" accessibilityRole="alert" accessibilityLiveRegion="assertive" style={styles.notice}>
      {publicFailureCode && <PublicFailureCard code={publicFailureCode} cornerRadius={startup.radius} announce={false} />}
      {recoveryNotice && <View testID="identity-recovery-notice" style={styles.notice}>
        <Text style={[styles.label, { color: c.muted }]}>{copy.recoveryStatus}</Text>
        <Text style={[styles.body, { color: c.danger }]}>{recoveryNoticeCopy(recoveryNotice, locale)}</Text>
      </View>}
    </View>
    {restartBlocked && <StartupStatus c={c} label={startupCopy.waitingSetup} />}
  </StartupFrame>;
  return <IdentityWelcomeSurface c={c} reducedMotion={reducedMotion} activeMode={activeMode}
    disabled={disabled} onCreate={create} onRestore={restore} />;
}
const styles = StyleSheet.create({ notice: { gap: 8 }, label: { ...typography.caption, fontWeight: '700' }, body: typography.body });
