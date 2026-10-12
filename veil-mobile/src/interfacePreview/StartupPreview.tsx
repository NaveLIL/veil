import React, { useState } from 'react';
import { Text, View } from 'react-native';
import { IdentityWelcomeSurface } from '../components/onboarding/IdentityWelcomeSurface';
import { ReadyEntrance } from '../components/onboarding/ReadyEntrance';
import { StartupFrame } from '../components/onboarding/StartupFrame';
import { Button } from './Primitives';
import { typography, type Palette } from './appearance';
import { useLocalizedCopy } from './localization';
import { welcomeTranslations } from '../presentation/copy/welcome';

/** Public design fixture only. Never imports or invokes native identity setup. */
export function StartupPreview({ c, reducedMotion, onClose }: { c: Palette; reducedMotion: boolean; onClose: () => void }) {
  const [arrival, setArrival] = useState(false);
  const copy = useLocalizedCopy(welcomeTranslations);
  const back = <Button label={copy.previewBack} onPress={onClose} c={c} />;
  if (arrival) return <ReadyEntrance c={c} reducedMotion={reducedMotion} showIntro onEntered={() => {}}>
    <StartupFrame c={c} reducedMotion={reducedMotion} testID="startup-preview-complete" actions={back}>
      <Text style={{ ...typography.heading, color: c.text, textAlign: 'center' }}>{copy.previewNotice}</Text>
    </StartupFrame>
  </ReadyEntrance>;
  return <View style={{ flex: 1 }}><IdentityWelcomeSurface c={c} reducedMotion={reducedMotion} activeMode={null} disabled={false}
    onCreate={() => setArrival(true)} onRestore={() => setArrival(true)} footer={copy.previewNotice} /></View>;
}
