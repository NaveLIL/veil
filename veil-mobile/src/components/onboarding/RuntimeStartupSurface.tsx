import React, { useEffect, useState } from 'react';
import { StyleSheet, Text, View } from 'react-native';
import type { PublicFailureCodeV1 } from '../../contracts/publicFailureCodesV1';
import { usePresentation } from '../../interfacePreview/PresentationContext';
import { useLanguage, useLocalizedCopy } from '../../interfacePreview/localization';
import { productTranslations } from '../../interfacePreview/productCopy';
import { publicFailureCopy } from '../../presentation/copy/publicFailures';
import { StartupFrame } from './StartupFrame';
import { StartupAction, StartupEmblem, StartupHeading, StartupStatus } from './StartupVisuals';
import { startupTranslations } from './startupCopy';

export function RuntimeBootstrap({ onRetry, reducedMotion = false }: { onRetry: () => void; reducedMotion?: boolean }) {
  const { c } = usePresentation();
  const copy = useLocalizedCopy(productTranslations), startupCopy = useLocalizedCopy(startupTranslations);
  const [slow, setSlow] = useState(false);
  useEffect(() => { const timer = setTimeout(() => setSlow(true), 10000); return () => clearTimeout(timer); }, []);
  return <StartupFrame c={c} reducedMotion={reducedMotion} testID="runtime-bootstrap" title={startupCopy.opening}
    actions={slow ? <StartupAction c={c} label={copy.bootstrapRetry} onPress={onRetry} /> : undefined}>
    <StartupEmblem c={c} pending={!slow} reducedMotion={reducedMotion} size={96} />
    <StartupHeading c={c} title={copy.bootstrap} body={slow ? copy.bootstrapSlow : copy.bootstrapDetail} eyebrow={startupCopy.session} centered />
    {!slow && <StartupStatus c={c} label={startupCopy.waitingAccount} />}
  </StartupFrame>;
}
export function RuntimeError({ code, onRetry, reducedMotion = false }: { code: PublicFailureCodeV1; onRetry: () => void; reducedMotion?: boolean }) {
  const { c } = usePresentation();
  const copy = useLocalizedCopy(productTranslations), startupCopy = useLocalizedCopy(startupTranslations);
  const {locale} = useLanguage();
  const failure = publicFailureCopy(code, locale);
  return <StartupFrame c={c} reducedMotion={reducedMotion} testID="runtime-error-scroll" title={startupCopy.opening}
    actions={<StartupAction c={c} label={copy.bootstrapRetry} onPress={onRetry} />}>
    <View testID="runtime-error">
      <View accessibilityElementsHidden importantForAccessibility="no-hide-descendants" style={[styles.errorBadge, {backgroundColor:c.surface}]}>
        <Text style={[styles.errorGlyph, {color:c.danger}]}>!</Text>
      </View>
      <View testID="public-failure-card-v1" accessibilityLiveRegion="assertive" style={styles.errorContent}>
        <StartupHeading c={c} title={failure.title} body={failure.description} eyebrow={startupCopy.failedEyebrow} />
        <View style={[styles.errorDetails, {backgroundColor:c.surface, borderColor:c.line}]}>
          <Text style={[styles.nextAction, {color:c.muted}]}>{failure.nextAction}</Text>
          <Text testID="public-failure-code-v1" selectable accessibilityLabel={copy.publicError(failure.code)} style={[styles.code, {color:c.danger}]}>{failure.code}</Text>
        </View>
      </View>
    </View>
  </StartupFrame>;
}
const styles = StyleSheet.create({
  errorBadge: {width:64, height:64, borderRadius:16, alignItems:'center', justifyContent:'center', marginBottom:24},
  errorGlyph: {fontSize:32, lineHeight:40}, errorContent: {gap:24},
  errorDetails: {padding:16, borderRadius:16, borderWidth:StyleSheet.hairlineWidth, gap:12},
  nextAction: {fontSize:15, lineHeight:22}, code: {fontFamily:'monospace', fontSize:12, lineHeight:18},
});
