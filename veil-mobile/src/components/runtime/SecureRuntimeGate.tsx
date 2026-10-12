import { StartupAction, StartupEmblem, StartupHeading, StartupStatus } from '../onboarding/StartupVisuals';
import { startupTranslations } from '../onboarding/startupCopy';
import { startup } from '../onboarding/startupTokens';
import { useLocalizedCopy } from '../../interfacePreview/localization';
import { useRuntimeCopy } from '../../presentation/copy/runtime';
import { StartupFrame } from '../onboarding/StartupFrame';
import React, { useEffect, useMemo, useState } from "react";
import {
  StyleSheet,
  Text,
  TextInput,
  View,
} from "react-native";

import { PublicFailureCard } from "./PublicFailureCard";
import type { PublicFailureCodeV1 } from "../../contracts/publicFailureCodesV1";
import { type Palette } from "../../interfacePreview/appearance";
import { useVeilStyles } from "../../interfacePreview/useVeilStyles";
import type { VeilMobileRuntimeSnapshot } from "../../native/runtime";
import {
  hasExactAuthenticatedBinding,
  type RuntimeOperation,
} from "../../stores/runtime";
import { usePresentation } from '../../interfacePreview/PresentationContext';

interface SecureRuntimeGateProps {
  snapshot: VeilMobileRuntimeSnapshot;
  requiresExplicitReopen: boolean;
  operation: RuntimeOperation;
  publicFailureCode: PublicFailureCodeV1 | null;
  reducedMotion: boolean;
  onUnlock: () => void;
  onConnect: (canonicalOrigin: string) => void;
  onImportAccessPass: () => void;
  onUsePendingAccessPass: (flowId: string) => void;
  onDiscardPendingAccessPass: (flowId: string) => void;
  onRefresh: () => void;
}

const DEFAULT_ORIGIN = "https://veil.erez.pro";

export function SecureRuntimeGate({
  snapshot,
  requiresExplicitReopen,
  operation,
  publicFailureCode,
  reducedMotion,
  onUnlock,
  onConnect,
  onImportAccessPass,
  onUsePendingAccessPass,
  onDiscardPendingAccessPass,
  onRefresh,
}: SecureRuntimeGateProps) {
  const { c } = usePresentation();
  const runtimeCopy = useRuntimeCopy();
  const copy = useLocalizedCopy(startupTranslations);
  const styles = useVeilStyles(createStyles);
  const pending = snapshot.pendingAccessPass;
  const suggestedOrigin = pending?.canonicalOrigin
    ?? snapshot.binding?.canonicalServerOrigin
    ?? DEFAULT_ORIGIN;
  const [origin, setOrigin] = useState(suggestedOrigin);
  const busy = operation !== null;

  useEffect(() => {
    if (pending?.canonicalOrigin) setOrigin(pending.canonicalOrigin);
  }, [pending?.canonicalOrigin]);

  const status = useMemo(() => {
    if (requiresExplicitReopen) {
      return {
        title: runtimeCopy("Unlock required"),
        body: runtimeCopy("Veil locked this account when the app left the foreground. Reopen it explicitly to continue."),
      };
    }
    if (snapshot.sessionState === "locked" || snapshot.sessionState === "error") {
      return {
        title: runtimeCopy("Local account locked"),
        body: runtimeCopy("Your recovery material remains inside the encrypted native vault."),
      };
    }
    if (snapshot.sessionState === "opening" || snapshot.sessionState === "closing") {
      return {
        title: runtimeCopy("Securing local account"),
        body: runtimeCopy("Waiting for the native encrypted session to settle."),
      };
    }
    if (snapshot.connectionState === "connecting") {
      return {
        title: runtimeCopy("Authenticating Veil Node"),
        body: runtimeCopy("Establishing the native encrypted transport and account binding."),
      };
    }
    if (snapshot.connectionState === "connected" && !snapshot.directoryReady) {
      switch (snapshot.secureSyncState) {
        case "publishing_keys":
          return {
            title: runtimeCopy("Publishing device keys"),
            body: runtimeCopy("Preparing this device for authenticated encrypted conversations."),
          };
        case "syncing_directory":
          return {
            title: runtimeCopy("Verifying conversations"),
            body: runtimeCopy("Loading the authenticated conversation directory into encrypted local storage."),
          };
        case "syncing_history":
          return {
            title: runtimeCopy("Restoring encrypted history"),
            body: runtimeCopy("Validating and storing supported Direct messages before live chat can open."),
          };
        case "history_synchronized":
          return {
            title: runtimeCopy("Reconciling live messages"),
            body: runtimeCopy("History is synchronized. Veil is still waiting for safe live-message reconciliation."),
          };
        default:
          return {
            title: runtimeCopy("Secure sync is not ready"),
            body: runtimeCopy("The account is authenticated, but native secure synchronization is still incomplete."),
          };
      }
    }
    return {
      title: runtimeCopy("Connect to your Veil Node"),
      body: runtimeCopy("Only the canonical server origin crosses this UI boundary. Authentication remains native."),
    };
  }, [
    runtimeCopy,
    requiresExplicitReopen,
    snapshot.connectionState,
    snapshot.directoryReady,
    snapshot.secureSyncState,
    snapshot.sessionState,
  ]);

  const needsUnlock = requiresExplicitReopen || snapshot.sessionState !== "open";
  const canEnterOrigin = pending === null
    && !needsUnlock
    && (snapshot.connectionState === "disconnected" || snapshot.connectionState === "error");
  const bindingIsExact = hasExactAuthenticatedBinding(snapshot.binding);
  const canImportPass = pending === null
    && snapshot.sessionState !== "opening"
    && snapshot.sessionState !== "closing"
    && (snapshot.connectionState === "disconnected" || snapshot.connectionState === "error");

  const actions = pending ? <>
    <ActionButton testID="use-access-pass" label={operation === "using_access_pass" ? runtimeCopy("Opening securely...") : runtimeCopy("Use access pass")}
      onPress={() => onUsePendingAccessPass(pending.flowId)} disabled={busy} primary />
    <ActionButton testID="discard-access-pass" label={runtimeCopy("Discard invitation")}
      onPress={() => onDiscardPendingAccessPass(pending.flowId)} disabled={busy} />
  </> : <>
    {needsUnlock && <ActionButton testID="unlock-account" label={operation === "unlocking" ? runtimeCopy("Unlocking...") : runtimeCopy("Unlock local account")}
      onPress={onUnlock} disabled={busy || snapshot.sessionState === "opening" || snapshot.sessionState === "closing"} primary />}
    {canEnterOrigin && <ActionButton testID="connect-node" label={operation === "connecting" ? runtimeCopy("Connecting...") : runtimeCopy("Connect securely")}
      onPress={() => onConnect(origin)} disabled={busy || !origin.trim()} primary />}
    {!needsUnlock && snapshot.connectionState === "connected" && (snapshot.secureSyncState === "history_synchronized" || publicFailureCode !== null) && <ActionButton testID="refresh-runtime"
      label={operation === "refreshing" ? runtimeCopy("Refreshing...") : runtimeCopy("Refresh secure state")} onPress={onRefresh} disabled={busy} />}
    {canImportPass && <ActionButton testID="import-access-pass"
      label={operation === "importing_access_pass" ? runtimeCopy("Importing securely...") : runtimeCopy("Import invitation from clipboard")}
      onPress={onImportAccessPass} disabled={busy} />}
  </>;
  const step = pending ? 'invitation' : needsUnlock ? 'unlock' : canEnterOrigin ? 'connection' : snapshot.secureSyncState;
  const isPending = !pending && !canEnterOrigin && (!needsUnlock || snapshot.sessionState === 'opening' || snapshot.sessionState === 'closing');
  const waiting = snapshot.secureSyncState === 'publishing_keys' ? copy.waitingKeys
    : snapshot.secureSyncState === 'syncing_directory' ? copy.waitingDirectory
    : snapshot.secureSyncState === 'syncing_history' ? copy.waitingHistory
    : snapshot.secureSyncState === 'history_synchronized' ? copy.waitingLive
    : snapshot.connectionState === 'connecting' ? copy.waitingConnection : copy.waitingSession;
  return <StartupFrame key={step} c={c} reducedMotion={reducedMotion} testID="secure-runtime-gate" title={pending ? copy.connection : needsUnlock ? copy.unlock : copy.connection} actions={actions}>
    {pending ? <View testID="access-pass-review" style={styles.passReview}>
      <Text accessibilityRole="header" style={styles.cardTitle}>{runtimeCopy("Review invitation")}</Text>
      <Text style={styles.cardBody}>{runtimeCopy("This pass can register one account. Its bearer never enters JavaScript.")}</Text>
      <View style={styles.card}>
      <MetadataRow label={runtimeCopy("Origin")} value={pending.canonicalOrigin} testID="access-pass-origin" />
      <MetadataRow label={runtimeCopy("Reference")} value={pending.tokenRef} mono testID="access-pass-reference" />
      <MetadataRow label={runtimeCopy("Expires in")} value={formatTtl(pending.expiresInSeconds)} testID="access-pass-ttl" />
      </View>
    </View> : <>
      {!canEnterOrigin && <StartupEmblem c={c} testID="runtime-brand-phase-shift-mark" reducedMotion={reducedMotion} pending={isPending} size={96} />}
      <StartupHeading c={c} title={status.title} body={status.body} centered={!canEnterOrigin} eyebrow={isPending ? copy.connection.toLocaleUpperCase() : undefined} />
      {canEnterOrigin && <View style={styles.form}>
        <Text style={styles.inputLabel}>{runtimeCopy("Canonical Veil Node origin")}</Text>
        <TextInput testID="node-origin-input" accessibilityLabel={runtimeCopy("Canonical Veil Node origin")}
          value={origin} onChangeText={setOrigin} autoCapitalize="none" autoCorrect={false} spellCheck={false}
          keyboardType="url" textContentType="URL" placeholder="https://veil.example" placeholderTextColor={c.muted} style={styles.input} />
      </View>}
      {!needsUnlock && snapshot.connectionState === "connected" && <View style={styles.bindingBox}>
        <Text style={styles.bindingState}>{bindingIsExact ? runtimeCopy("Authenticated binding verified") : runtimeCopy("Binding verification unavailable")}</Text>
        {snapshot.binding && <Text style={styles.bindingOrigin}>{snapshot.binding.canonicalServerOrigin}</Text>}
      </View>}
      {isPending && <StartupStatus c={c} label={waiting} />}
    </>}
    {publicFailureCode && <View testID="runtime-public-error"><PublicFailureCard code={publicFailureCode} cornerRadius={startup.radius} compact /></View>}
  </StartupFrame>;
}

function MetadataRow({
  label,
  value,
  mono = false,
  testID,
}: {
  label: string;
  value: string;
  mono?: boolean;
  testID?: string;
}) {
  const styles = useVeilStyles(createStyles);
  return (
    <View style={styles.metadataRow}>
      <Text style={styles.metadataLabel}>{label}</Text>
      <Text testID={testID} selectable={false} style={[styles.metadataValue, mono && styles.mono]}>
        {value}
      </Text>
    </View>
  );
}

function ActionButton({
  label,
  onPress,
  disabled,
  primary = false,
  testID,
}: {
  label: string;
  onPress: () => void;
  disabled: boolean;
  primary?: boolean;
  testID?: string;
}) {
  const { c } = usePresentation();
  return <StartupAction c={c} label={label} onPress={onPress} disabled={disabled} secondary={!primary} testID={testID} busy={label.endsWith('...')} />;
}

function formatTtl(seconds: number): string {
  const safeSeconds = Math.max(0, Math.floor(seconds));
  const minutes = Math.floor(safeSeconds / 60);
  const remainder = safeSeconds % 60;
  return `${minutes}m ${String(remainder).padStart(2, "0")}s`;
}

const createStyles = (c: Palette) => StyleSheet.create({
  card: { backgroundColor:c.surface, borderRadius:16, borderWidth:StyleSheet.hairlineWidth, borderColor:c.line, padding:16, gap:12 },
  passReview: { gap:24 },
  cardTitle: { color:c.text, fontSize:28, lineHeight:35, fontWeight:'600' },
  cardBody: { color:c.muted, fontSize:15, lineHeight:22 },
  metadataRow: { minHeight:48, justifyContent:'center', borderTopWidth:StyleSheet.hairlineWidth, borderTopColor:c.line, paddingVertical:8 },
  metadataLabel: { color:c.muted, fontSize:12, fontWeight:'600', marginBottom:4 },
  metadataValue: { color:c.text, fontSize:14, lineHeight:20 },
  mono: { fontFamily:'monospace' },
  form: { gap:8 }, inputLabel: { color:c.muted, fontSize:13 },
  input: { minHeight:52, borderRadius:16, borderWidth:StyleSheet.hairlineWidth, borderColor:c.line, backgroundColor:c.surface, color:c.text, fontSize:16, paddingHorizontal:16 },
  bindingBox: { gap:8, alignItems:'center' },
  bindingState: { color:c.accent, fontSize:13, textAlign:'center' },
  bindingOrigin: { color:c.muted, fontSize:13, fontFamily:'monospace', textAlign:'center' },
});
