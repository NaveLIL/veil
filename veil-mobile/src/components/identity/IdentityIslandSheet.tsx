import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AccessibilityInfo, AppState, BackHandler, findNodeHandle, Linking, Pressable, ScrollView, StyleSheet, Text, View } from "react-native";
import { CameraView, useCameraPermissions, type BarcodeScanningResult } from "expo-camera";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { Check, ChevronLeft, ScanLine } from "lucide-react-native";
import QRCode from "react-native-qrcode-svg";
import { VeilSheet, type VeilSheetControls } from '../../interfacePreview/VeilSheet';
import { geometry } from '../../interfacePreview/appearance';
import { usePresentation } from '../../interfacePreview/PresentationContext';
import { useReducedMotionPreference } from '../../hooks/useReducedMotionPreference';
import type { Member } from "../../stores/chat";
import { spacing } from "../../lib/theme";
import type { Palette } from "../../interfacePreview/appearance";
import { useVeilStyles } from "../../interfacePreview/useVeilStyles";
import VeilRuntime, { type DirectIdentityVerification } from "../../native/runtime";
import { UserAvatar } from "./UserAvatar";
import { authoritativeIdentityLocator } from "./IdentityProof";
import { identityTranslations } from '../../presentation/copy/identity';
import { useLocalizedCopy } from '../../interfacePreview/localization';

interface Props {
  profile: Member | null;
  contextLabel: string;
  returnLabel?: string;
  directVerification?: {
    conversationId: string;
    directGeneration: number;
  };
  onClose: () => void;
  onMessage?: (profile: Member) => void;
}

export const IdentityIslandSheet: React.FC<Props> = ({ profile, contextLabel, returnLabel, directVerification, onClose, onMessage }) => {
  const copy = useLocalizedCopy(identityTranslations);
  const parentLabel = returnLabel ?? copy.members;
  const { c } = usePresentation();
  const styles = useVeilStyles(createStyles);
  const localMotion = useReducedMotionPreference();
  const closeButtonRef = useRef<Text>(null);
  const sheetControls = useRef<VeilSheetControls>(null);
  const closeDeliveredRef = useRef(false);
  const mountedRef = useRef(true);
  const insets = useSafeAreaInsets();
  const [motionPreferenceResolved, setMotionPreferenceResolved] = useState(false);
  const [verification, setVerification] = useState<DirectIdentityVerification | null>(null);
  const [verificationLoading, setVerificationLoading] = useState(false);
  const [verificationFailed, setVerificationFailed] = useState(false);
  const [verificationConfirming, setVerificationConfirming] = useState(false);
  const [cameraPermission, requestCameraPermission] = useCameraPermissions();
  const [scannerOpen, setScannerOpen] = useState(false);
  const [scannerOpening, setScannerOpening] = useState(false);
  const [scannerBusy, setScannerBusy] = useState(false);
  const [scannerError, setScannerError] = useState<string | null>(null);
  const scannerConsumedRef = useRef(false);
  const verificationRequestRef = useRef(0);

  useEffect(() => () => {
    mountedRef.current = false;
    scannerConsumedRef.current = true;
    verificationRequestRef.current += 1;
  }, []);

  const dismissScanner = useCallback(() => {
    scannerConsumedRef.current = true;
    setScannerOpen(false);
    setScannerOpening(false);
    setScannerBusy(false);
  }, []);

  useEffect(() => {
    let active = true;
    void AccessibilityInfo.isReduceMotionEnabled().then(enabled => {
      if (active) setMotionPreferenceResolved(true);
    }).catch(() => { if (active) setMotionPreferenceResolved(true); });
    return () => { active = false; };
  }, []);
  const requestClose = useCallback(() => {
    if (scannerOpen) { dismissScanner(); return; }
    if (closeDeliveredRef.current) return;
    closeDeliveredRef.current = true;
    onClose();
  }, [dismissScanner, onClose, scannerOpen]);
  useEffect(() => {
    if (!profile) { dismissScanner(); setScannerError(null); closeDeliveredRef.current = false; }
  }, [dismissScanner, profile]);

  useEffect(() => {
    if (!profile) return;
    const subscription = BackHandler.addEventListener("hardwareBackPress", () => {
      if (scannerOpen) dismissScanner(); else sheetControls.current?.dismiss();
      return true;
    });
    return () => subscription.remove();
  }, [profile, scannerOpen, dismissScanner]);

  useEffect(() => {
    if (!scannerOpen) return;
    const subscription = AppState.addEventListener("change", (state) => {
      if (state !== "active") dismissScanner();
    });
    return () => subscription.remove();
  }, [dismissScanner, scannerOpen]);

  const locator = useMemo(() => {
    if (!profile) return null;
    return authoritativeIdentityLocator(profile);
  }, [profile]);

  useEffect(() => {
    const request = verificationRequestRef.current + 1;
    verificationRequestRef.current = request;
    setVerification(null);
    setVerificationFailed(false);
    setVerificationConfirming(false);
    dismissScanner();
    setScannerError(null);
    if (!profile || !locator || !directVerification) {
      setVerificationLoading(false);
      return;
    }
    setVerificationLoading(true);
    void VeilRuntime.getDirectIdentityVerification(
      directVerification.conversationId,
      directVerification.directGeneration,
    ).then((result) => {
      if (!mountedRef.current || verificationRequestRef.current !== request) return;
      const exact = result
        && result.canonicalServerOrigin === locator.canonicalServerOrigin
        && result.peerUserId === locator.userId
        ? result
        : null;
      setVerification(exact);
      setVerificationFailed(exact === null);
      setVerificationLoading(false);
    }).catch(() => {
      if (!mountedRef.current || verificationRequestRef.current !== request) return;
      setVerification(null);
      setVerificationFailed(true);
      setVerificationLoading(false);
    });
  }, [directVerification, dismissScanner, locator, profile]);

  const confirmVerification = useCallback(() => {
    if (
      verificationConfirming
      || !directVerification
      || !locator
      || !verification
      || verification.state === "verified_on_this_device"
    ) return;
    const request = verificationRequestRef.current + 1;
    verificationRequestRef.current = request;
    const expectedFingerprintHex = verification.fingerprintHex;
    setVerificationConfirming(true);
    setVerificationFailed(false);
    void VeilRuntime.confirmDirectIdentityVerification(
      directVerification.conversationId,
      directVerification.directGeneration,
      expectedFingerprintHex,
    ).then((result) => {
      if (!mountedRef.current || verificationRequestRef.current !== request) return;
      const exact = result
        && result.canonicalServerOrigin === locator.canonicalServerOrigin
        && result.peerUserId === locator.userId
        && result.fingerprintHex === expectedFingerprintHex
        && result.state === "verified_on_this_device"
        ? result
        : null;
      setVerification(exact);
      setVerificationFailed(exact === null);
      setVerificationConfirming(false);
    }).catch(() => {
      if (!mountedRef.current || verificationRequestRef.current !== request) return;
      setVerificationFailed(true);
      setVerificationConfirming(false);
    });
  }, [directVerification, locator, verification, verificationConfirming]);

  const openScanner = useCallback(() => {
    if (
      scannerOpening
      || scannerBusy
      || !directVerification
      || !locator
      || !verification
      || verification.state === "verified_on_this_device"
    ) return;
    const request = verificationRequestRef.current;
    const openWithPermission = async () => {
      setScannerOpening(true);
      setScannerError(null);
      try {
        const permission = cameraPermission?.granted
          ? cameraPermission
          : await requestCameraPermission();
        if (!mountedRef.current || verificationRequestRef.current !== request) return;
        if (!permission.granted) {
          setScannerError(permission.canAskAgain
            ? copy.cameraPermission
            : copy.cameraBlocked);
          return;
        }
        scannerConsumedRef.current = false;
        setScannerOpen(true);
      } catch {
        if (mountedRef.current && verificationRequestRef.current === request) {
          setScannerError(copy.cameraPermissionFailed);
        }
      } finally {
        if (mountedRef.current && verificationRequestRef.current === request) {
          setScannerOpening(false);
        }
      }
    };
    void openWithPermission();
  }, [cameraPermission, copy, directVerification, locator, requestCameraPermission, scannerBusy, scannerOpening, verification]);

  const scanIdentityQr = useCallback((result: BarcodeScanningResult) => {
    if (
      result.type !== "qr"
      || scannerConsumedRef.current
      || !scannerOpen
      || scannerBusy
      || !directVerification
      || !locator
      || !verification
      || verification.state === "verified_on_this_device"
    ) return;
    scannerConsumedRef.current = true;
    setScannerBusy(true);
    setScannerOpen(false);
    setScannerError(null);
    const request = verificationRequestRef.current + 1;
    verificationRequestRef.current = request;
    const expectedFingerprintHex = verification.fingerprintHex;
    const expectedQrPayload = verification.qrPayload;
    void VeilRuntime.confirmDirectIdentityVerificationQr(
      directVerification.conversationId,
      directVerification.directGeneration,
      result.data,
    ).then((confirmed) => {
      if (!mountedRef.current || verificationRequestRef.current !== request) return;
      const exact = confirmed
        && confirmed.canonicalServerOrigin === locator.canonicalServerOrigin
        && confirmed.peerUserId === locator.userId
        && confirmed.fingerprintHex === expectedFingerprintHex
        && confirmed.qrPayload === expectedQrPayload
        && confirmed.state === "verified_on_this_device"
        ? confirmed
        : null;
      setVerification(exact ?? verification);
      setVerificationFailed(false);
      setScannerError(exact
        ? null
        : copy.qrMismatch);
      setScannerBusy(false);
    }).catch(() => {
      if (!mountedRef.current || verificationRequestRef.current !== request) return;
      setVerificationFailed(false);
      setScannerError(copy.qrFailed);
      setScannerBusy(false);
    });
  }, [copy, directVerification, locator, scannerBusy, scannerOpen, verification]);

  if (!profile || !motionPreferenceResolved) return null;
  const shortKey = locator ? `${locator.identityKey.slice(0, 12)}…${locator.identityKey.slice(-8)}` : null;
  return (
    <VeilSheet c={c} reduceMotion={localMotion} closeLabel={copy.close} dismissRef={sheetControls}
      onBack={scannerOpen ? dismissScanner : undefined}
      onClose={requestClose} onShow={() => {
        const handle = findNodeHandle(closeButtonRef.current);
        if (handle) AccessibilityInfo.setAccessibilityFocus(handle);
      }} style={{maxHeight:'88%'}}>
      <View testID="identity-sheet-surface" style={[styles.sheet, {backgroundColor:c.bg, borderColor:c.line, paddingBottom:insets.bottom + spacing.md}]}>
          <View
            testID="identity-sheet-header"
            style={[
              styles.header,
              {
                paddingLeft: Math.max(spacing.lg, insets.left),
                paddingRight: Math.max(spacing.lg, insets.right),
              },
            ]}
          >
            <Pressable
              accessibilityRole="button"
              accessibilityLabel={copy.back(parentLabel)}
              onPress={() => { if (scannerOpen) dismissScanner(); else sheetControls.current?.dismiss(); }}
              hitSlop={8}
              style={styles.headerSide}
            >
              <ChevronLeft size={17} strokeWidth={2.2} color={c.accent} />
              <Text numberOfLines={1} style={styles.back}>{parentLabel}</Text>
            </Pressable>
            <Text ref={closeButtonRef} accessible accessibilityRole="header" style={[styles.headerTitle,{color:c.text}]}>{copy.title}</Text>

          </View>
          <ScrollView
            testID="identity-sheet-content"
            contentContainerStyle={[
              styles.content,
              {
                paddingLeft: Math.max(spacing.md, insets.left),
                paddingRight: Math.max(spacing.md, insets.right),
              },
            ]}
            showsVerticalScrollIndicator={false}
          >
            <View style={styles.section}>
              <Text accessibilityRole="header" style={styles.sectionTitle}>{copy.person}</Text>
              <View style={styles.person}>
                <UserAvatar identityKey={profile.identityKey} canonicalServerOrigin={profile.canonicalServerOrigin} userId={profile.userId} technicalUsername={profile.username} size={82} label={copy.avatar(profile.name)} />
                <Text style={styles.name}>{profile.name}</Text>
                {profile.name !== profile.username ? <Text style={styles.username}>@{profile.username}</Text> : null}
                {profile.about ? <Text style={styles.about}>{profile.about}</Text> : null}
                <Text style={styles.profilePrivacy}>{copy.profilePrivacy}</Text>
              </View>
            </View>
            <View style={styles.section}>
              <Text accessibilityRole="header" style={styles.sectionTitle}>{copy.context}</Text>
              <Detail label={copy.seenAs} value={contextLabel} />
              <Detail label={copy.presence} value={copy.presenceValues[profile.status]} />
              {profile.role ? <View style={styles.role}><Text style={styles.roleText}>{profile.role}</Text></View> : null}
              <Text style={styles.note}>{copy.contextNote}</Text>
            </View>
            <View style={styles.section}>
              <Text accessibilityRole="header" style={styles.sectionTitle}>{copy.proof}</Text>
              {locator ? (
                <>
                  {directVerification ? (
                    verificationLoading ? (
                      <>
                        <Text style={styles.proofTitle}>{copy.loading}</Text>
                        <Text style={styles.note}>{copy.loadingNote}</Text>
                      </>
                    ) : verification ? (
                      <>
                        <Text style={[
                          styles.proofTitle,
                          verification.state === "verified_on_this_device" && styles.proofVerified,
                          verification.state === "identity_changed" && styles.proofUnavailable,
                        ]}>
                          {verification.state === "verified_on_this_device"
                            ? copy.verified
                            : verification.state === "identity_changed"
                              ? copy.changed
                              : copy.notCompared}
                        </Text>
                        <Text style={styles.note}>
                          {verification.state === "identity_changed"
                            ? copy.changedNote
                            : verification.state === "verified_on_this_device"
                              ? copy.verifiedNote
                              : copy.compareNote}
                        </Text>
                        <Text selectable style={styles.fingerprintEmoji}>{verification.fingerprintEmoji}</Text>
                        <Detail label={copy.safetyNumber} value={verification.fingerprintHex.match(/.{1,4}/g)?.join(" ") ?? verification.fingerprintHex} mono />
                        <View
                          accessible
                          accessibilityLabel={copy.qrLabel}
                          testID="identity-verification-qr-container"
                          style={styles.qrCard}
                        >
                          <QRCode
                            testID="identity-verification-qr"
                            value={verification.qrPayload}
                            size={184}
                            quietZone={12}
                            ecl="H"
                            color="#08111b"
                            backgroundColor="#ffffff"
                          />
                        </View>
                        <Text style={styles.note}>{copy.qrNote}</Text>
                        {verification.state !== "verified_on_this_device" ? (
                          <>
                            <Pressable
                              testID="scan-identity-verification"
                              accessibilityRole="button"
                              accessibilityLabel={copy.scan}
                              accessibilityState={{ disabled: scannerOpening || scannerBusy || verificationConfirming, busy: scannerOpening || scannerBusy }}
                              disabled={scannerOpening || scannerBusy || verificationConfirming}
                              onPress={openScanner}
                              style={[styles.verifyButton, (scannerOpening || scannerBusy || verificationConfirming) && styles.verifyButtonDisabled]}
                            >
                              <ScanLine size={17} strokeWidth={2.4} color="white" />
                              <Text style={styles.verifyButtonText}>
                                {scannerOpening ? copy.cameraOpening : scannerBusy ? copy.qrChecking : copy.scan}
                              </Text>
                            </Pressable>
                            <Pressable
                              testID="confirm-identity-verification"
                              accessibilityRole="button"
                              accessibilityLabel={copy.confirmLabel}
                              accessibilityState={{ disabled: verificationConfirming || scannerOpening || scannerBusy, busy: verificationConfirming }}
                              disabled={verificationConfirming || scannerOpening || scannerBusy}
                              onPress={confirmVerification}
                              style={[styles.compareButton, (verificationConfirming || scannerOpening || scannerBusy) && styles.verifyButtonDisabled]}
                            >
                              <Check size={16} strokeWidth={2.4} color={c.accent} />
                              <Text style={styles.compareButtonText}>
                                {verificationConfirming ? copy.confirming : verification.state === "identity_changed" ? copy.comparedNew : copy.compared}
                              </Text>
                            </Pressable>
                          </>
                        ) : null}
                        {scannerError ? (
                          <>
                            <Text accessibilityRole="alert" style={styles.scanError}>{scannerError}</Text>
                            {cameraPermission?.canAskAgain === false ? (
                              <Pressable
                                accessibilityRole="button"
                                accessibilityLabel={copy.cameraSettings}
                                onPress={() => { void Linking.openSettings(); }}
                                style={styles.settingsButton}
                              >
                                <Text style={styles.settingsButtonText}>{copy.cameraSettings}</Text>
                              </Pressable>
                            ) : null}
                          </>
                        ) : null}
                        {verificationFailed ? <Text accessibilityRole="alert" style={styles.proofUnavailable}>{copy.confirmationFailed}</Text> : null}
                      </>
                    ) : (
                      <>
                        <Text style={styles.proofUnavailable}>{copy.safetyUnavailable}</Text>
                        <Text accessibilityRole={verificationFailed ? "alert" : undefined} style={styles.note}>{copy.safetyUnavailableNote}</Text>
                      </>
                    )
                  ) : (
                    <>
                      <Text style={styles.proofTitle}>{copy.notCompared}</Text>
                      <Text style={styles.note}>{copy.observedNote}</Text>
                    </>
                  )}
                  <Detail label={copy.origin} value={locator.canonicalServerOrigin} mono />
                  <Detail label={copy.accountId} value={locator.userId} mono />
                  <Detail label={copy.observedKey} value={shortKey!} mono />
                </>
              ) : (
                <>
                  <Text style={styles.proofUnavailable}>{copy.unavailable}</Text>
                  <Text style={styles.note}>{copy.unavailableNote}</Text>
                </>
              )}
            </View>
            {onMessage && locator ? <Pressable style={styles.message} accessibilityRole="button" onPress={() => onMessage(profile)}><Text style={styles.messageText}>{copy.message}</Text></Pressable> : null}
          </ScrollView>
      </View>
        {scannerOpen && cameraPermission?.granted ? (
          <VeilSheet c={c} reduceMotion={localMotion} onClose={dismissScanner}
            closeLabel={copy.closeScanner} style={{height:'100%'}}>
            <View style={styles.scannerModal}>
              <CameraView
                testID="identity-qr-camera"
                style={StyleSheet.absoluteFill}
                facing="back"
                barcodeScannerSettings={{ barcodeTypes: ["qr"] }}
                onBarcodeScanned={scanIdentityQr}
                onMountError={() => {
                  dismissScanner();
                  setScannerError(copy.cameraFailed);
                }}
              />
              <View pointerEvents="none" style={styles.scannerShade} />
              <View pointerEvents="none" style={styles.scannerFrame} />
              <View
                style={[
                  styles.scannerHeader,
                  {
                    paddingTop: insets.top + spacing.sm,
                    paddingLeft: Math.max(spacing.md, insets.left),
                    paddingRight: Math.max(spacing.md, insets.right),
                  },
                ]}
              >
                <Text accessibilityRole="header" style={styles.scannerTitle}>{copy.scan}</Text>

              </View>
              <View pointerEvents="none" style={[styles.scannerInstructions, { paddingBottom: insets.bottom + spacing.lg }]}>
                <Text style={styles.scannerInstructionsText}>{copy.scannerInstructions}</Text>
              </View>
            </View>
          </VeilSheet>
        ) : null}
    </VeilSheet>
  );
};

const Detail = ({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) => { const styles = useVeilStyles(createStyles); return <View style={styles.detail}><Text style={styles.detailLabel}>{label}</Text><Text selectable={mono} style={[styles.detailValue, mono && styles.mono]}>{value}</Text></View>; };

const createStyles = (c: Palette) => StyleSheet.create({
  modal: { flex: 1, justifyContent: "flex-end" }, scrim: { backgroundColor: "rgba(4,7,12,0.72)" },
  sheet: { maxHeight: "88%", backgroundColor: c.bg, borderTopLeftRadius: geometry.radius, borderTopRightRadius: geometry.radius, borderWidth: StyleSheet.hairlineWidth, borderColor: c.line, overflow: "hidden" },
  handle: { width: 42, height: 4, borderRadius: 2, backgroundColor: c.muted, alignSelf: "center", marginTop: 8 },
  header: { minHeight: 52, paddingHorizontal: spacing.lg, flexDirection: "row", alignItems: "center", justifyContent: "space-between", borderBottomWidth: StyleSheet.hairlineWidth, borderBottomColor: c.line },
  headerSide: { width: 92, minHeight: geometry.touchTarget, flexDirection: "row", alignItems: "center", gap: 2 },
  headerSideEnd: { justifyContent: "flex-end" },
  back: { flexShrink: 1, color: c.accent, fontSize: 13 },
  headerTitle: { flex: 1, color: c.text, fontWeight: "800", letterSpacing: 1.4, textTransform: "uppercase", textAlign: "center", fontSize: 12 },
  content: { padding: spacing.md, gap: spacing.md }, section: { padding: spacing.md, borderRadius: geometry.radius, borderWidth: StyleSheet.hairlineWidth, borderColor: c.line, backgroundColor: c.surface },
  sectionTitle: { color: c.muted, fontSize: 10, fontWeight: "800", letterSpacing: 1.5, textTransform: "uppercase", marginBottom: spacing.md }, person: { alignItems: "center" }, name: { color: c.text, fontSize: 18, fontWeight: "800", marginTop: 10 }, username: { color: c.muted, fontSize: 12, marginTop: 2 }, about: { color: c.text, fontSize: 13, lineHeight: 19, textAlign: "center", marginTop: 10 },
  profilePrivacy: { color: c.muted, fontSize: 10, lineHeight: 15, textAlign: "center", marginTop: 10 },
  detail: { marginTop: 8 }, detailLabel: { color: c.muted, fontSize: 10 }, detailValue: { color: c.text, fontSize: 12, marginTop: 3 }, mono: { fontFamily: "monospace", fontSize: 11 },
  role: { alignSelf: "flex-start", marginTop: 12, paddingHorizontal: 9, paddingVertical: 4, borderRadius: geometry.radius, borderWidth: 1, borderColor: c.danger, backgroundColor: c.tint }, roleText: { color: c.danger, fontSize: 10, textTransform: "uppercase", fontWeight: "800" },
  proofTitle: { color: c.danger, fontSize: 14, fontWeight: "800" }, proofUnavailable: { color: "#f87171", fontSize: 14, fontWeight: "800" }, note: { color: c.muted, fontSize: 11, lineHeight: 17, marginTop: 8 },
  proofVerified: { color: "#6ee7b7" },
  fingerprintEmoji: { color: c.text, fontSize: 20, lineHeight: 31, marginTop: 14, letterSpacing: 2 },
  qrCard: { alignSelf: "center", marginTop: 16, padding: 4, borderRadius: geometry.radius, backgroundColor: "white", overflow: "hidden" },
  verifyButton: { minHeight: geometry.touchTarget, marginTop: 16, borderRadius: geometry.radius, backgroundColor: c.accent, flexDirection: "row", alignItems: "center", justifyContent: "center", gap: 8, paddingHorizontal: spacing.md },
  verifyButtonDisabled: { opacity: 0.55 },
  verifyButtonText: { color: "white", fontSize: 13, fontWeight: "800" },
  compareButton: { minHeight: geometry.touchTarget, marginTop: 10, borderRadius: geometry.radius, borderWidth: 1, borderColor: c.accent, flexDirection: "row", alignItems: "center", justifyContent: "center", gap: 8, paddingHorizontal: spacing.md },
  compareButtonText: { color: c.accent, fontSize: 13, fontWeight: "800" },
  scanError: { color: "#fca5a5", fontSize: 11, lineHeight: 17, marginTop: 12 },
  settingsButton: { minHeight: geometry.touchTarget, marginTop: 8, alignItems: "center", justifyContent: "center" },
  settingsButtonText: { color: c.accent, fontSize: 12, fontWeight: "700" },
  scannerModal: { flex: 1, backgroundColor: "#02060a" },
  scannerShade: { ...StyleSheet.absoluteFillObject, backgroundColor: "rgba(0,0,0,0.18)" },
  scannerFrame: { position: "absolute", width: 264, height: 264, borderRadius: geometry.radius, borderWidth: 3, borderColor: "white", alignSelf: "center", top: "31%" },
  scannerHeader: { position: "absolute", left: 0, right: 0, flexDirection: "row", alignItems: "center", justifyContent: "space-between" },
  scannerTitle: { color: "white", fontSize: 17, fontWeight: "800", textShadowColor: "rgba(0,0,0,0.8)", textShadowRadius: 5 },
  scannerClose: { width: 46, height: 46, borderRadius: 23, alignItems: "center", justifyContent: "center", backgroundColor: "rgba(0,0,0,0.55)" },
  scannerInstructions: { position: "absolute", left: spacing.lg, right: spacing.lg, bottom: 0 },
  scannerInstructionsText: { color: "white", fontSize: 13, lineHeight: 20, textAlign: "center", fontWeight: "600", textShadowColor: "rgba(0,0,0,0.8)", textShadowRadius: 5 },
  message: { minHeight: 48, borderRadius: geometry.radius, backgroundColor: c.accent, alignItems: "center", justifyContent: "center" }, messageText: { color: "white", fontSize: 14, fontWeight: "800" },
});
