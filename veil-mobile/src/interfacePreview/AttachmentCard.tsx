import { useLocalizedCopy } from './localization';
import { demoTranslations } from './demoCopy';
import React, { useRef } from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';
import { FileText, X } from 'lucide-react-native';
import type { Attachment, Transfer } from './attachmentContract';
import { geometry, Palette, typography } from './appearance';
import { AttachmentVisual } from './AttachmentVisual';
import { useAccessibilityFocus } from './AccessibilityFocusBoundary';
import { IconButton } from './Primitives';
export function AttachmentCard({
  asset,
  transfer,
  compact,
  dense = false,
  c,
  onOpen,
  onRemove,
  onRetry,
  onCancel,
}: {
  asset: Attachment;
  transfer?: Transfer;
  compact?: boolean;
  dense?: boolean;
  c: Palette;
  onOpen?: (handle?: number) => void;
  onRemove?: () => void;
  onRetry?: () => void;
  onCancel?: () => void;
}) {
  const copy = useLocalizedCopy(demoTranslations);
  const trigger = useRef<View>(null);
  const focus = useAccessibilityFocus();
  return (
    <View
      style={[
        styles.card,
        dense && styles.denseCard,
        { backgroundColor: c.surface, borderColor: c.line },
      ]}
    >
      {asset.kind === 'image' && !compact && (
        <Pressable
          ref={trigger}
          accessibilityRole="imagebutton"
          accessibilityLabel={copy.openImage(asset.name)}
          onPress={() => onOpen?.(focus.remember(trigger))}
          disabled={!onOpen}
          style={[styles.picture, { aspectRatio: asset.width / asset.height }]}
        >
          <AttachmentVisual />
        </Pressable>
      )}
      <View style={[styles.summary, dense && styles.denseSummary]}>
        {dense ? null : asset.kind === 'image' && compact ? (
          <View style={styles.thumbnail}>
            <AttachmentVisual />
          </View>
        ) : (
          <FileText size={20} color={c.accent} />
        )}
        <View style={styles.flex}>
          <Text
            numberOfLines={compact ? 1 : 2}
            style={[styles.body, { color: c.text }]}
          >
            {asset.name}
          </Text>
          <Text
            numberOfLines={dense ? 1 : undefined}
            style={[styles.caption, { color: c.muted }]}
          >
            {dense
              ? asset.kind === 'image'
                ? copy.imageDemo
                : copy.fileDemo
              : asset.kind === 'file'
                ? copy.bytes(asset.bytes, asset.mediaType)
                : compact
                  ? copy.illustrationDemo
                  : copy.dimensions(asset.width, asset.height)}
          </Text>
        </View>
        {onRemove && (
          <IconButton
            icon={X}
            label={copy.removeAttachment}
            color={c.muted}
            onPress={onRemove}
          />
        )}
      </View>
      {transfer && transfer.phase !== 'complete' && (
        <View style={styles.operation}>
          <Text style={[styles.caption, { color: c.muted }]}>
            {transfer.phase === 'sending'
              ? copy.sending(transfer.progress)
              : transfer.phase === 'cancelled'
                ? copy.cancelledTransfer
                : transfer.phase === 'unknown'
                  ? copy.unknownTransfer
                  : transfer.phase === 'waiting'
                    ? copy.queuedTransfer
                    : copy.failedTransfer}
          </Text>
          {transfer.phase === 'sending' && (
            <View
              accessibilityRole="progressbar"
              accessibilityValue={{ min: 0, max: 100, now: transfer.progress }}
              style={[styles.track, { backgroundColor: c.line }]}
            >
              <View
                style={[
                  styles.fill,
                  { backgroundColor: c.accent, width: `${transfer.progress}%` },
                ]}
              />
            </View>
          )}
          {transfer.phase !== 'unknown' && (
            <Pressable
              accessibilityRole="button"
              onPress={transfer.phase === 'sending' ? onCancel : onRetry}
              style={styles.action}
            >
              <Text style={[styles.body, { color: c.accent }]}>
                {transfer.phase === 'sending'
                  ? copy.cancelTransfer
                  : copy.retryTransfer}
              </Text>
            </Pressable>
          )}
        </View>
      )}
    </View>
  );
}
const styles = StyleSheet.create({
  flex: { flex: 1, minWidth: 0 },
  denseCard: { marginTop: 0 },
  denseSummary: { padding: 4, gap: 4 },
  thumbnail: {
    width: 48,
    height: 32,
    borderRadius: geometry.radius,
    overflow: 'hidden',
  },
  card: {
    borderRadius: geometry.radius,
    overflow: 'hidden',
    borderWidth: 1,
    marginTop: 6,
  },
  picture: { width: '100%', maxHeight: 260 },
  summary: {
    flexDirection: 'row',
    gap: 10,
    alignItems: 'center',
    padding: 10,
    minHeight: geometry.touchTarget,
  },
  body: { ...typography.body },
  caption: { ...typography.caption },
  operation: { paddingHorizontal: 12 },
  action: { minHeight: geometry.touchTarget, justifyContent: 'center' },
  track: { height: 3, borderRadius: 2, overflow: 'hidden', marginTop: 6 },
  fill: { height: 3 },
});
