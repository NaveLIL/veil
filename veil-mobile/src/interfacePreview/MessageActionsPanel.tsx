import { messageTranslations } from './productCopy';
import React, { useRef, useState } from 'react';
import { VeilSheet, type VeilSheetControls } from './VeilSheet';
import {
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
  AccessibilityInfo,
} from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { Copy, Pencil, Reply, Trash2, X, ExternalLink } from 'lucide-react-native';
import { messageWebLinks } from './webLinks';
import { webLinkTranslations } from './conversationCopy';
import { useLocalizedCopy } from './localization';
import { geometry, Palette, typography } from './appearance';
import { TimelineMessage, ConversationCapabilities, designCapabilities } from './conversationContract';
import { availableActions, MessageAction } from './messageActionCapabilities';
import { useAccessibilityFocus } from './AccessibilityFocusBoundary';

const icons = { reply: Reply, copy: Copy, edit: Pencil, delete: Trash2 };
export function MessageActionsPanel({
  message,
  c,
  reduceMotion,
  onClose,
  onAction,
  capabilities = designCapabilities,
  onOpenLink,
}: {
  message: TimelineMessage;
  capabilities?: ConversationCapabilities;
  c: Palette;
  reduceMotion: boolean;
  onClose: () => void;
  onAction: (action: MessageAction) => void;
  onOpenLink?: (message: TimelineMessage, url: string) => void;
}) {
  const copy = useLocalizedCopy(messageTranslations);
  const webLinkCopy = useLocalizedCopy(webLinkTranslations);
  const [confirming, setConfirming] = useState(false);
  const heading = useRef<Text>(null);
  const dismiss = useRef<VeilSheetControls>(null);
  const command = useRef<(() => void) | null>(null);
  const runAfterDismiss = (action:() => void) => {
    if (command.current) return;
    command.current = action;
    dismiss.current?.dismiss();
  };
  const focus = useAccessibilityFocus();
  return (
    <VeilSheet c={c} reduceMotion={reduceMotion} dismissRef={dismiss}
      onClose={() => {const action = command.current; command.current = null; onClose(); action?.();}}
      closeLabel={copy.closeActions} style={{ maxHeight: '75%', margin: geometry.inset }}
      onShow={() => { focus.cancel(); if (heading.current) AccessibilityInfo.sendAccessibilityEvent(heading.current, 'focus'); }}>
        <SafeAreaView
          edges={['bottom']}
          style={[
            styles.panel,
            { backgroundColor: c.surface, borderColor: c.line },
          ]}
        >
          <View style={styles.heading}>
            <Text
              ref={heading}
              accessible
              accessibilityRole="header"
              style={[styles.title, { color: c.text }]}
            >
              {confirming ? copy.deleteQuestion : copy.message}
            </Text>
          </View>
          <ScrollView contentContainerStyle={styles.content}>
            <Text
              numberOfLines={3}
              style={[styles.preview, { color: c.muted }]}
            >
              {message.text || message.attachment?.name}
            </Text>
            {confirming ? (
              <>
                <Text style={[styles.preview, { color: c.muted }]}>
                  {copy.deleteDemoNote}
                </Text>
                <Action
                  label={copy.confirmDelete}
                  destructive
                  icon={Trash2}
                  c={c}
                  onPress={() => runAfterDismiss(() => onAction('delete'))}
                />
                <Action
                  label={copy.cancel}
                  icon={X}
                  c={c}
                  onPress={() => setConfirming(false)}
                />
              </>
            ) : (
              availableActions(message, capabilities).map((action) => (
                <Action
                  key={action}
                  label={copy.actions[action]}
                  destructive={action === 'delete'}
                  icon={icons[action]}
                  c={c}
                  onPress={() =>
                    action === 'delete' ? setConfirming(true) : runAfterDismiss(() => onAction(action))
                  }
                />
              ))
            )}
            {!confirming && !message.deleted && onOpenLink && messageWebLinks(message.text).map((link, index) => (
              <Action key={`link-${index}`} label={webLinkCopy.open(index + 1, link.url)}
                icon={ExternalLink} c={c} onPress={() => runAfterDismiss(() => onOpenLink(message, link.url))} />
            ))}
          </ScrollView>
        </SafeAreaView>
    </VeilSheet>
  );
}
function Action({
  label,
  icon: Icon,
  c,
  onPress,
  destructive = false,
}: {
  label: string;
  icon: typeof Copy;
  c: Palette;
  destructive?: boolean;
  onPress: () => void;
}) {
  return (
    <Pressable
      accessibilityRole="button"
      onPress={onPress}
      style={({ pressed }) => [
        styles.action,
        { backgroundColor: pressed ? c.tint : c.raised },
      ]}
    >
      <Icon size={20} color={destructive ? c.danger : c.accent} />
      <Text
        style={[styles.actionText, { color: destructive ? c.danger : c.text }]}
      >
        {label}
      </Text>
    </Pressable>
  );
}
const styles = StyleSheet.create({
  root: {
    flex: 1,
    justifyContent: 'flex-end',

  },
  panel: {
    flexShrink: 1,
    overflow: 'hidden',
  },
  heading: {
    paddingLeft: 18,
    paddingRight: 6,
    flexDirection: 'row',
    alignItems: 'center',
  },
  title: { flex: 1, ...typography.heading, fontWeight: '600' },
  content: { padding: 12, paddingTop: 0, gap: 8 },
  preview: { ...typography.body, padding: 6 },
  action: {
    minHeight: geometry.touchTarget,
    borderRadius: geometry.radius,
    padding: 12,
    flexDirection: 'row',
    alignItems: 'center',
    gap: 12,
  },
  actionText: { ...typography.body, flex: 1 },
});
